//! OpenID Connect sign-in. The server is the only party that talks to the identity provider
//! (Authorization Code + PKCE). Clients get a one-time code back and exchange it, with their
//! own PKCE verifier, for a short-lived enrolment token. Passwords never exist here.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex, time::{Duration, Instant}};

#[derive(Clone, Debug)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    /// Public base URL of this server, e.g. https://compendium.example.com
    pub public_url: String,
    /// Allowed client redirect URIs (exact match), e.g. compendium://auth
    pub redirect_allow: Vec<String>,
    /// If non-empty, only these `sub` values may sign in.
    pub allowed_subs: Vec<String>,
    /// PEM file with extra CA certificates to trust when talking to the identity provider
    /// (for a provider behind a private or homelab CA).
    pub extra_ca_pem: Option<Vec<u8>>,
}

impl OidcConfig {
    pub fn from_env() -> Option<OidcConfig> {
        let issuer = std::env::var("COMPENDIUM_OIDC_ISSUER").ok()?;
        let list = |k: &str| std::env::var(k).unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>();
        Some(OidcConfig {
            issuer: issuer.trim_end_matches('/').to_string(),
            client_id: std::env::var("COMPENDIUM_OIDC_CLIENT_ID").expect("COMPENDIUM_OIDC_CLIENT_ID is required with an issuer"),
            client_secret: std::env::var("COMPENDIUM_OIDC_CLIENT_SECRET").ok().filter(|s| !s.is_empty()),
            public_url: std::env::var("COMPENDIUM_PUBLIC_URL").expect("COMPENDIUM_PUBLIC_URL is required with an issuer").trim_end_matches('/').to_string(),
            redirect_allow: {
                let mut v = list("COMPENDIUM_REDIRECT_URIS");
                if v.is_empty() { v.push("compendium://auth".into()); }
                // The bundled web UI signs in through this server's own address.
                v.push(format!("{}/auth/callback", std::env::var("COMPENDIUM_PUBLIC_URL").unwrap_or_default().trim_end_matches('/')));
                v
            },
            allowed_subs: list("COMPENDIUM_ALLOWED_SUBS"),
            extra_ca_pem: std::env::var("COMPENDIUM_EXTRA_CA_FILE").ok().map(|p| std::fs::read(&p).unwrap_or_else(|e| panic!("cannot read COMPENDIUM_EXTRA_CA_FILE {p}: {e}"))),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum OidcError {
    NotConfigured,
    BadRequest(&'static str),
    Provider(String),
    Denied,
    Expired,
}

struct Pending {
    verifier: String,
    nonce: String,
    redirect: String,
    client_challenge: String,
    client_state: String,
    created: Instant,
}
struct Code {
    issuer: String,
    sub: String,
    challenge: String,
    created: Instant,
}

#[derive(Deserialize, Clone)]
struct Discovery {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    issuer: String,
}

pub struct Oidc {
    pub cfg: OidcConfig,
    http: reqwest::Client,
    discovery: tokio::sync::OnceCell<Discovery>,
    jwks: tokio::sync::Mutex<Option<JwkSet>>,
    pending: Mutex<HashMap<String, Pending>>,
    codes: Mutex<HashMap<String, Code>>,
}

fn rand_token(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("rng");
    URL_SAFE_NO_PAD.encode(b)
}
/// Browser extensions get a per-install redirect URL from the browser, so those hosts are matched by
/// pattern. The one-time code is useless without the PKCE verifier the extension itself holds.
pub fn redirect_allowed(allow: &[String], uri: &str) -> bool {
    if allow.iter().any(|r| r == uri) { return true; }
    let Ok(u) = url::Url::parse(uri) else { return false };
    if u.scheme() != "https" || u.query().is_some() || u.fragment().is_some() { return false; }
    let Some(host) = u.host_str() else { return false };
    let label_ok = |l: &str| !l.is_empty() && l.len() <= 64 && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    for suffix in [".chromiumapp.org", ".extensions.allizom.org"] {
        if let Some(id) = host.strip_suffix(suffix) {
            if label_ok(id) { return true; }
        }
    }
    false
}

pub fn s256(verifier: &str) -> String { URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) }

const TTL: Duration = Duration::from_secs(600);
const CODE_TTL: Duration = Duration::from_secs(120);

impl Oidc {
    pub fn new(cfg: OidcConfig) -> Oidc {
        let mut b = reqwest::Client::builder().timeout(Duration::from_secs(15)).redirect(reqwest::redirect::Policy::none());
        if let Some(pem) = &cfg.extra_ca_pem {
            for cert in reqwest::Certificate::from_pem_bundle(pem).expect("COMPENDIUM_EXTRA_CA_FILE must contain PEM certificates") {
                b = b.add_root_certificate(cert);
            }
        }
        let http = b.build().expect("http client");
        Oidc { cfg, http, discovery: Default::default(), jwks: Default::default(), pending: Default::default(), codes: Default::default() }
    }

    pub fn callback_url(&self) -> String { format!("{}/v1/auth/oidc/callback", self.cfg.public_url) }

    async fn discovery(&self) -> Result<&Discovery, OidcError> {
        self.discovery.get_or_try_init(|| async {
            let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
            let d: Discovery = self.http.get(url).send().await.map_err(|e| OidcError::Provider(e.to_string()))?
                .json().await.map_err(|e| OidcError::Provider(e.to_string()))?;
            if d.issuer.trim_end_matches('/') != self.cfg.issuer { return Err(OidcError::Provider("issuer mismatch in discovery".into())); }
            Ok(d)
        }).await
    }

    /// Step 1: where to send the user's browser.
    pub async fn start(&self, redirect: &str, client_challenge: &str, client_state: &str) -> Result<String, OidcError> {
        if !redirect_allowed(&self.cfg.redirect_allow, redirect) { return Err(OidcError::BadRequest("redirect_uri not allowed")); }
        if client_challenge.len() < 43 || client_challenge.len() > 128 { return Err(OidcError::BadRequest("invalid code_challenge")); }
        if client_state.len() > 256 { return Err(OidcError::BadRequest("state too long")); }
        let d = self.discovery().await?;
        let id = rand_token(24);
        let verifier = rand_token(48);
        let nonce = rand_token(24);
        {
            let mut p = self.pending.lock().unwrap();
            p.retain(|_, v| v.created.elapsed() < TTL);
            if p.len() > 5000 { return Err(OidcError::BadRequest("busy")); }
            p.insert(id.clone(), Pending { verifier: verifier.clone(), nonce: nonce.clone(), redirect: redirect.into(), client_challenge: client_challenge.into(), client_state: client_state.into(), created: Instant::now() });
        }
        let mut u = url::Url::parse(&d.authorization_endpoint).map_err(|e| OidcError::Provider(e.to_string()))?;
        u.query_pairs_mut()
            .append_pair("response_type", "code").append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.callback_url()).append_pair("scope", "openid")
            .append_pair("state", &id).append_pair("nonce", &nonce)
            .append_pair("code_challenge", &s256(&verifier)).append_pair("code_challenge_method", "S256");
        Ok(u.to_string())
    }

    /// Step 2: the provider redirected back. Returns the client redirect URL to send the browser to.
    pub async fn callback(&self, code: &str, state: &str) -> Result<String, OidcError> {
        let p = { self.pending.lock().unwrap().remove(state) }.ok_or(OidcError::BadRequest("unknown or reused state"))?;
        if p.created.elapsed() > TTL { return Err(OidcError::Expired); }
        let d = self.discovery().await?.clone();
        let mut form = vec![("grant_type", "authorization_code".to_string()), ("code", code.to_string()), ("redirect_uri", self.callback_url()),
                            ("client_id", self.cfg.client_id.clone()), ("code_verifier", p.verifier.clone())];
        if let Some(s) = &self.cfg.client_secret { form.push(("client_secret", s.clone())); }
        let resp = self.http.post(&d.token_endpoint).form(&form).send().await.map_err(|e| OidcError::Provider(e.to_string()))?;
        if !resp.status().is_success() { return Err(OidcError::Provider(format!("token endpoint returned {}", resp.status()))); }
        #[derive(Deserialize)] struct Tok { id_token: String }
        let tok: Tok = resp.json().await.map_err(|e| OidcError::Provider(e.to_string()))?;
        let sub = self.verify_id_token(&tok.id_token, &d, &p.nonce).await?;
        if !self.cfg.allowed_subs.is_empty() && !self.cfg.allowed_subs.contains(&sub) { return Err(OidcError::Denied); }
        let c = rand_token(32);
        {
            let mut codes = self.codes.lock().unwrap();
            codes.retain(|_, v| v.created.elapsed() < CODE_TTL);
            codes.insert(c.clone(), Code { issuer: self.cfg.issuer.clone(), sub, challenge: p.client_challenge, created: Instant::now() });
        }
        let mut u = url::Url::parse(&p.redirect).map_err(|_| OidcError::BadRequest("bad redirect"))?;
        u.query_pairs_mut().append_pair("code", &c).append_pair("state", &p.client_state);
        Ok(u.to_string())
    }

    /// Step 3: client proves it started the flow. Returns (issuer, sub). One use only.
    pub fn exchange(&self, code: &str, verifier: &str) -> Result<(String, String), OidcError> {
        let c = { self.codes.lock().unwrap().remove(code) }.ok_or(OidcError::BadRequest("invalid or used code"))?;
        if c.created.elapsed() > CODE_TTL { return Err(OidcError::Expired); }
        if s256(verifier) != c.challenge { return Err(OidcError::BadRequest("verifier does not match")); }
        Ok((c.issuer, c.sub))
    }

    async fn verify_id_token(&self, token: &str, d: &Discovery, nonce: &str) -> Result<String, OidcError> {
        let header = decode_header(token).map_err(|e| OidcError::Provider(format!("bad id_token: {e}")))?;
        // Only asymmetric algorithms: never `none`, never HMAC with a public key.
        if !matches!(header.alg, Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 | Algorithm::PS256 | Algorithm::ES256 | Algorithm::ES384 | Algorithm::EdDSA) {
            return Err(OidcError::Provider("unsupported id_token algorithm".into()));
        }
        let key = self.find_key(d, header.kid.as_deref()).await?;
        let mut v = Validation::new(header.alg);
        v.set_audience(&[&self.cfg.client_id]);
        v.set_issuer(&[&self.cfg.issuer]);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        #[derive(Deserialize)] struct Claims { sub: String, nonce: Option<String> }
        let c = decode::<Claims>(token, &key, &v).map_err(|e| OidcError::Provider(format!("id_token rejected: {e}")))?.claims;
        if c.nonce.as_deref() != Some(nonce) { return Err(OidcError::Provider("nonce mismatch".into())); }
        if c.sub.is_empty() { return Err(OidcError::Provider("empty sub".into())); }
        Ok(c.sub)
    }

    async fn find_key(&self, d: &Discovery, kid: Option<&str>) -> Result<DecodingKey, OidcError> {
        for refresh in [false, true] {
            let mut g = self.jwks.lock().await;
            if g.is_none() || refresh {
                let set: JwkSet = self.http.get(&d.jwks_uri).send().await.map_err(|e| OidcError::Provider(e.to_string()))?
                    .json().await.map_err(|e| OidcError::Provider(e.to_string()))?;
                *g = Some(set);
            }
            if let Some(set) = g.as_ref() {
                let jwk = match kid { Some(k) => set.find(k), None if set.keys.len() == 1 => set.keys.first(), None => None };
                if let Some(j) = jwk { return DecodingKey::from_jwk(j).map_err(|e| OidcError::Provider(e.to_string())); }
            }
        }
        Err(OidcError::Provider("no matching signing key".into()))
    }
}
