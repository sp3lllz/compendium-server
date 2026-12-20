//! End-to-end OIDC test against an in-process mock identity provider.
use axum::{extract::{Query, State}, response::Redirect, routing::{get, post}, Form, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use compendium_protocol::{device::DeviceKey, wire::*};
use compendium_server::{app, oidc::{s256, OidcConfig}, store::Store, AppState, Config};
use jsonwebtoken::{encode, EncodingKey, Header, Algorithm};
use p256::{pkcs8::EncodePrivateKey, SecretKey};
use serde::Deserialize;
use std::{collections::HashMap, sync::{Arc, Mutex}};

#[derive(Clone, Copy, PartialEq)]
enum Mode { Good, WrongAud, WrongNonce, Expired, WrongKey, Hs256, WrongIssuer }

struct Idp {
    base: Mutex<String>,
    key: SecretKey,
    other: SecretKey,
    mode: Mutex<Mode>,
    sub: Mutex<String>,
    codes: Mutex<HashMap<String, (String, String)>>, // code -> (nonce, code_challenge)
}

fn jwk(k: &SecretKey) -> serde_json::Value {
    let p = k.public_key();
    let pt = p256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&p, false);
    serde_json::json!({ "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "k1",
        "x": B64.encode(pt.x().unwrap()), "y": B64.encode(pt.y().unwrap()) })
}

async fn spawn(router: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    format!("http://{addr}")
}

async fn start_idp() -> (Arc<Idp>, String) {
    let idp = Arc::new(Idp {
        base: Mutex::new(String::new()),
        key: SecretKey::random(&mut rand_core::OsRng),
        other: SecretKey::random(&mut rand_core::OsRng),
        mode: Mutex::new(Mode::Good),
        sub: Mutex::new("user-1".into()),
        codes: Default::default(),
    });
    #[derive(Deserialize)] struct AuthQ { redirect_uri: String, state: String, nonce: String, code_challenge: String, code_challenge_method: String, client_id: String, response_type: String }
    async fn authorize(State(i): State<Arc<Idp>>, Query(q): Query<AuthQ>) -> Redirect {
        assert_eq!((q.code_challenge_method.as_str(), q.response_type.as_str(), q.client_id.as_str()), ("S256", "code", "compendium"));
        let code = format!("idp-code-{}", i.codes.lock().unwrap().len());
        i.codes.lock().unwrap().insert(code.clone(), (q.nonce, q.code_challenge));
        Redirect::to(&format!("{}?code={code}&state={}", q.redirect_uri, q.state))
    }
    #[derive(Deserialize)] struct TokF { code: String, code_verifier: String, client_id: String, grant_type: String }
    async fn token(State(i): State<Arc<Idp>>, Form(f): Form<TokF>) -> Result<Json<serde_json::Value>, axum::http::StatusCode> {
        assert_eq!((f.grant_type.as_str(), f.client_id.as_str()), ("authorization_code", "compendium"));
        let (nonce, challenge) = i.codes.lock().unwrap().remove(&f.code).ok_or(axum::http::StatusCode::BAD_REQUEST)?;
        if s256(&f.code_verifier) != challenge { return Err(axum::http::StatusCode::BAD_REQUEST); }
        let mode = *i.mode.lock().unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let base = i.base.lock().unwrap().clone();
        let claims = serde_json::json!({
            "iss": if mode == Mode::WrongIssuer { "http://evil.example".to_string() } else { base },
            "aud": if mode == Mode::WrongAud { "someone-else" } else { "compendium" },
            "sub": i.sub.lock().unwrap().clone(),
            "nonce": if mode == Mode::WrongNonce { "other".to_string() } else { nonce },
            "exp": if mode == Mode::Expired { now - 3600 } else { now + 600 },
            "iat": now,
        });
        let jwt = match mode {
            Mode::Hs256 => { let mut h = Header::new(Algorithm::HS256); h.kid = Some("k1".into()); encode(&h, &claims, &EncodingKey::from_secret(b"guess")).unwrap() }
            _ => {
                let key = if mode == Mode::WrongKey { &i.other } else { &i.key };
                let mut h = Header::new(Algorithm::ES256); h.kid = Some("k1".into());
                encode(&h, &claims, &EncodingKey::from_ec_der(key.to_pkcs8_der().unwrap().as_bytes())).unwrap()
            }
        };
        Ok(Json(serde_json::json!({ "id_token": jwt, "access_token": "unused", "token_type": "Bearer" })))
    }
    let r = Router::new()
        .route("/.well-known/openid-configuration", get(|State(i): State<Arc<Idp>>| async move {
            let b = i.base.lock().unwrap().clone();
            Json(serde_json::json!({ "issuer": b, "authorization_endpoint": format!("{b}/authorize"), "token_endpoint": format!("{b}/token"), "jwks_uri": format!("{b}/jwks") }))
        }))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/jwks", get(|State(i): State<Arc<Idp>>| async move { Json(serde_json::json!({ "keys": [jwk(&i.key)] })) }))
        .with_state(idp.clone());
    let base = spawn(r).await;
    *idp.base.lock().unwrap() = base.clone();
    (idp, base)
}

struct Rig { idp: Arc<Idp>, server: String, http: reqwest::Client, _dir: tempfile::TempDir }

async fn rig(allowed: Vec<String>) -> Rig {
    let (idp, issuer) = start_idp().await;
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("t.db").to_str().unwrap()).unwrap();
    // The server must know its own public URL before it starts, so bind first.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", l.local_addr().unwrap());
    let mut c = Config::new(dir.path().to_path_buf());
    c.oidc = Some(OidcConfig { issuer, client_id: "compendium".into(), client_secret: None, public_url: server.clone(), redirect_allow: vec!["compendium://auth".into()], allowed_subs: allowed, extra_ca_pem: None });
    let router = app(AppState::new(store, c));
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    Rig { idp, server, http, _dir: dir }
}

async fn location(r: reqwest::Response) -> String {
    assert!(r.status().is_redirection(), "expected redirect, got {}", r.status());
    r.headers()["location"].to_str().unwrap().to_string()
}

/// Runs the whole browser leg. Returns the final client redirect URL or the failing status.
async fn browser_leg(r: &Rig, challenge: &str, state: &str) -> Result<url::Url, reqwest::StatusCode> {
    let start = format!("{}/v1/auth/oidc/start?redirect_uri=compendium://auth&code_challenge={challenge}&state={state}", r.server);
    let resp = r.http.get(start).send().await.unwrap();
    if !resp.status().is_redirection() { return Err(resp.status()); }
    let to_idp = location(resp).await;
    let to_cb = location(r.http.get(to_idp).send().await.unwrap()).await;
    let resp = r.http.get(to_cb).send().await.unwrap();
    if !resp.status().is_redirection() { return Err(resp.status()); }
    Ok(url::Url::parse(&location(resp).await).unwrap())
}

fn pkce() -> (String, String) {
    let v = B64.encode([7u8; 40]);
    let c = s256(&v);
    (v, c)
}

async fn exchange(r: &Rig, code: &str, verifier: &str) -> (reqwest::StatusCode, Option<Token>) {
    let resp = r.http.post(format!("{}/v1/auth/oidc/exchange", r.server)).json(&serde_json::json!({ "code": code, "code_verifier": verifier })).send().await.unwrap();
    let s = resp.status();
    (s, resp.json().await.ok())
}

#[tokio::test]
async fn full_sign_in_enrols_a_device() {
    let r = rig(vec![]).await;
    let (v, c) = pkce();
    let done = browser_leg(&r, &c, "xyz").await.unwrap();
    assert_eq!(done.scheme(), "compendium");
    let q: HashMap<_, _> = done.query_pairs().into_owned().collect();
    assert_eq!(q["state"], "xyz");
    // a different verifier does not work, and (single use) burns the code
    assert_eq!(exchange(&r, &q["code"], "wrong-verifier").await.0, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(exchange(&r, &q["code"], &v).await.0, reqwest::StatusCode::BAD_REQUEST, "code is single use");
    // fresh run, correct verifier
    let done = browser_leg(&r, &c, "s2").await.unwrap();
    let code = done.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let (s, tok) = exchange(&r, &code, &v).await;
    assert_eq!(s, reqwest::StatusCode::OK);
    let tok = tok.unwrap().token;
    // the enrol token registers a device; same user signing in again lands in the same account
    let key = DeviceKey::generate().unwrap();
    let reg = r.http.post(format!("{}/v1/devices", r.server)).bearer_auth(&tok).json(&RegisterDevice { public_key: key.public().to_vec(), name_enc: vec![1] }).send().await.unwrap();
    assert_eq!(reg.status(), 200);
    let done = browser_leg(&r, &c, "s3").await.unwrap();
    let code = done.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let tok2 = exchange(&r, &code, &v).await.1.unwrap().token;
    let esc = r.http.get(format!("{}/v1/escrow", r.server)).bearer_auth(&tok2).send().await.unwrap();
    assert_eq!(esc.status(), 200);
    let mode: serde_json::Value = r.http.get(format!("{}/v1/auth/mode", r.server)).send().await.unwrap().json().await.unwrap();
    assert_eq!(mode["oidc"], true);
}

#[tokio::test]
async fn rejects_bad_requests_and_replayed_state() {
    let r = rig(vec![]).await;
    let (_, c) = pkce();
    let bad_redirect = format!("{}/v1/auth/oidc/start?redirect_uri=https://evil.example/cb&code_challenge={c}", r.server);
    assert_eq!(r.http.get(bad_redirect).send().await.unwrap().status(), 400);
    let short = format!("{}/v1/auth/oidc/start?redirect_uri=compendium://auth&code_challenge=abc", r.server);
    assert_eq!(r.http.get(short).send().await.unwrap().status(), 400);
    let resp = r.http.get(format!("{}/v1/auth/oidc/callback?code=x&state=never-issued", r.server)).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    let resp = r.http.get(format!("{}/v1/auth/oidc/callback?error=access_denied", r.server)).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    // callback state can only be used once
    let start = format!("{}/v1/auth/oidc/start?redirect_uri=compendium://auth&code_challenge={c}", r.server);
    let to_idp = location(r.http.get(start).send().await.unwrap()).await;
    let to_cb = location(r.http.get(to_idp).send().await.unwrap()).await;
    assert!(r.http.get(&to_cb).send().await.unwrap().status().is_redirection());
    assert_eq!(r.http.get(&to_cb).send().await.unwrap().status(), 400);
}

#[tokio::test]
async fn forged_or_wrong_id_tokens_are_rejected() {
    let r = rig(vec![]).await;
    let (_, c) = pkce();
    for mode in [Mode::WrongAud, Mode::WrongNonce, Mode::Expired, Mode::WrongKey, Mode::Hs256, Mode::WrongIssuer] {
        *r.idp.mode.lock().unwrap() = mode;
        let res = browser_leg(&r, &c, "s").await;
        assert!(res.is_err(), "a token with a bad claim/signature must be refused");
    }
    *r.idp.mode.lock().unwrap() = Mode::Good;
    assert!(browser_leg(&r, &c, "s").await.is_ok(), "and a good one still works");
}

#[tokio::test]
async fn allow_list_limits_who_can_sign_in() {
    let r = rig(vec!["user-1".into()]).await;
    let (_, c) = pkce();
    assert!(browser_leg(&r, &c, "a").await.is_ok());
    *r.idp.sub.lock().unwrap() = "stranger".into();
    assert_eq!(browser_leg(&r, &c, "b").await.unwrap_err(), reqwest::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn oidc_endpoints_404_when_not_configured() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("t.db").to_str().unwrap()).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", l.local_addr().unwrap());
    let router = app(AppState::new(store, Config::new(dir.path().to_path_buf())));
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    let c = reqwest::Client::new();
    assert_eq!(c.get(format!("{server}/v1/auth/oidc/start?redirect_uri=compendium://auth&code_challenge={}", "a".repeat(43))).send().await.unwrap().status(), 404);
    assert_eq!(c.post(format!("{server}/v1/auth/oidc/exchange")).json(&serde_json::json!({"code":"x","code_verifier":"y"})).send().await.unwrap().status(), 404);
}

#[test]
fn redirect_allow_list_and_extension_patterns() {
    use compendium_server::oidc::redirect_allowed as ok;
    let allow = vec!["compendium://auth".to_string()];
    assert!(ok(&allow, "compendium://auth"));
    assert!(ok(&allow, "https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/"));
    assert!(ok(&allow, "https://a1b2c3.extensions.allizom.org/"));
    assert!(ok(&allow, "https://abc.chromiumapp.org/callback"));
    for bad in ["compendium://other", "http://abc.chromiumapp.org/", "https://chromiumapp.org/", "https://evil.com/.chromiumapp.org/",
                "https://abc.chromiumapp.org.evil.com/", "https://ABC.chromiumapp.org/x?y=1", "https://a.b.chromiumapp.org/", "javascript:alert(1)", "", "https://abc.chromiumapp.org/#f"] {
        assert!(!ok(&allow, bad), "{bad} must be refused");
    }
}
