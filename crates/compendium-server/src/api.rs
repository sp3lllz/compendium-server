use crate::store::{PutOutcome, Store};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{sse::{Event, Sse}, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use compendium_protocol::{device, wire::*};
use futures_util::{Stream, StreamExt};
use std::{collections::HashMap, convert::Infallible, path::PathBuf, sync::{Arc, Mutex}, time::{Duration, Instant}};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

pub struct Config {
    pub data_dir: PathBuf,
    pub oidc: Option<crate::oidc::OidcConfig>,
    /// Directory with the built web UI (index.html). Not served when unset.
    pub web_dir: Option<PathBuf>,
    /// Enables `/v1/dev/enrol`, which skips OIDC. Never enable in production.
    pub dev_insecure: bool,
    pub blob_quota_bytes: i64,
    pub max_blob_bytes: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// From OIDC sign-in: may register a device and fetch escrow, nothing else.
    Enrol,
    /// From a device signature: full data access.
    Device,
}

struct Session {
    account: String,
    device: Option<String>,
    scope: Scope,
    expires: Instant,
}

impl Config {
    pub fn new(data_dir: PathBuf) -> Config {
        Config { data_dir, oidc: None, web_dir: None, dev_insecure: false, blob_quota_bytes: 5 << 30, max_blob_bytes: 64 << 20 }
    }
}

pub struct AppState {
    pub store: Store,
    oidc: Option<crate::oidc::Oidc>,
    pub config: Config,
    sessions: Mutex<HashMap<String, Session>>,
    challenges: Mutex<HashMap<String, (Vec<u8>, Instant)>>,
    events: Mutex<HashMap<String, broadcast::Sender<u64>>>,
}

impl AppState {
    pub fn new(store: Store, mut config: Config) -> Arc<AppState> {
        let oidc = config.oidc.take().map(crate::oidc::Oidc::new);
        Arc::new(AppState { store, config, oidc, sessions: Default::default(), challenges: Default::default(), events: Default::default() })
    }

    /// Mints a short-lived enrolment token for an account (called after a successful OIDC login).
    pub fn enrol_token(&self, issuer: &str, sub: &str) -> Result<String, ApiError> {
        let account = self.store.upsert_account(issuer, sub).map_err(ApiError::db)?;
        Ok(self.new_session(account, None, Scope::Enrol, Duration::from_secs(600)))
    }

    fn new_session(&self, account: String, device: Option<String>, scope: Scope, ttl: Duration) -> String {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).expect("rng");
        let token = URL_SAFE_NO_PAD.encode(b);
        let mut s = self.sessions.lock().unwrap();
        s.retain(|_, v| v.expires > Instant::now());
        s.insert(token.clone(), Session { account, device, scope, expires: Instant::now() + ttl });
        token
    }

    fn sender(&self, account: &str) -> broadcast::Sender<u64> {
        self.events.lock().unwrap().entry(account.to_string()).or_insert_with(|| broadcast::channel(64).0).clone()
    }

    fn blob_path(&self, account: &str, id: &str) -> PathBuf {
        self.config.data_dir.join("blobs").join(account).join(id)
    }
}

pub struct ApiError(StatusCode, String);
impl ApiError {
    fn db(e: rusqlite::Error) -> Self {
        tracing::error!("database error: {e}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
    fn io(e: std::io::Error) -> Self {
        tracing::error!("io error: {e}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
    fn bad(m: &str) -> Self { ApiError(StatusCode::BAD_REQUEST, m.into()) }
    fn unauth() -> Self { ApiError(StatusCode::UNAUTHORIZED, "unauthorized".into()) }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}
type Res<T> = Result<T, ApiError>;
type St = State<Arc<AppState>>;

struct Auth {
    account: String,
    device: Option<String>,
}

fn auth(st: &AppState, h: &HeaderMap, want: Scope) -> Res<Auth> {
    let tok = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).ok_or_else(ApiError::unauth)?;
    let mut sessions = st.sessions.lock().unwrap();
    let s = sessions.get(tok).ok_or_else(ApiError::unauth)?;
    if s.expires <= Instant::now() || s.scope != want { return Err(ApiError::unauth()); }
    let (account, device) = (s.account.clone(), s.device.clone());
    drop(sessions);
    // A revoked device loses access immediately, even with an unexpired token.
    if let Some(d) = &device {
        if !st.store.device_active(&account, d).map_err(ApiError::db)? { return Err(ApiError::unauth()); }
        let _ = st.store.touch_device(d);
    }
    Ok(Auth { account, device })
}

pub fn app(state: Arc<AppState>) -> Router {
    let web = state.config.web_dir.clone();
    let embedded = web.is_none() && embedded_web::AVAILABLE;
    let mut r = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/dev/enrol", post(dev_enrol))
        .route("/v1/auth/oidc/start", get(oidc_start))
        .route("/v1/auth/oidc/callback", get(oidc_callback))
        .route("/v1/auth/oidc/exchange", post(oidc_exchange))
        .route("/v1/auth/mode", get(auth_mode))
        .route("/v1/devices", post(register_device).get(list_devices))
        .route("/v1/devices/{id}", delete(revoke_device))
        .route("/v1/auth/challenge", post(challenge))
        .route("/v1/auth/token", post(token))
        .route("/v1/escrow", get(get_escrow))
        .route("/v1/escrow/{epoch}", put(put_escrow))
        .route("/v1/slots", get(list_slots).put(put_slot))
        .route("/v1/slots/{credential_id}", delete(delete_slot))
        .route("/v1/changes", get(changes))
        .route("/v1/records/{id}", put(put_record))
        .route("/v1/blobs/{id}", put(put_blob).get(get_blob).head(head_blob).layer(DefaultBodyLimit::max(state.config.max_blob_bytes)))
        .route("/v1/events", get(events))
        // Unknown API paths are a 404, never the web app's index.html.
        .route("/v1/{*rest}", axum::routing::any(|| async { StatusCode::NOT_FOUND }))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .with_state(state);
    if web.is_some() || embedded {
        let csp = axum::http::HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
        r = if let Some(dir) = web {
            use tower_http::services::{ServeDir, ServeFile};
            let index = dir.join("index.html");
            // Unknown paths fall back to the single-page app (client-side routes like /auth/callback).
            r.fallback_service(ServeDir::new(&dir).fallback(ServeFile::new(index)))
        } else {
            r.fallback(embedded_web::serve)
        };
        r = r.layer(axum::middleware::map_response(move |mut resp: Response| {
            let csp = csp.clone();
            async move {
                resp.headers_mut().insert(header::CONTENT_SECURITY_POLICY, csp);
                resp.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, axum::http::HeaderValue::from_static("nosniff"));
                resp.headers_mut().insert(header::REFERRER_POLICY, axum::http::HeaderValue::from_static("no-referrer"));
                resp
            }
        }));
    }
    r
}

#[derive(serde::Deserialize)]
struct DevEnrol { name: String }

async fn dev_enrol(State(st): St, Json(b): Json<DevEnrol>) -> Res<Json<Token>> {
    if !st.config.dev_insecure { return Err(ApiError(StatusCode::NOT_FOUND, "not found".into())); }
    let token = st.enrol_token("dev", &b.name)?;
    Ok(Json(Token { token, expires_in: 600 }))
}

async fn register_device(State(st): St, h: HeaderMap, Json(b): Json<RegisterDevice>) -> Res<Json<DeviceInfo>> {
    let a = auth(&st, &h, Scope::Enrol)?;
    if b.public_key.len() != 32 || b.name_enc.len() > 1024 { return Err(ApiError::bad("invalid device")); }
    Ok(Json(st.store.add_device(&a.account, &b.public_key, &b.name_enc).map_err(ApiError::db)?))
}

async fn list_devices(State(st): St, h: HeaderMap) -> Res<Json<Vec<DeviceInfo>>> {
    let a = auth(&st, &h, Scope::Device)?;
    Ok(Json(st.store.list_devices(&a.account).map_err(ApiError::db)?))
}

async fn revoke_device(State(st): St, h: HeaderMap, Path(id): Path<String>) -> Res<StatusCode> {
    let a = auth(&st, &h, Scope::Device)?;
    if st.store.revoke_device(&a.account, &id).map_err(ApiError::db)? {
        st.sessions.lock().unwrap().retain(|_, s| s.device.as_deref() != Some(&id));
        Ok(StatusCode::NO_CONTENT)
    } else { Err(ApiError(StatusCode::NOT_FOUND, "no such device".into())) }
}

async fn challenge(State(st): St, Json(b): Json<ChallengeReq>) -> Res<Json<Challenge>> {
    let mut nonce = vec![0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| ApiError::bad("rng"))?;
    let mut c = st.challenges.lock().unwrap();
    c.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(60));
    if c.len() > 10_000 { return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "busy".into())); }
    c.insert(b.device_id, (nonce.clone(), Instant::now()));
    Ok(Json(Challenge { nonce }))
}

async fn token(State(st): St, Json(b): Json<TokenReq>) -> Res<Json<Token>> {
    // One attempt per challenge: a wrong signature burns it.
    let issued = st.challenges.lock().unwrap().remove(&b.device_id);
    let (nonce, t) = issued.ok_or_else(ApiError::unauth)?;
    if t.elapsed() > Duration::from_secs(60) || nonce != b.nonce { return Err(ApiError::unauth()); }
    let (account, pk) = st.store.device_key(&b.device_id).map_err(ApiError::db)?.ok_or_else(ApiError::unauth)?;
    let pk: [u8; 32] = pk.try_into().map_err(|_| ApiError::unauth())?;
    let sig: [u8; 64] = b.signature.try_into().map_err(|_| ApiError::unauth())?;
    if !device::verify(&pk, &device::auth_message(&b.device_id, &nonce), &sig) { return Err(ApiError::unauth()); }
    let token = st.new_session(account, Some(b.device_id), Scope::Device, Duration::from_secs(900));
    Ok(Json(Token { token, expires_in: 900 }))
}

async fn get_escrow(State(st): St, h: HeaderMap) -> Res<Json<Vec<Escrow>>> {
    // Enrolment sessions (new devices) and enrolled devices may read it; it is useless without the phrase.
    let a = auth(&st, &h, Scope::Enrol).or_else(|_| auth(&st, &h, Scope::Device))?;
    let v = st.store.get_escrow(&a.account).map_err(ApiError::db)?;
    Ok(Json(v.into_iter().map(|(epoch, blob)| Escrow { epoch, blob }).collect()))
}

async fn put_escrow(State(st): St, h: HeaderMap, Path(epoch): Path<u32>, Json(b): Json<Escrow>) -> Res<StatusCode> {
    let a = auth(&st, &h, Scope::Device)?;
    if b.epoch != epoch || b.blob.len() > 4096 { return Err(ApiError::bad("invalid escrow")); }
    st.store.put_escrow(&a.account, epoch, &b.blob).map_err(ApiError::db)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_slots(State(st): St, h: HeaderMap) -> Res<Json<Vec<Slot>>> {
    let a = auth(&st, &h, Scope::Enrol).or_else(|_| auth(&st, &h, Scope::Device))?;
    Ok(Json(st.store.list_slots(&a.account).map_err(ApiError::db)?))
}

async fn put_slot(State(st): St, h: HeaderMap, Json(b): Json<Slot>) -> Res<StatusCode> {
    let a = auth(&st, &h, Scope::Device)?;
    let ok_id = !b.credential_id.is_empty() && b.credential_id.len() <= 1024 && b.credential_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '=');
    if !ok_id || b.rp_id.is_empty() || b.rp_id.len() > 253 || b.blob.len() > 512 || b.blob.is_empty() { return Err(ApiError::bad("invalid passkey slot")); }
    st.store.put_slot(&a.account, &b).map_err(ApiError::db)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_slot(State(st): St, h: HeaderMap, Path(id): Path<String>) -> Res<StatusCode> {
    let a = auth(&st, &h, Scope::Device)?;
    if st.store.delete_slot(&a.account, &id).map_err(ApiError::db)? { Ok(StatusCode::NO_CONTENT) } else { Err(ApiError(StatusCode::NOT_FOUND, "no such passkey".into())) }
}

#[derive(serde::Deserialize)]
struct ChangesQ { #[serde(default)] since: u64, limit: Option<u32> }

async fn changes(State(st): St, h: HeaderMap, Query(q): Query<ChangesQ>) -> Res<Json<Changes>> {
    let a = auth(&st, &h, Scope::Device)?;
    let (records, more) = st.store.changes(&a.account, q.since, q.limit.unwrap_or(200).clamp(1, 1000)).map_err(ApiError::db)?;
    let cursor = records.last().map(|r| r.seq).unwrap_or(q.since);
    Ok(Json(Changes { records, cursor, more }))
}

async fn put_record(State(st): St, h: HeaderMap, Path(id): Path<String>, Json(b): Json<PutRecord>) -> Res<Response> {
    let a = auth(&st, &h, Scope::Device)?;
    if id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') { return Err(ApiError::bad("invalid record id")); }
    if b.data.is_empty() || b.data.len() > 1_000_000 { return Err(ApiError::bad("invalid record size")); }
    let dev = a.device.unwrap_or_default();
    match st.store.put_record(&a.account, &dev, &id, &b).map_err(ApiError::db)? {
        PutOutcome::Ok(r) => { let _ = st.sender(&a.account).send(r.seq); Ok(Json(r).into_response()) }
        PutOutcome::Conflict(cur) => Ok((StatusCode::CONFLICT, Json(cur)).into_response()),
    }
}

/// Blob ids are chosen by clients (UUIDs). Blobs are authenticated ciphertext and immutable once stored.
fn valid_blob_id(id: &str) -> bool { !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') }

async fn put_blob(State(st): St, h: HeaderMap, Path(id): Path<String>, body: Bytes) -> Res<StatusCode> {
    let a = auth(&st, &h, Scope::Device)?;
    if !valid_blob_id(&id) { return Err(ApiError::bad("invalid blob id")); }
    if body.is_empty() { return Err(ApiError::bad("empty blob")); }
    if st.store.has_blob(&a.account, &id).map_err(ApiError::db)? { return Ok(StatusCode::NO_CONTENT); }
    if st.store.blob_usage(&a.account).map_err(ApiError::db)? + body.len() as i64 > st.config.blob_quota_bytes {
        return Err(ApiError(StatusCode::INSUFFICIENT_STORAGE, "quota exceeded".into()));
    }
    let path = st.blob_path(&a.account, &id);
    tokio::fs::create_dir_all(path.parent().unwrap()).await.map_err(ApiError::io)?;
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, &body).await.map_err(ApiError::io)?;
    tokio::fs::rename(&tmp, &path).await.map_err(ApiError::io)?;
    st.store.add_blob(&a.account, &id, body.len() as i64).map_err(ApiError::db)?;
    Ok(StatusCode::CREATED)
}

async fn get_blob(State(st): St, h: HeaderMap, Path(id): Path<String>) -> Res<Response> {
    let a = auth(&st, &h, Scope::Device)?;
    if !valid_blob_id(&id) || !st.store.has_blob(&a.account, &id).map_err(ApiError::db)? { return Err(ApiError(StatusCode::NOT_FOUND, "not found".into())); }
    let data = tokio::fs::read(st.blob_path(&a.account, &id)).await.map_err(ApiError::io)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

async fn head_blob(State(st): St, h: HeaderMap, Path(id): Path<String>) -> Res<StatusCode> {
    let a = auth(&st, &h, Scope::Device)?;
    if valid_blob_id(&id) && st.store.has_blob(&a.account, &id).map_err(ApiError::db)? { Ok(StatusCode::OK) } else { Ok(StatusCode::NOT_FOUND) }
}

async fn events(State(st): St, h: HeaderMap) -> Res<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let a = auth(&st, &h, Scope::Device)?;
    let rx = st.sender(&a.account).subscribe();
    let s = BroadcastStream::new(rx).filter_map(|m| async move { m.ok().map(|seq| Ok(Event::default().event("cursor").data(seq.to_string()))) });
    Ok(Sse::new(s).keep_alive(axum::response::sse::KeepAlive::new().interval(Duration::from_secs(25))))
}

fn oidc_err(e: crate::oidc::OidcError) -> ApiError {
    use crate::oidc::OidcError::*;
    match e {
        NotConfigured => ApiError(StatusCode::NOT_FOUND, "sign-in is not configured".into()),
        BadRequest(m) => ApiError::bad(m),
        Denied => ApiError(StatusCode::FORBIDDEN, "this account is not allowed on this server".into()),
        Expired => ApiError::bad("sign-in expired, try again"),
        Provider(m) => { tracing::warn!("oidc: {m}"); ApiError(StatusCode::BAD_GATEWAY, "identity provider error".into()) }
    }
}

fn oidc_of(st: &AppState) -> Res<&crate::oidc::Oidc> {
    st.oidc.as_ref().ok_or_else(|| oidc_err(crate::oidc::OidcError::NotConfigured))
}

/// Lets clients show the right sign-in UI.
async fn auth_mode(State(st): St) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "oidc": st.oidc.is_some(), "dev_insecure": st.config.dev_insecure }))
}

#[derive(serde::Deserialize)]
struct StartQ { redirect_uri: String, code_challenge: String, #[serde(default)] state: String }

async fn oidc_start(State(st): St, Query(q): Query<StartQ>) -> Res<Response> {
    let url = oidc_of(&st)?.start(&q.redirect_uri, &q.code_challenge, &q.state).await.map_err(oidc_err)?;
    Ok(axum::response::Redirect::to(&url).into_response())
}

#[derive(serde::Deserialize)]
struct CallbackQ { code: Option<String>, state: Option<String>, error: Option<String> }

async fn oidc_callback(State(st): St, Query(q): Query<CallbackQ>) -> Res<Response> {
    if q.error.is_some() { return Err(ApiError::bad("sign-in was cancelled or refused")); }
    let (Some(code), Some(state)) = (q.code, q.state) else { return Err(ApiError::bad("missing code or state")) };
    let url = oidc_of(&st)?.callback(&code, &state).await.map_err(oidc_err)?;
    Ok(axum::response::Redirect::to(&url).into_response())
}

#[derive(serde::Deserialize)]
struct ExchangeReq { code: String, code_verifier: String }

async fn oidc_exchange(State(st): St, Json(b): Json<ExchangeReq>) -> Res<Json<Token>> {
    let (issuer, sub) = oidc_of(&st)?.exchange(&b.code, &b.code_verifier).map_err(oidc_err)?;
    let token = st.enrol_token(&issuer, &sub)?;
    Ok(Json(Token { token, expires_in: 600 }))
}

/// The web UI compiled into the binary (feature `embed-web`).
mod embedded_web {
    use axum::{http::{header, StatusCode, Uri}, response::{IntoResponse, Response}};

    #[cfg(feature = "embed-web")]
    #[derive(rust_embed::RustEmbed)]
    #[folder = "../../web/dist"]
    struct Assets;

    pub const AVAILABLE: bool = cfg!(feature = "embed-web");

    #[cfg(feature = "embed-web")]
    pub async fn serve(uri: Uri) -> Response {
        let path = uri.path().trim_start_matches('/');
        let (file, name) = match Assets::get(path) {
            Some(f) if !path.is_empty() => (f, path),
            // Unknown paths are client-side routes (for example /auth/callback).
            _ => match Assets::get("index.html") { Some(f) => (f, "index.html"), None => return StatusCode::NOT_FOUND.into_response() },
        };
        let mime = file.metadata.mimetype().to_string();
        // Hashed bundle files never change; the shell page must always be re-checked.
        let cache = if name.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
        ([(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, cache.to_string())], file.data.into_owned()).into_response()
    }

    #[cfg(not(feature = "embed-web"))]
    pub async fn serve(_uri: Uri) -> Response { StatusCode::NOT_FOUND.into_response() }
}
