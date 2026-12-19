use compendium_server::{app, store::Store, AppState, Config};

#[tokio::main]
async fn main() {
    if std::env::args().any(|a| a == "--healthcheck") {
        use std::io::{Read, Write};
        let bind = std::env::var("COMPENDIUM_BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
        let port = bind.rsplit(':').next().unwrap_or("8080");
        let ok = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).ok().and_then(|mut c| {
            c.write_all(b"GET /healthz HTTP/1.0\r\n\r\n").ok()?;
            let mut r = String::new();
            c.read_to_string(&mut r).ok()?;
            r.starts_with("HTTP/1.0 200").then_some(()).or_else(|| r.starts_with("HTTP/1.1 200").then_some(()))
        });
        std::process::exit(if ok.is_some() { 0 } else { 1 });
    }
    tracing_subscriber::fmt::init();
    let data_dir = std::path::PathBuf::from(std::env::var("COMPENDIUM_DATA_DIR").unwrap_or_else(|_| "./data".into()));
    let bind = std::env::var("COMPENDIUM_BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let dev = std::env::var("COMPENDIUM_DEV_INSECURE").map(|v| v == "1").unwrap_or(false);
    std::fs::create_dir_all(&data_dir).expect("create data dir");
    let store = Store::open(data_dir.join("compendium.db").to_str().unwrap()).expect("open database");
    if dev { tracing::warn!("COMPENDIUM_DEV_INSECURE=1: sign-in is DISABLED. Do not expose this server."); }
    if let Some(o) = compendium_server::oidc::OidcConfig::from_env() {
        let local = o.issuer.starts_with("http://localhost") || o.issuer.starts_with("http://127.0.0.1");
        if !o.issuer.starts_with("https://") && !local { panic!("COMPENDIUM_OIDC_ISSUER must use https"); }
        tracing::info!("OIDC sign-in enabled for issuer {}", o.issuer);
    } else if !dev {
        tracing::warn!("No COMPENDIUM_OIDC_ISSUER set: nobody can sign in. Configure OIDC (see README).");
    }
    let state = AppState::new(store, { let mut c = Config::new(data_dir); c.dev_insecure = dev; c.web_dir = std::env::var("COMPENDIUM_WEB_DIR").ok().map(Into::into); c.oidc = compendium_server::oidc::OidcConfig::from_env(); c });
    let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind");
    tracing::info!("listening on {bind}");
    axum::serve(listener, app(state)).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await.unwrap();
}
