mod beacon;
mod guard;
mod lookup;
mod review;
mod threat;
#[cfg(test)]
mod tests;

use axum::{routing::{get, post}, Router};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tower_http::cors::CorsLayer;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub review_token: String,
    /// Header set by the proxy in front of us, if there is one.
    pub trusted_ip_header: Option<String>,
    pub limit: Arc<guard::RateLimit>,
}

async fn open_db(path: &str) -> SqlitePool {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(10));
    let db = SqlitePool::connect_with(options).await.expect("open laura.db");

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS beacon_hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kit_id TEXT NOT NULL,
            ip TEXT NOT NULL DEFAULT '',
            user_agent TEXT NOT NULL DEFAULT '',
            referrer TEXT NOT NULL DEFAULT '',
            created_at DATETIME NOT NULL DEFAULT (datetime('now'))
        )",
    )
    .execute(&db)
    .await
    .expect("create beacon_hits");
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_bh_kit ON beacon_hits(kit_id, created_at)")
        .execute(&db)
        .await
        .ok();

    // Passive threat sightings from host-side detection modules (lumen/umbra/relay).
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS threat_sightings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sense TEXT NOT NULL DEFAULT 'unknown',
            kind TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT 'low',
            summary TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            host TEXT NOT NULL DEFAULT '',
            created_at DATETIME NOT NULL DEFAULT (datetime('now'))
        )",
    )
    .execute(&db)
    .await
    .expect("create threat_sightings");
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_ts_sense ON threat_sightings(sense, created_at)",
    )
    .execute(&db)
    .await
    .ok();

    db
}

fn app(state: AppState) -> Router {
    Router::new()
        .route("/", get(|| async { "LAURA backend — see /beacon, /lookup" }))
        .route("/beacon/pixel.gif", get(beacon::pixel))
        .route("/lookup", get(lookup::form).post(lookup::show))
        .route("/threat", post(threat::report))
        .route("/internal/review", get(review::show))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    dotenvy::dotenv().ok();

    let db_path = std::env::var("DB_PATH").unwrap_or("laura.db".into());
    let review_token = std::env::var("REVIEW_TOKEN").unwrap_or_else(|_| {
        tracing::warn!("REVIEW_TOKEN not set — /internal/review is unreachable until it is");
        "".into()
    });
    // Fly sets Fly-Client-IP itself. Behind another proxy, name its header.
    let trusted_ip_header = std::env::var("TRUSTED_IP_HEADER")
        .ok()
        .or_else(|| std::env::var("FLY_APP_NAME").ok().map(|_| "fly-client-ip".into()));
    let bind = std::env::var("BIND").unwrap_or("0.0.0.0".into());

    let state = AppState {
        db: open_db(&db_path).await,
        review_token,
        trusted_ip_header,
        limit: Arc::default(),
    };

    let port: u16 = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(3000);
    let listener = tokio::net::TcpListener::bind((bind.as_str(), port)).await.unwrap();
    tracing::info!("LAURA backend listening on {}:{}", bind, port);
    let service = app(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service).await.unwrap();
}
