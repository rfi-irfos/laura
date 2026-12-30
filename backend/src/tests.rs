use crate::{app, guard, open_db, AppState};
use axum::{body::Body, http::Request, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::sync::Arc;
use tower::ServiceExt;

const CODE: &str = "3f2b8c1e-9a4d-4e7b-8c21-5d6f7a8b9c0d";

async fn setup(name: &str) -> (Router, AppState) {
    let path = std::env::temp_dir().join(format!("laura-{}-{name}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let state = AppState {
        db: open_db(path.to_str().unwrap()).await,
        review_token: "s3cret".into(),
        trusted_ip_header: None,
        limit: Arc::default(),
    };
    (app(state.clone()), state)
}

async fn send(router: &Router, req: Request<Body>) -> (u16, String) {
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

fn lookup(code: &str) -> Request<Body> {
    Request::post("/lookup")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("code={code}")))
        .unwrap()
}

#[test]
fn kit_id_matches_browser_derivation() {
    // sha256("abc"), first 16 bytes
    assert_eq!(guard::kit_id_for("abc"), "ba7816bf8f01cfea414140de5dae2223");
}

#[tokio::test]
async fn only_the_code_opens_the_lookup() {
    let (router, _) = setup("lookup").await;
    let id = guard::kit_id_for(CODE);
    assert_eq!(send(&router, get(&format!("/beacon/pixel.gif?kit={id}"))).await.0, 200);
    assert!(send(&router, lookup(CODE)).await.1.contains("1 mal"));
    // whoever holds the bait knows the id, and that must not be enough
    assert!(!send(&router, lookup(&id)).await.1.contains("1 mal"));
}

#[tokio::test]
async fn old_kits_can_still_be_looked_up() {
    let (router, _) = setup("legacy").await;
    send(&router, get(&format!("/beacon/pixel.gif?kit={CODE}"))).await;
    assert!(send(&router, lookup(CODE)).await.1.contains("1 mal"));
}

#[tokio::test]
async fn invented_ids_are_not_stored_and_floods_are_limited() {
    let (router, state) = setup("limit").await;
    send(&router, get("/beacon/pixel.gif?kit=nonsense")).await;
    let id = guard::kit_id_for(CODE);
    let mut last = 0;
    for _ in 0..guard::MAX_PER_WINDOW + 5 {
        last = send(&router, get(&format!("/beacon/pixel.gif?kit={id}"))).await.0;
    }
    assert_eq!(last, 429);
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM beacon_hits")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert!(n <= guard::MAX_PER_WINDOW as i64);
}

#[tokio::test]
async fn invented_forwarding_headers_are_ignored() {
    let (router, state) = setup("ip").await;
    let req = Request::get(format!("/beacon/pixel.gif?kit={CODE}"))
        .header("x-forwarded-for", "1.2.3.4")
        .header("fly-client-ip", "5.6.7.8")
        .body(Body::empty())
        .unwrap();
    send(&router, req).await;
    let (ip,): (String,) = sqlx::query_as("SELECT ip FROM beacon_hits")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(ip, "unknown");
}

#[tokio::test]
async fn review_token_only_works_as_password() {
    let (router, _) = setup("review").await;
    assert_eq!(send(&router, get("/internal/review?token=s3cret")).await.0, 401);
    let auth = format!("Basic {}", STANDARD.encode("rfi:s3cret"));
    let req = Request::get("/internal/review")
        .header("authorization", auth)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&router, req).await.0, 200);
}

#[tokio::test]
async fn database_errors_are_not_reported_as_success() {
    let (router, state) = setup("dberr").await;
    sqlx::query("DROP TABLE beacon_hits").execute(&state.db).await.unwrap();
    assert_eq!(send(&router, get(&format!("/beacon/pixel.gif?kit={CODE}"))).await.0, 503);
}
