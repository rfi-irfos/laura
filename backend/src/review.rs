use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use std::collections::HashMap;

use crate::AppState;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The token is the password of HTTP Basic auth, never part of the URL.
fn authorized(headers: &HeaderMap, token: &str) -> bool {
    !token.is_empty()
        && headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Basic "))
            .and_then(|v| STANDARD.decode(v).ok())
            .and_then(|v| String::from_utf8(v).ok())
            .is_some_and(|v| v.split_once(':').is_some_and(|(_, pass)| pass == token))
}

/// GET /internal/review[?kit=<id>&page=<n>] — RFI-IRFOS-only, everything a
/// human needs to decide whether a hit is worth acting on. 500 rows per
/// page, so older hits stay reachable however many came after them.
pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&headers, &state.review_token) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"laura review\"")],
            "unauthorized",
        )
            .into_response();
    }
    let kit_filter = params.get("kit").cloned().unwrap_or_default();
    let page: i64 = params.get("page").and_then(|p| p.parse().ok()).unwrap_or(0);
    let offset = page.clamp(0, 1_000_000) * 500;

    let hits: Vec<(String, String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT kit_id, ip, user_agent, referrer, created_at FROM beacon_hits WHERE ?1 = '' OR kit_id = ?1 \
         ORDER BY created_at DESC, id DESC LIMIT 500 OFFSET ?2",
    )
    .bind(&kit_filter)
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let rows = hits
        .iter()
        .map(|(kit, ip, ua, referrer, t)| {
            format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                t.format("%Y-%m-%d %H:%M UTC"),
                esc(kit),
                esc(ip),
                esc(ua),
                esc(referrer)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    // Passive threat sightings from the detection modules (lumen/umbra/relay).
    let threats: Vec<(String, String, String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT sense, kind, severity, summary, host, created_at FROM threat_sightings \
         ORDER BY created_at DESC, id DESC LIMIT 500 OFFSET ?1",
    )
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let threat_rows = threats
        .iter()
        .map(|(sense, kind, sev, summary, host, t)| {
            format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                t.format("%Y-%m-%d %H:%M UTC"),
                esc(sense),
                esc(kind),
                esc(sev),
                esc(summary),
                esc(host)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    Html(format!(
        "<!DOCTYPE html><html lang=\"de\"><head><meta charset=\"utf-8\"><title>LAURA — internal review</title>\
        <style>body{{background:#0b0b0b;color:#ddd;font-family:monospace;font-size:13px;margin:24px}}\
        table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #333;padding:6px 10px;text-align:left}}\
        code{{color:#7fdbff}}h2{{color:#f59e0b;margin-top:32px}}</style></head><body>\
        <h2>beacon hits ({} auf dieser seite, ältere: ?page=1)</h2>\
        <table><tr><th>zeit</th><th>kit</th><th>ip</th><th>user-agent</th><th>referrer</th></tr>{}</table>\
        <h2>threat sightings ({} auf dieser seite)</h2>\
        <table><tr><th>zeit</th><th>sense</th><th>kind</th><th>severity</th><th>summary</th><th>host</th></tr>{}</table>\
        </body></html>",
        hits.len(),
        rows,
        threats.len(),
        threat_rows
    ))
    .into_response()
}
