use axum::{
    extract::{Form, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};
use chrono::{DateTime, Utc};

use std::collections::HashMap;

use crate::{guard, AppState};

fn page(body: &str) -> Html<String> {
    Html(format!(
        "<!DOCTYPE html><html lang=\"de\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>LAURA — lookup</title>\
        <style>body{{background:#0f172a;color:#f1f5f9;font-family:Georgia,serif;max-width:560px;margin:60px auto;padding:0 20px;line-height:1.7}}input,button{{font:inherit;padding:6px 10px;max-width:100%}}</style></head><body>\
        {body}\
        <form method=\"post\" action=\"/lookup\"><p><label>dein code<br><input name=\"code\" type=\"password\" size=\"38\" autocomplete=\"off\" required></label> <button>nachschauen</button></p></form></body></html>"
    ))
}

/// GET /lookup — the form. The code is sent by POST so that it does not
/// end up in proxy logs or browser history.
pub async fn form() -> Html<String> {
    page("")
}

/// POST /lookup — the woman's own private view of her kit. Shows only
/// whether/when it triggered, never the raw IP/user-agent recorded for a
/// hit — that stays inside /internal/review.
pub async fn show(State(state): State<AppState>, Form(params): Form<HashMap<String, String>>) -> Response {
    let code = params.get("code").map(|c| c.trim()).unwrap_or_default();
    let id = guard::kit_id_for(code);
    // Only pre-split codes (UUID form) may match a stored id directly.
    let legacy = if guard::is_legacy_id(code) { code } else { "" };
    let hits: Vec<(DateTime<Utc>,)> = match sqlx::query_as(
        "SELECT created_at FROM beacon_hits WHERE kit_id = ?1 OR kit_id = ?2 ORDER BY created_at DESC",
    )
    .bind(&id)
    .bind(legacy)
    .fetch_all(&state.db)
    .await
    {
        Ok(hits) => hits,
        Err(e) => {
            tracing::error!(error = %e, "lookup failed");
            return (StatusCode::SERVICE_UNAVAILABLE, "gerade nicht abrufbar, bitte später erneut").into_response();
        }
    };

    let body = if hits.is_empty() {
        "<p>noch nicht ausgelöst. das heißt entweder: alles ruhig, oder der köder wurde noch nicht geöffnet.</p>".to_string()
    } else {
        let rows = hits
            .iter()
            .map(|(t,)| format!("<li>{}</li>", t.format("%Y-%m-%d %H:%M UTC")))
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "<p><strong>{} mal ausgelöst.</strong> ein mensch bei RFI-IRFOS prüft jeden treffer, es passiert nichts automatisch.</p><ul>{}</ul>",
            hits.len(),
            rows
        )
    };

    page(&body).into_response()
}
