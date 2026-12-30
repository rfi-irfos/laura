//! Shared protections: kit ids, source address, rate limit.

use axum::http::HeaderMap;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
pub const MAX_PER_WINDOW: u32 = 30;

/// The public id inside the bait, derived from the owner's secret code.
/// docs/js/generator.js computes the same value.
pub fn kit_id_for(code: &str) -> String {
    Sha256::digest(code.as_bytes())
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Kits built before the code/id split used the UUID itself.
pub fn is_legacy_id(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

pub fn is_kit_id(s: &str) -> bool {
    (s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())) || is_legacy_id(s)
}

/// A header is only believed if a proxy in front of us is known to set it.
pub fn client_ip(headers: &HeaderMap, trusted: Option<&str>, peer: Option<SocketAddr>) -> String {
    trusted
        .and_then(|name| headers.get(name))
        .and_then(|v| v.to_str().ok())
        // the last entry is the one our own proxy appended
        .and_then(|s| s.rsplit(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| peer.map(|p| p.ip().to_string()))
        .unwrap_or_else(|| "unknown".to_string())
}

/// Fixed window per source address, held in memory.
#[derive(Default)]
pub struct RateLimit(Mutex<Option<(Instant, HashMap<String, u32>)>>);

impl RateLimit {
    pub fn allow(&self, key: &str) -> bool {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let (start, seen) = guard.get_or_insert_with(|| (now, HashMap::new()));
        if now.duration_since(*start) >= WINDOW {
            *start = now;
            seen.clear();
        }
        let n = seen.entry(key.to_string()).or_insert(0);
        *n = n.saturating_add(1);
        *n <= MAX_PER_WINDOW
    }
}
