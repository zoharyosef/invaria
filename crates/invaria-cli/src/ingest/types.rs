use serde::{Deserialize, Serialize};

/// Unified internal representation of a recorded HTTP request/response pair
/// produced identically by HAR 1.2 and Playwright `trace.zip` parsers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedExchange {
    /// Zero-based sequential index after filtering noise.
    pub index: usize,
    /// Uppercase HTTP method (e.g. `GET`, `POST`).
    pub method: String,
    /// Full recorded URL.
    pub url: String,
    /// Raw URL path (e.g. `/api/invoices/550e8400-e29b-41d4-a716-446655440000`).
    pub path: String,
    /// Normalized path with dynamic IDs replaced (`{uuid}`, `{ulid}`, `{id}`).
    pub normalized_path: String,
    /// Optional raw query string without leading `?`.
    pub query: Option<String>,
    /// Recorded request headers as `(name, value)` pairs.
    pub request_headers: Vec<(String, String)>,
    /// Optional recorded request body text.
    pub request_body: Option<String>,
    /// Recorded HTTP response status code.
    pub response_status: u16,
    /// Recorded response headers as `(name, value)` pairs.
    pub response_headers: Vec<(String, String)>,
    /// Optional recorded response body text.
    pub response_body: Option<String>,
}
