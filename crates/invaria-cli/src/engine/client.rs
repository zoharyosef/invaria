use std::sync::Arc;
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use reqwest::redirect::Policy;
use url::Url;

use crate::error::{InvariaError, Result};
use crate::guard::safety::SafetyGate;

/// Captured HTTP response from [`SafeHttpClient`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Safe outbound HTTP/1.1 + HTTP/2 client backed by `rustls` whose single
/// send choke point enforces [`SafetyGate`].
pub struct SafeHttpClient {
    client: reqwest::Client,
    safety_gate: Arc<SafetyGate>,
}

impl SafeHttpClient {
    /// Construct a new [`SafeHttpClient`] with disabled automatic redirects and configured timeout.
    pub fn new(safety_gate: Arc<SafetyGate>, timeout_ms: u64) -> Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_millis(timeout_ms))
            .build()
            .map_err(|err| InvariaError::Network(format!("failed to build HTTP client: {err}")))?;

        Ok(Self {
            client,
            safety_gate,
        })
    }

    /// Build a [`reqwest::Request`] after checking host allowlist and method policy.
    pub fn build_request(
        &self,
        method: &Method,
        url: &Url,
        headers: &[(String, String)],
        body: Option<&str>,
        allow_mutations: bool,
    ) -> Result<reqwest::Request> {
        self.safety_gate
            .check_url_and_method(url, method, allow_mutations)?;

        let mut header_map = HeaderMap::new();
        for (name, value) in headers {
            let Ok(hname) = HeaderName::from_bytes(name.trim().as_bytes()) else {
                continue;
            };
            let Ok(hval) = HeaderValue::from_str(value) else {
                continue;
            };
            header_map.insert(hname, hval);
        }

        let mut builder = self
            .client
            .request(method.clone(), url.clone())
            .headers(header_map);
        if let Some(payload) = body
            && !payload.is_empty()
        {
            builder = builder.body(payload.to_string());
        }

        builder.build().map_err(|err| {
            InvariaError::Network(format!(
                "failed to construct HTTP request for '{url}': {err}"
            ))
        })
    }

    /// Single steady-state send choke point: enforces [`SafetyGate::check_and_wait`] before opening a socket.
    pub async fn send(
        &self,
        method: &Method,
        url: &Url,
        headers: &[(String, String)],
        body: Option<&str>,
        allow_mutations: bool,
    ) -> Result<HttpResponse> {
        self.safety_gate
            .check_and_wait(url, method, allow_mutations)
            .await?;

        let request = self.build_request(method, url, headers, body, allow_mutations)?;
        self.execute_request(request).await
    }

    /// Execute a pre-built request inside a synchronized concurrency burst after verifying
    /// `SafetyGate::check_burst_allowed`.
    pub async fn send_burst_request(
        &self,
        request: reqwest::Request,
        concurrency: usize,
        allow_mutations: bool,
    ) -> Result<HttpResponse> {
        self.safety_gate.check_burst_allowed(
            request.url(),
            request.method(),
            concurrency,
            allow_mutations,
        )?;
        self.execute_request(request).await
    }

    /// Warm up the connection pool to `base_url` through `SafetyGate`.
    pub async fn warm_up(&self, base_url: &Url) -> Result<()> {
        self.safety_gate
            .check_and_wait(base_url, &Method::GET, false)
            .await?;
        let _ = self.client.get(base_url.clone()).send().await;
        Ok(())
    }

    async fn execute_request(&self, request: reqwest::Request) -> Result<HttpResponse> {
        let url_display = request.url().to_string();
        let response = self.client.execute(request).await.map_err(|err| {
            InvariaError::Network(format!("HTTP request to '{url_display}' failed: {err}"))
        })?;

        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let body_bytes = response.bytes().await.map_err(|err| {
            InvariaError::Network(format!(
                "failed to read response body from '{url_display}': {err}"
            ))
        })?;
        let body = String::from_utf8_lossy(&body_bytes).into_owned();

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}
