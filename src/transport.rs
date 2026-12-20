//! Retry only replayable requests before a response body reaches staging.
use prokrust_connector_sdk::{AttemptContext, Failure, Result};
use reqwest::{RequestBuilder, Response, StatusCode, header};
use std::time::{Duration, SystemTime};

use crate::unavailable;

fn wait_hint(response: &Response) -> Duration {
    let headers = response.headers();
    let standard = headers
        .get(header::RETRY_AFTER)
        .and_then(|v| {
            let value = v.to_str().ok()?;
            value
                .parse::<u64>()
                .map(Duration::from_secs)
                .ok()
                .or_else(|| {
                    httpdate::parse_http_date(value)
                        .ok()?
                        .duration_since(SystemTime::now())
                        .ok()
                })
        })
        .unwrap_or_default();
    let azure = headers
        .get("x-ms-retry-after-ms")
        .and_then(|h| h.to_str().ok()?.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or_default();
    standard.max(azure)
}

pub(crate) async fn send(request: RequestBuilder, context: &AttemptContext) -> Result<Response> {
    for attempt in 0..3 {
        let current = request.try_clone().ok_or_else(rejected)?;
        context.source_request()?;
        let delay = match current.send().await {
            Ok(response) => match response.status() {
                StatusCode::TOO_MANY_REQUESTS
                | StatusCode::REQUEST_TIMEOUT
                | StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT => wait_hint(&response),
                _ => return Ok(response),
            },
            Err(e) if e.is_builder() => return Err(rejected()),
            Err(_) => Duration::ZERO,
        };
        if attempt == 2 || delay > Duration::from_secs(5) {
            return Err(
                unavailable().retryable(delay.as_millis().clamp(1000, u32::MAX as u128) as u32)
            );
        }
        let backoff = Duration::from_millis((250 << attempt) + rand::random_range(0..125));
        tokio::time::sleep(delay.max(backoff)).await;
    }
    Err(unavailable())
}

pub(crate) fn rejected() -> Failure {
    Failure::invalid(
        "SOURCE_REQUEST_REJECTED",
        "Azure Data Lake rejected the request or returned an unexpected response",
    )
}
