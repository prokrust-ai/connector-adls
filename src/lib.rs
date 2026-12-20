//! Immutable, file-scoped Azure Data Lake Storage Gen2 connector.
mod auth;
mod transport;

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use connectrpc::ErrorCode;
use prokrust_connector_sdk::protocol::sha256_hex;
use prokrust_connector_sdk::wire::*;
use prokrust_connector_sdk::{
    AttemptContext, ByteStream, Failure, OriginalInput, OutputWriter, PartitionWriter,
    PartitionedSource, PlanDefinition, Result, SelectorSchemas, SourceDiscovery, make_selector,
    now,
};
use reqwest::{Client, Method, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub const CAPABILITIES: &[&str] = &[
    "atomic-source-snapshot",
    "browse",
    "inspect",
    "original-files",
    "probe",
    "source-byte-budget",
    "source-request-budget",
    "staged-byte-budget",
];
pub const SELECTOR_SCHEMA: &str = include_str!("../descriptor/selector-v1.json");
pub const CONNECTION_SCHEMA: &str = include_str!("../descriptor/connection-v1.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    path: String,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Pin {
    version: u8,
    etag: String,
    bytes: u64,
}

impl Pin {
    fn decode(response: &Response, require_type: bool) -> Result<Self> {
        let headers = response.headers();
        if response.status() != StatusCode::OK
            || headers.contains_key(header::CONTENT_RANGE)
            || headers
                .get(header::CONTENT_ENCODING)
                .is_some_and(|h| h != "identity")
            || headers
                .get("x-ms-resource-type")
                .map_or(require_type, |h| h != "file")
        {
            return Err(changed());
        }
        let raw = headers
            .get(header::ETAG)
            .and_then(|h| h.to_str().ok())
            .ok_or_else(changed)?;
        let bytes = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|h| h.to_str().ok()?.parse::<u64>().ok())
            .ok_or_else(changed)?;
        Ok(Self {
            version: 1,
            etag: etag(raw)?,
            bytes,
        })
    }

    fn descriptor(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| changed())
    }
}

// DFS can return an unquoted Azure hexadecimal tag. If-Match requires quotes.
fn etag(value: &str) -> Result<String> {
    let tag = if let Some(tag) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        tag
    } else if value
        .strip_prefix("0x")
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        value
    } else {
        return Err(changed());
    };
    if tag.is_empty()
        || tag.len() > 128
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
    {
        return Err(changed());
    }
    Ok(format!("\"{tag}\""))
}

pub struct Adls {
    config: auth::Config,
    client: Client,
    credentials: auth::Credentials,
}

impl Adls {
    fn new(config: auth::Config, root: PathBuf) -> Result<Self> {
        let builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(30))
            .user_agent(concat!("ProkrustAdls/", env!("CARGO_PKG_VERSION")));
        Ok(Self {
            config,
            client: builder.build().map_err(|_| invalid_config())?,
            credentials: auth::Credentials::new(root),
        })
    }

    pub fn schemas() -> Result<SelectorSchemas> {
        SelectorSchemas::new([("v1", SELECTOR_SCHEMA)])
    }

    fn file(&self, path: &str) -> Result<&str> {
        self.config
            .files
            .iter()
            .find(|p| p.as_str() == path)
            .map(String::as_str)
            .ok_or_else(invalid_selection)
    }

    fn select(&self, selector: &Selector) -> Result<&str> {
        let s: Selection =
            serde_json::from_slice(&selector.canonical_json).map_err(|_| invalid_selection())?;
        self.file(&s.path)
    }

    fn locator(&self, path: &str) -> String {
        format!(
            "https://{}.dfs.core.windows.net/{}/{}",
            self.config.account_name, self.config.file_system, path
        )
    }

    fn restore(&self, path: &str, view: &SourceView) -> Result<Pin> {
        if view.consistency.as_known() != Some(Consistency::AtomicSourceSnapshot)
            || view.source_identity != self.locator(path)
            || view.expires_at.as_option().is_some()
            || view.snapshot_descriptor.len() > 512
        {
            return Err(changed());
        }
        let pin: Pin = serde_json::from_slice(&view.snapshot_descriptor).map_err(|_| changed())?;
        if pin.version != 1
            || etag(&pin.etag)? != pin.etag
            || pin.descriptor()? != view.snapshot_descriptor
        {
            return Err(changed());
        }
        Ok(pin)
    }

    async fn request(
        &self,
        path: &str,
        method: Method,
        expected: Option<&Pin>,
        context: &AttemptContext,
    ) -> Result<(Pin, Response)> {
        let authorization = self
            .credentials
            .authorize(&self.config, &self.client, context)
            .await?;
        if method == Method::GET {
            context.require_source_capacity(expected.ok_or_else(changed)?.bytes)?;
        }
        let mut request = self
            .client
            .request(method.clone(), self.locator(path))
            .header(header::AUTHORIZATION, authorization.clone())
            .header(header::ACCEPT_ENCODING, "identity")
            .header("x-ms-version", "2023-11-03")
            .header("x-ms-date", httpdate::fmt_http_date(SystemTime::now()));
        if let Some(pin) = expected {
            request = request.header(header::IF_MATCH, &pin.etag);
        }
        let response = transport::send(request, context).await?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => {
                self.credentials.invalidate(&authorization).await;
                return Err(Failure::denied("Azure rejected the Microsoft Entra token"));
            }
            StatusCode::FORBIDDEN => return Err(Failure::denied("Azure denied file access")),
            StatusCode::NOT_FOUND if expected.is_none() => {
                return Err(Failure::new(
                    ErrorCode::NotFound,
                    "SOURCE_NOT_FOUND",
                    "Azure Data Lake file not found",
                ));
            }
            StatusCode::NOT_FOUND | StatusCode::PRECONDITION_FAILED => return Err(changed()),
            _ => return Err(transport::rejected()),
        }
        let pin = Pin::decode(&response, method == Method::HEAD)?;
        if expected.is_some_and(|expected| expected != &pin) {
            return Err(changed());
        }
        Ok((pin, response))
    }

    async fn view(
        &self,
        path: &str,
        required: Option<&SourceView>,
        context: &AttemptContext,
    ) -> Result<(SourceView, Pin)> {
        let expected = required.map(|v| self.restore(path, v)).transpose()?;
        let (pin, _) = self
            .request(path, Method::HEAD, expected.as_ref(), context)
            .await?;
        let view = match required {
            Some(v) => v.clone(),
            None => SourceView {
                consistency: Consistency::AtomicSourceSnapshot.into(),
                source_identity: self.locator(path),
                snapshot_descriptor: pin.descriptor()?,
                resolved_at: now().into(),
                ..Default::default()
            },
        };
        Ok((view, pin))
    }
}

fn stream(mut response: Response, mut remaining: u64, context: &AttemptContext) -> ByteStream<'_> {
    Box::pin(async_stream::try_stream! {
        while let Some(chunk)=response.chunk().await.map_err(|_|unavailable())?{
            let n=chunk.len() as u64;
            context.source_bytes(n)?;
            remaining=remaining.checked_sub(n).ok_or_else(changed)?;
            yield chunk;
        }
        if remaining!=0{Err(changed())?;}
    })
}

fn format(path: &str) -> &'static str {
    if path.ends_with(".parquet") {
        "parquet"
    } else {
        "csv"
    }
}

fn invalid_selection() -> Failure {
    Failure::invalid(
        "SOURCE_SELECTION_INVALID",
        "Expected an exact path from the ADLS file allowlist",
    )
}
fn invalid_config() -> Failure {
    Failure::invalid(
        "SOURCE_CONFIG_INVALID",
        "ADLS configuration is invalid or outside the installation binding",
    )
}
fn unavailable() -> Failure {
    Failure::unavailable(
        "SOURCE_UNAVAILABLE",
        "Azure Data Lake or Microsoft Entra request failed or was rate limited",
    )
}
fn changed() -> Failure {
    Failure::new(
        ErrorCode::FailedPrecondition,
        "SOURCE_CHANGED",
        "The ADLS file identity, ETag or size changed, replan this scan",
    )
}

#[async_trait]
impl SourceDiscovery for Adls {
    async fn probe(&self, context: &AttemptContext) -> Result<ProbeConnectionResponse> {
        self.request(&self.config.files[0], Method::HEAD, None, context)
            .await?;
        Ok(ProbeConnectionResponse {
            usable: true,
            ..Default::default()
        })
    }

    async fn browse(
        &self,
        parent: Option<&Selector>,
        page_size: u32,
        cursor: Bytes,
        context: &AttemptContext,
    ) -> Result<BrowseSourcesResponse> {
        context.check()?;
        if let Some(selector) = parent {
            self.select(selector)?;
            return Ok(BrowseSourcesResponse::default());
        }
        let files = &self.config.files;
        let offset = match cursor.as_ref() {
            [] => 0,
            [n] if (*n as usize) < files.len() => *n as usize,
            _ => {
                return Err(Failure::invalid(
                    "PAGE_TOKEN_INVALID",
                    "Invalid ADLS file index",
                ));
            }
        };
        let end = (offset + page_size.max(1) as usize).min(files.len());
        let mut entries = Vec::new();
        for path in &files[offset..end] {
            entries.push(SourceEntry {
                display_name: path.clone(),
                category: "file".into(),
                selector: make_selector("v1", &json!({"path":path}))?.into(),
                selectable: true,
                ..Default::default()
            })
        }
        Ok(BrowseSourcesResponse {
            entries,
            next_page_token: if end < files.len() {
                vec![end as u8]
            } else {
                vec![]
            },
            ..Default::default()
        })
    }

    async fn inspect(
        &self,
        selector: &Selector,
        context: &AttemptContext,
    ) -> Result<InspectSourceResponse> {
        let path = self.select(selector)?;
        let (pin, _) = self.request(path, Method::HEAD, None, context).await?;
        Ok(InspectSourceResponse {
            detected_formats: vec![format(path).into()],
            metadata: SourceMetadata {
                estimated_bytes: Some(pin.bytes),
                estimated_objects: Some(1),
                observed_at: now().into(),
                basis: "adls-path-properties".into(),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        })
    }
}

#[async_trait]
impl PartitionedSource for Adls {
    async fn plan(
        &self,
        input: &ExecutionInput,
        partitions: &mut PartitionWriter,
        context: &AttemptContext,
    ) -> Result<PlanDefinition> {
        context.check()?;
        let options = &input.planning_options;
        if !options
            .accepted_consistency
            .contains(&Consistency::AtomicSourceSnapshot.into())
        {
            return Err(Failure::invalid(
                "SOURCE_VIEW_UNSUPPORTED",
                "ADLS requires an atomic single-file snapshot",
            ));
        }
        if !options.projected_source_fields.is_empty() {
            return Err(Failure::invalid(
                "PROJECTION_UNSUPPORTED",
                "ADLS scans return complete original files",
            ));
        }
        let path = self.select(&input.selector)?;
        let (source_view, pin) = self
            .view(path, options.required_source_view.as_option(), context)
            .await?;
        partitions
            .append(path.to_owned(), Some(pin.bytes), None)
            .await?;
        Ok(PlanDefinition {
            source_view,
            output_kind: OutputKind::OriginalFiles,
            schema: None,
            max_parallelism: 1,
            release_descriptor: Bytes::new(),
            projected_source_fields: vec![],
        })
    }

    async fn stage(
        &self,
        plan: &ScanPlan,
        partition: &Partition,
        output: &mut OutputWriter,
        context: &AttemptContext,
    ) -> Result<()> {
        let path = std::str::from_utf8(&partition.read_descriptor).map_err(|_| changed())?;
        let path = self.file(path).map_err(|_| changed())?;
        if partition.ordinal != 0 || plan.partition_count != 1 {
            return Err(changed());
        }
        let pin = self.restore(path, &plan.source_view)?;
        context.require_source_capacity(pin.bytes)?;
        let (_, response) = self.request(path, Method::GET, Some(&pin), context).await?;
        let locator = self.locator(path);
        let input = OriginalInput {
            source: SourceObject {
                source_id: sha256_hex(format!("{locator}\0{}", pin.etag).as_bytes()),
                original_locator: locator,
                version: pin.etag,
                original_size_bytes: Some(pin.bytes),
                ..Default::default()
            },
            format: format(path).into(),
            compression: "none".into(),
        };
        output
            .original(input, stream(response, pin.bytes, context))
            .await
    }

    async fn release(&self, _input: &ExecutionInput, _plan: Option<&ScanPlan>) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
