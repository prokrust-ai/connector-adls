//! Keep credentials out of the serialized connection, source view and error details.
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use prokrust_connector_sdk::{
    AttemptContext, Failure, Result, RuntimeSettings, provider_config, source_config,
};
use reqwest::{Client, header::HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::{fs, io::AsyncReadExt};

use crate::{Adls, CONNECTION_SCHEMA, invalid_config};

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub(crate) account_name: String,
    pub(crate) file_system: String,
    pub(crate) tenant_id: String,
    pub(crate) client_id: String,
    pub(crate) files: Vec<String>,
    pub(crate) auth_mode: AuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credentials_secret_ref: Option<SecretRef>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub(crate) enum AuthMode {
    Federation,
    ClientSecret,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SecretRef {
    name: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    bindings: Vec<Binding>,
    audience: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    workspace: String,
    spec: Config,
}

impl Policy {
    pub(crate) fn admit(&self, workspace: &str, config: &Config) -> Result<()> {
        let schema: serde_json::Value =
            serde_json::from_str(CONNECTION_SCHEMA).map_err(|_| invalid_config())?;
        if workspace.is_empty()
            || !jsonschema::validator_for(&schema)
                .map_err(|_| invalid_config())?
                .is_valid(&serde_json::to_value(config).map_err(|_| invalid_config())?)
            || !self
                .bindings
                .iter()
                .any(|b| b.workspace == workspace && b.spec == *config)
            || (config.auth_mode == AuthMode::Federation
                && self.audience != "api://AzureADTokenExchange")
            || config.credentials_secret_ref.as_ref().is_some_and(|s| {
                s.name.starts_with("connector-")
                    || s.name.starts_with("prokrust-connector-runtime-artifact-")
                    || matches!(
                        s.name.as_str(),
                        "prokrust-connector-planner-tls" | "prokrust-connector-executor-tls"
                    )
            })
        {
            return Err(invalid_config());
        }
        Ok(())
    }
}

impl Adls {
    pub fn from_environment() -> Result<Self> {
        let config: Config = source_config()?;
        let runtime: RuntimeSettings = serde_json::from_str(
            &std::env::var("PROKRUST_CONNECTOR_RUNTIME_JSON").map_err(|_| invalid_config())?,
        )
        .map_err(|_| invalid_config())?;
        provider_config::<Policy>()?.admit(&runtime.identity.connection.namespace, &config)?;
        let root = match config.auth_mode {
            AuthMode::Federation => "/var/run/prokrust/connector/source-identity",
            AuthMode::ClientSecret => "/etc/prokrust/connector/source",
        };
        Self::new(config, PathBuf::from(root))
    }
}

async fn field(directory: &Path, name: &str, max: usize) -> Result<String> {
    let path = directory.join(name);
    let meta = fs::symlink_metadata(&path).await.map_err(|_| invalid())?;
    if !meta.is_file() || meta.len() > (max + 2) as u64 {
        return Err(invalid());
    }
    let mut value = String::new();
    fs::File::open(path)
        .await
        .map_err(|_| invalid())?
        .take((max + 3) as u64)
        .read_to_string(&mut value)
        .await
        .map_err(|_| invalid())?;
    let value = value.trim_end_matches(['\n', '\r']);
    if value.is_empty() || value.len() > max {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

pub(crate) struct Credentials {
    root: PathBuf,
    cache: Mutex<Option<Access>>,
}

struct Access {
    projection: PathBuf,
    authorization: HeaderValue,
    refresh: Instant,
}

#[derive(Deserialize)]
struct Token {
    token_type: String,
    expires_in: u64,
    access_token: String,
}

impl Credentials {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self {
            root,
            cache: Mutex::new(None),
        }
    }

    async fn projection(&self) -> Result<PathBuf> {
        let generation = fs::read_link(self.root.join("..data"))
            .await
            .map_err(|_| invalid())?;
        if !matches!(generation.components().next(), Some(Component::Normal(name)) if name==generation.as_os_str())
        {
            return Err(invalid());
        }
        let path = self.root.join(generation);
        if !fs::symlink_metadata(&path)
            .await
            .map_err(|_| invalid())?
            .is_dir()
        {
            return Err(invalid());
        }
        Ok(path)
    }

    pub(crate) async fn invalidate(&self, rejected: &HeaderValue) {
        let mut cached = self.cache.lock().await;
        if cached
            .as_ref()
            .is_some_and(|value| value.authorization == *rejected)
        {
            *cached = None;
        }
    }

    pub(crate) async fn authorize(
        &self,
        config: &Config,
        client: &Client,
        context: &AttemptContext,
    ) -> Result<HeaderValue> {
        let mut cached = self.cache.lock().await;
        context.check()?;
        let path = self.projection().await?;
        let start = Instant::now();
        if let Some(token) = cached.as_ref()
            && token.projection == path
            && token.refresh > start
        {
            return Ok(token.authorization.clone());
        }
        *cached = None;
        let secret = credential(config, &path).await?;
        let mut params = vec![
            ("grant_type", "client_credentials"),
            ("scope", "https://storage.azure.com/.default"),
            ("client_id", config.client_id.as_str()),
        ];
        match config.auth_mode {
            AuthMode::Federation => {
                params.push((
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ));
                params.push(("client_assertion", &secret));
            }
            AuthMode::ClientSecret => params.push(("client_secret", &secret)),
        }
        let request = client
            .post(format!(
                "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
                config.tenant_id
            ))
            .form(&params)
            .timeout(Duration::from_secs(15));
        drop(secret);
        let mut response = crate::transport::send(request, context).await?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(invalid());
        }
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| crate::unavailable())? {
            context.source_bytes(chunk.len() as u64)?;
            if data.len() + chunk.len() > 65536 {
                return Err(invalid());
            }
            data.extend_from_slice(&chunk);
        }
        let token: Token = serde_json::from_slice(&data).map_err(|_| invalid())?;
        if !token.token_type.eq_ignore_ascii_case("bearer")
            || token.expires_in <= 60
            || self.projection().await? != path
        {
            return Err(invalid());
        }
        let refresh = start + Duration::from_secs(token.expires_in.min(3600) - 60);
        if refresh <= Instant::now() {
            return Err(invalid());
        }
        let authorization = bearer(&token.access_token)?;
        *cached = Some(Access {
            projection: path,
            authorization: authorization.clone(),
            refresh,
        });
        Ok(authorization)
    }
}

pub(crate) async fn credential(config: &Config, projection: &Path) -> Result<String> {
    match config.auth_mode {
        AuthMode::Federation => {
            let token = field(projection, "token", 16384).await?;
            if token.split('.').count() != 3
                || token.split('.').any(str::is_empty)
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                return Err(invalid());
            }
            Ok(token)
        }
        AuthMode::ClientSecret => {
            for (name, expected) in [
                ("accountName", &config.account_name),
                ("fileSystem", &config.file_system),
                ("tenantId", &config.tenant_id),
                ("clientId", &config.client_id),
            ] {
                if field(projection, name, 128).await? != *expected {
                    return Err(invalid());
                }
            }
            let secret = field(projection, "clientSecret", 4096).await?;
            if secret.contains(char::is_control) {
                return Err(invalid());
            }
            Ok(secret)
        }
    }
}

fn bearer(token: &str) -> Result<HeaderValue> {
    if token.is_empty()
        || token.len() > 32768
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
    {
        return Err(invalid());
    }
    let mut h = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| invalid())?;
    h.set_sensitive(true);
    Ok(h)
}

fn invalid() -> Failure {
    Failure::denied(
        "ADLS credential projection or Microsoft Entra token is invalid for this binding",
    )
}
