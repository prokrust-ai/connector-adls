# Prokrust Azure Data Lake Storage Gen2 connector

Read a specific CSV or Parquet file from an Azure Data Lake Storage Gen2
filesystem. The provider registers `AdlsConnection` in
`azure.sources.prokrust.ai/v1beta1` with provider ID `prokrust.ai/adls`.
File paths are allowlisted by the installation. Each scan pins one ETag
and streams the original file into Prokrust staging.

## Set up the reader

1. Enable hierarchical namespace on the storage account. Use a Microsoft
   Entra application or a federated managed identity with read access to
   the approved files. Scope the
   [Storage Blob Data Reader role](https://learn.microsoft.com/en-us/azure/storage/blobs/authorize-access-azure-active-directory)
   to the filesystem if all files there are in scope. For finer access,
   configure [directory and file ACLs](https://learn.microsoft.com/en-us/azure/storage/blobs/data-lake-storage-access-control)
   including traversal access on parent directories. Avoid broader data
   role assignments when relying on ACLs.
2. Choose a credential method below. For each workspace, have the installer
   put the exact connection spec under `providerConfig.bindings`. The
   provider checks workspace, storage account, filesystem, tenant, client
   identity, credential mode, Secret reference and exact file list.
   Limit who can create connections and edit Secrets.
3. Install the matching CRD and [controller chart](charts/connector-adls/README.md)
   with the verified release values, workspace access, egress and staging
   credentials. The example overlays cover only the source settings.
4. Replace example identifiers with your own values, apply the corresponding
   connection, probe it and inspect each file. The connection spec is
   immutable. To change the file list, create a new connection.

### Kubernetes workload identity

Configure a federated identity credential in Microsoft Entra for the cluster
issuer, the exact workspace ServiceAccount subject and audience
`api://AzureADTokenExchange`. The example subject is
`system:serviceaccount:analytics:prokrust-connector-runtime-adls`.
Use separate workspace identities for independent access scopes. Install the
[federation overlay](examples/install-federation.yaml) and apply the
[federated connection](examples/retail-federation.json). The controller
projects a rotating ServiceAccount token. The runtime exchanges that
assertion for a short-lived Azure Storage token using the
[client credentials flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow).
Federation forbids `credentialsSecretRef`.

### Application client secret

Use the [client secret overlay](examples/install-client-secret.yaml) and
the [client secret connection](examples/retail-client-secret.json).
Supply a same-namespace Secret named `adls-reader` through your secret
manager. Set `accountName`, `fileSystem`, `tenantId` and `clientId` to
the exact values in the connection. Set `clientSecret` to the application
secret value. Keep source and staging credentials separate.

The runtime binds cached tokens to the projected volume generation.
It refreshes before expiry and after credential rotation. No authentication
mode falls back to another. The only credential endpoint is the configured
tenant under `login.microsoftonline.com`. Data requests use only the
approved account under `dfs.core.windows.net`. This release supports
Azure public cloud and direct HTTPS connections.

## Select and scan files

The [example selector](examples/selector.json) uses a filesystem-relative
path. Keep between 1 and 64 unique paths in `files`. Use exact case and
the lowercase extension `.csv` or `.parquet`. Use up to 512 ASCII characters.
Each segment starts with a letter, digit or underscore. Subsequent characters
may also include hyphen, dot and equals for partitioned layouts.
Directories, wildcard paths, URLs, traversal and query strings are rejected.

Browse returns the configured list without enumerating storage. Probe checks
the first path. Inspect checks the selected file and reports its format and
size. Planning reads [path properties](https://learn.microsoft.com/en-us/rest/api/storageservices/datalakestoragegen2/path/get-properties)
and pins the ETag and size. Staging issues a
[conditional read](https://learn.microsoft.com/en-us/rest/api/storageservices/datalakestoragegen2/path/read)
with `If-Match`, requires a complete response and verifies the returned
ETag and byte count. The SDK computes SHA-256 while staging.
Overwrites or deletions invalidate the plan. Replan explicitly to read a
new version. Separate files have independent snapshots.

Request and source byte budgets include identity exchanges. Leave room
for up to 64 KiB of token response on a cold replica. The runtime retries
transient failures up to three attempts per request before streaming,
with jitter and server delay hints. A failed stream requires a new attempt
against the same pin. Full-file reads do not support column projection,
source row budgets or hard billing limits.

## Verify

Run `sh scripts/check.sh` for Rust, registry schema compatibility, Helm,
reference and admission checks. Local TLS fixtures exercise both Entra
flows, retries, credential rotation, ETag mismatches and complete staging
through the connector SDK.

For a live test in an isolated filesystem, upload the four
[UCI Retail files](https://github.com/prokrust-ai/datasets/tree/e78434217f72860a6c3c2ba698de0693d5b42c9a/uci-retail/v1)
under the example paths. Inspect and scan each file. Compare the staged
byte counts and SHA-256 values to the manifest. Repeat with the second
authentication method. Overwrite a disposable test file between planning and
staging to confirm the old plan fails.

Licensed under Apache-2.0.
