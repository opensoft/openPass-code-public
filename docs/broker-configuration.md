# Portable broker configuration

Run the [local synthetic broker](../README.md#credential-broker) to see the
working configuration assembled with disposable values in
`tests/qualification/run-pilot.ts`. The runner supplies its own local identity
provider, signing keys, custody fixture, and status service.

The broker process reads `OPENPASS_HOST`, `OPENPASS_PORT`, and
`OPENPASS_DB_PATH` from the environment or the local `.env` file. Use the
IPv4 loopback host and a separate database path. The unconfigured process
has a health endpoint. Operator and agent actions require
`OPENPASS_CONFIG_FILE` with an absolute path to a protected JSON file.

| Field | Value |
| --- | --- |
| `operatorOrigin` | The exact HTTPS browser origin, including the port when applicable. |
| `tlsCertFile`, `tlsKeyFile` | Absolute paths to the server certificate and private key. |
| `identity` | Tenant, environment, composition, enrolled operator and workload claims, grant issuer, holder, wallet, and the four independent public key sets. Follow the `IdentityConfig` type in `src/auth/index.ts`. |
| `oidc` | Issuer, public client ID, authorization endpoint, and token endpoint. They must match the enrolled operator issuer and audience. Register the exact `/auth/callback` URL and enable PKCE S256. |
| `grantsFile` | Absolute path to a JSON file containing `publishedAt` in epoch milliseconds and `grants`, a mapping from issuer grant references to signed assertions. The issuer replaces the file atomically and refreshes it inside the 30-second freshness window. |
| `upstreamOrigin`, `upstreamCaFile` | Exact HTTPS origin of the fixed status service, with an optional absolute path to its CA. The connector only uses the bound `/v1/status` operation. |
| `keyVault`, `enrollmentSecretName` | Vault URL and separate reader and writer managed identity client IDs. The optional name binds enrollment to a preallocated secret. |

Use separate identities for the operator, workload, issuer, and wallet. Keep
runtime JSON, keys, tokens, database files, and local environment overrides
outside the source tree.
