# openPass-code

openPass includes a standalone personal vault and a credential broker for
workloads. The vault encrypts login fields in the browser. The broker uses a
verified workload identity, a current grant, and a request-bound wallet proof
to authorize an exact operation without returning the credential to the caller.

## Run the source locally

Use Node.js 24.21.0, npm 11.19.0, and OpenSSL 3. From the source directory, run
these checks with disposable local data.

```sh
npm ci
npm run typecheck
npm test
```

### Personal vault

Run `npm run vault` after configuring a loopback TLS certificate, an OIDC
provider, and a separate SQLite database. The development vault supports one
personal vault per account, client-encrypted logins, search, password reveal,
editing, trash, and version restoration. These workflows work without
openWallet. Passkey storage belongs to openWallet.

See [standalone vault setup](docs/standalone-vault.md) for the required
configuration and security limits.

### Credential broker

```sh
node tests/qualification/run-pilot.ts
```

The synthetic run creates a disposable HTTPS identity provider, SQLite storage,
separate signing keys, an in-memory Key Vault adapter, and a loopback status API.
It verifies sign-in, credential enrollment, wallet grant assignment, one
authorized workload read, and its audit record. It requires no cloud resources
or external account.

Add `--serve` to keep the disposable operator console running for up to four
minutes. Trust the printed temporary certificate in a disposable browser
profile. Follow **Sign in to the vault** and **Continue as disposable operator**.
Press Ctrl+C to stop the fixtures.

The portable broker runtime supports the fixed status operation and takes its
issuer, account, grant source, upstream, and custody configuration from the
operator. See [broker configuration](docs/broker-configuration.md). Use this
source release with development fixtures while recovery, device enrollment,
and broader client acceptance are in progress.

## Workflow log data

The [workflow log data](docs/workflow-log-data.json) records run outcomes,
selected test counts, and observed QA probe results. Each leg has its own
run sequence. The `logAvailable` field records whether a run had readable
logs at the time of export. The three attended QA cases report probe counts
by HTTP status.


## License

Apache License 2.0. See [LICENSE](LICENSE). Dependencies are installed
separately using the npm lockfile and carry their own licenses.
