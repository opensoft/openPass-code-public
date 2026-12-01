# Standalone personal vault

The standalone human vault runs as a separate HTTPS service. It uses a configured OpenID Connect provider for sign-in and a local vault passphrase for decryption. Create one personal vault per allowed account, save and search login items, reveal passwords on request, edit records, move them to trash, and restore previous versions. These browser flows have no openWallet dependency. The separate openWallet provider owns passkey storage and first-party passkey ceremonies.

## Start on a development machine

Use the Node and npm versions in this repository. Install dependencies with `npm ci`. Create a disposable public OIDC client using authorization code with PKCE S256, a single audience, and ES256 ID tokens. Register the exact callback `https://127.0.0.1:8443/auth/callback`. Use the issuer's actual HTTPS endpoints and a public ES256 key pinned by its `kid`. Use an HTTPS certificate trusted by the browser and valid for 127.0.0.1.

Save a JSON file outside the repository with these fields. Replace example values with your disposable setup and use absolute native file paths.

```json
{
  "origin": "https://127.0.0.1:8443",
  "certificatePath": "/absolute/path/vault-cert.pem",
  "privateKeyPath": "/absolute/path/vault-key.pem",
  "dbPath": "/absolute/path/standalone-vault.sqlite",
  "oidc": {
    "issuer": "https://identity.example/realms/development",
    "clientId": "openpass-personal-vault",
    "authorizationEndpoint": "https://identity.example/realms/development/protocol/openid-connect/auth",
    "tokenEndpoint": "https://identity.example/realms/development/protocol/openid-connect/token",
    "jwks": {
      "keys": [
        { "kty": "EC", "crv": "P-256", "kid": "development-key", "x": "PUBLIC_X", "y": "PUBLIC_Y" }
      ]
    }
  },
  "accounts": [{ "tenant": "development", "subject": "EXACT_OIDC_SUBJECT" }]
}
```

Set `OPENPASS_VAULT_CONFIG_FILE` to the absolute configuration path and run `npm run vault`. Visit the configured HTTPS origin in a recent browser with Web Crypto support. Use a separate database file and browser origin from the existing workload broker. Use disposable credentials until the foundation design and release acceptance are complete.

## Trust boundary and limits

- The configured issuer and exact immutable subject identify and namespace the account. Server-side account mappings set the tenant and give owners access to their own vault only. A protected session cookie, a same-origin check and a session-bound CSRF token guard writes.
- The browser creates a random AES-256-GCM vault key. A key derived from a separate vault passphrase with PBKDF2-HMAC-SHA-256 and a per-vault salt wraps it. The server stores the wrapped key and encrypted login fields. Item ciphertext is tied to the vault, item, version and field group. The browser decrypts display metadata for search and decrypts passwords on explicit reveal or when saving or restoring the password.
- SQLite exposes account and tenant mappings, item identifiers, revision numbers, ciphertext sizes, deletion markers, and request audit metadata to a storage administrator. It does not hold plaintext login values or usable vault keys. A party with a database copy can attempt offline passphrase guessing. Use a long, unique passphrase. Access to the application code served to clients, a compromised browser, or a malicious client is outside the storage-only threat model.
- The service listens on IPv4 loopback. It currently supports one vault and up to 100 items with up to 100 revisions per item, counting deleted items and deletion revisions. Its in-memory sessions expire with the provider token or after 15 minutes, whichever comes first. Manual lock clears visible secrets and releases the client key. Server audit records storage access and refused requests. Local password reveal does not have a separate server audit event in this slice.
- Recovery, enrollment of other devices, key rotation, sharing, offline sync, autofill, other item templates and real identity-provider passkey acceptance are later work. A forgotten vault passphrase cannot be recovered in this slice. No passkey import or wallet handoff is available here.

Run the existing repository checks with `npm run typecheck` and `npm test`. The standalone acceptance test uses a disposable HTTPS issuer and storage and exercises the same versioned API and browser crypto module.
