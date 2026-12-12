# ZeroVault

**Zero-Knowledge Secret & `.env` Manager (CLI + Scoped RBAC Vault API + SHA-256 Hash-Chained Audit Log)**

Built by **Brain Kolawole** (*QUARDS — Building scalable and secure systems*).

ZeroVault ensures plaintext secrets and passphrases **never leave the client**. Every secret is encrypted client-side with authenticated AES-256 bound to its `project:env:key` Additional Authenticated Data (AAD) before transmission. The Vault server only ever sees and stores opaque ciphertext envelopes, SHA-256 hashes of scoped RBAC bearer tokens, and a cryptographically linked SHA-256 audit ledger.

---

## Zero-Knowledge Architecture

```text
+-----------------------------------------------------------------------+
|                           TRUSTED CLIENT                              |
|                                                                       |
|  .env file ──► parse_dotenv() ──► scrypt(passphrase, random 16B salt) |
|                                          │                            |
|                                   [enc_key | mac_key]                 |
|                                          │                            |
|                 AAD = "project:env:key" ─┼─► AES-256-GCM (primary)    |
|                                          │   or OpenSSL AES-256-CBC   |
|                                          │   + HMAC-SHA256 (EtM)      |
|                                          ▼                            |
|                              EncryptedEnvelope JSON                   |
+------------------------------------------+----------------------------+
                                           │ HTTPS / Bearer Token (scoped)
                                           ▼
+-----------------------------------------------------------------------+
|                     UNTRUSTED / ZERO-KNOWLEDGE SERVER                 |
|                                                                       |
|  VaultHTTPServer (ThreadingHTTPServer)                                |
|    ├─ Bearer Auth ──► SHA-256(token) lookup + constant-time compare   |
|    ├─ Scoped RBAC ──► role (read/write/admin) x (project, env)        |
|    └─ VaultStorage (SQLite WAL)                                       |
|         ├─ secrets   : ciphertext envelopes + version metadata ONLY   |
|         ├─ tokens    : SHA-256(bearer_token) hashes ONLY              |
|         └─ audit_log : SHA-256 hash chain                             |
|                        H_n = SHA256(H_{n-1} || seq || ts || actor ||  |
|                                     action || resource || meta)       |
+-----------------------------------------------------------------------+
```

---

## Cryptographic Specification

| Layer | Primitive | Parameters & Properties |
|---|---|---|
| **Key Derivation (KDF)** | `hashlib.scrypt` | `N=16384`, `r=8`, `p=1`, `dklen=64` (32-byte `enc_key` + 32-byte `mac_key`), fresh CSPRNG 16-byte salt per secret |
| **Primary AEAD** (`cryptography` installed) | `AES-256-GCM` | 12-byte CSPRNG nonce, 16-byte authentication tag, AAD binds `version \|\| salt \|\| nonce \|\| project:env:key` |
| **Fallback AEAD** (stdlib + OpenSSL CLI) | OpenSSL `AES-256-CBC` + `HMAC-SHA256` | 16-byte CSPRNG IV, strict **Encrypt-then-MAC** over length-prefixed `(version, salt, iv, aad, ciphertext)`, verified via `hmac.compare_digest` *before* decryption |
| **Token Storage** | `SHA-256` | Bearer tokens (`zv_...`) are hashed before persistence and compared in constant time; raw tokens are returned once at mint time |
| **Audit Ledger** | `SHA-256` Hash Chain | Genesis `0x00..00`; every event commits to `prev_hash`, monotonic `seq`, UTC timestamp, actor, action, resource, and canonical JSON metadata |

---

## Threat Model

| Threat Scenario | Mitigation in ZeroVault |
|---|---|
| **Compromised Vault server or leaked SQLite DB** | Database contains **zero plaintext secrets**, zero passphrases, and zero raw bearer tokens—only scrypt-derived AES-256 ciphertext envelopes and SHA-256 token digests. |
| **Cross-environment / cross-key ciphertext swap** | An attacker copying a ciphertext envelope from `payments/dev/DATABASE_URL` into `payments/prod/DATABASE_URL` triggers `DecryptionError` on the client because AAD cryptographically binds `project:env:key`. |
| **Ciphertext, IV, salt, or tag tampering** | Authenticated decryption (`AES-256-GCM` tag or Encrypt-then-MAC `HMAC-SHA256`) rejects any single-bit modification or truncation before returning plaintext (no padding oracle). |
| **Compromised CI/CD or developer token** | Scoped RBAC restricts each token to a specific `role` (`read`, `write`, `admin`), `project`, and `env` (`dev`/`staging`/`prod`). A `dev:read` token receives `403 Forbidden` on writes or `prod` reads. |
| **Retrospective audit log tampering or deletion** | Mutating or deleting any row in `audit_log` breaks the SHA-256 hash chain; `GET /v1/audit/verify` and `zero-vault verify-audit` pinpoint the exact `first_invalid_seq`. |

---

## Quick Start

### Requirements
- **Python 3.12+** (tested on Python 3.12–3.15)
- **Zero mandatory third-party packages** when `openssl` is installed (uses OpenSSL `AES-256-CBC` + `HMAC-SHA256` Encrypt-then-MAC)
- Install `cryptography` (`pip install -r requirements.txt`) for native in-process `AES-256-GCM`

### 1. Start the ZeroVault Server

```bash
python3 -m zero_vault serve --host 127.0.0.1 --port 8443 --db ./vault.db
```

On first launch, ZeroVault prints a one-time **bootstrap admin token** (save it securely—only its SHA-256 hash is stored):

```text
ZeroVault listening on http://127.0.0.1:8443 (db=./vault.db)
Bootstrap admin token (save securely; shown once):
  zv_...
```

### 2. Mint Scoped RBAC Tokens

```bash
export ZV_SERVER="http://127.0.0.1:8443"
export ZV_TOKEN="<bootstrap-admin-token>"

# Mint a dev write token for CI/developers
python3 -m zero_vault mint-token \
  --name payments-dev-writer \
  --role write \
  --project payments \
  --env dev

# Mint a read-only dev token for runtime containers
python3 -m zero_vault mint-token \
  --name payments-dev-reader \
  --role read \
  --project payments \
  --env dev
```

### 3. Encrypt & Push a `.env` File (Client-Side)

```bash
export ZV_TOKEN="<payments-dev-writer-token>"
export ZV_PASSPHRASE="your-high-entropy-vault-passphrase"

python3 -m zero_vault push-env \
  --file .env.dev \
  --project payments \
  --env dev
```

### 4. Pull & Decrypt Locally

```bash
export ZV_TOKEN="<payments-dev-reader-token>"
export ZV_PASSPHRASE="your-high-entropy-vault-passphrase"

python3 -m zero_vault pull-env \
  --project payments \
  --env dev \
  --output .env.pulled
```

The output file is written with `0600` permissions.

### 5. Verify Audit Chain Integrity

```bash
# Online (via admin API)
python3 -m zero_vault verify-audit --server http://127.0.0.1:8443 --token "<admin-token>"

# Offline (directly against SQLite file)
python3 -m zero_vault verify-audit --db ./vault.db
```

### 6. Standalone Local Encrypt / Decrypt

```bash
ENVELOPE=$(python3 -m zero_vault encrypt \
  --value "sk_live_secret_value" \
  --passphrase "strong-passphrase" \
  --aad "payments:prod:STRIPE_KEY")

python3 -m zero_vault decrypt \
  --envelope "$ENVELOPE" \
  --passphrase "strong-passphrase" \
  --aad "payments:prod:STRIPE_KEY"
```

---

## REST API Reference

| Method & Endpoint | Required Scope | Description |
|---|---|---|
| `GET /health` | None | Liveness probe |
| `POST /v1/tokens` | `admin` | Mint a scoped RBAC token (`name`, `role`, `project`, `env`) |
| `PUT /v1/secrets/{project}/{env}/{key}` | `write` on `(project, env)` | Store validated ciphertext envelope & increment version |
| `GET /v1/secrets/{project}/{env}` | `read` on `(project, env)` | List ciphertext envelopes in `(project, env)` |
| `GET /v1/secrets/{project}/{env}/{key}` | `read` on `(project, env)` | Fetch single ciphertext envelope & metadata |
| `DELETE /v1/secrets/{project}/{env}/{key}` | `write` on `(project, env)` | Delete a secret envelope |
| `GET /v1/audit/verify` | `admin` | Walk and verify the entire SHA-256 audit chain |
| `GET /v1/audit/logs` | `admin` | Paginated inspection of audit log entries |

---

## Running Tests

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

## Docker

```bash
docker build -t zero-vault .
docker run --rm -p 8443:8443 -v "$(pwd)/data:/data" zero-vault
```

---

## License

MIT License — Copyright (c) 2026 **Brain Kolawole** (QUARDS). See [LICENSE](LICENSE).
