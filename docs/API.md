# FileDNA HTTP API Reference

FileDNA exposes a shared HTTP API across its local server (`src/filedna/services/server.py`) and hosted Vercel serverless entrypoint (`api/index.py`).

## Security & Limits

| Environment | Max Request Size | Folder Scan | Custom YARA Write |
| :--- | ---: | :---: | :---: |
| **Local** (`server.py`) | `64 MiB` (`67108864` B) | Enabled (`FILEDNA_SCAN_ROOTS`) | Enabled (`rules/`) |
| **Cloud** (`api/index.py`) | `4 MiB` (`4194304` B) | Disabled (`403`) | Disabled (`403`) |

Local `POST` requests require:
- Matching `Host` and `Origin` headers
- `X-FileDNA: <session-token>` header (injected into `dashboard.html`)

### Content Security Policy (CSP)
```text
default-src 'none'; connect-src 'self' https:; img-src blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; manifest-src 'self'; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'
```

## Endpoints

### `GET` Routes
| Path | Content-Type | Description |
| :--- | :--- | :--- |
| `/` | `text/html` | Serves the FileDNA web UI (`dashboard.html`). On Vercel, `/api/index.py` is also accepted via rewrite. |
| `/manifest.json` | `application/json` | PWA web app manifest. |
| `/sw.js` | `application/javascript` | Offline service worker (`filedna-v3`). |
| `/web/css/styles.css` | `text/css` | Dashboard stylesheet. |
| `/web/js/app.js` | `application/javascript` | Dashboard frontend application. |
| `/web/workers/search.worker.js` | `application/javascript` | Chunked hex and regex search worker. |
| `/web/workers/entropy.worker.js` | `application/javascript` | Chunked client-side entropy and magic-byte worker. |
| `/api/rules` | `application/json` | Returns `{ "rules": [{ "name": "...", "content": "..." }] }` from `rules/*.yar*`. |
| `/api/*` (unknown) | `application/json` | Returns `404` `{ "error": "Not found" }`. |

### `POST` Routes
| Path | Request | Response |
| :--- | :--- | :--- |
| `/api` | Raw file bytes + `X-Name` header (optional `X-Photo` JSON header for server-side image modes). | JSON forensic report, or `image/png` with `X-Note` header when `X-Photo` is set. |
| `/api/compare` | `multipart/form-data` with `file_a` and `file_b` (JSON/Base64 fallback also accepted). | JSON diff (`byte_diff`, `metadata_diff`, `findings_only_in_a`, `findings_only_in_b`). |
| `/api/extract` | Raw bytes + `X-Offset`, `X-Size`, `X-Download-Name` headers. | Extracted byte slice as `application/octet-stream` attachment. |
| `/api/export-html` | JSON report object. | Printable standalone HTML report attachment (`filedna-report.html`). |
| `/api/fetch-url` | JSON `{ "url": "https://..." }`. | Fetched bytes (SSRF-protected public HTTPS with IP pinning). |
| `/api/scan-folder` | JSON `{ "path": "..." }` (local only). | Bounded folder scan JSON summary (`403` on Vercel). |
| `/api/rules` | JSON `{ "name": "custom.yar", "content": "..." }` (local only). | Validates and saves rule in `rules/` (`403` on Vercel). |
| Other `POST` paths | Any | `404` `{ "error": "Not found" }`. |

## Capabilities Helper

`src/filedna/core/http_common.py` exports `capabilities(local_mode=True)`:
```json
{
  "mode": "local",
  "max_upload_bytes": 67108864,
  "max_upload_label": "64 MiB",
  "folder_scan": true,
  "yara_write": true
}
```
