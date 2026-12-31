# ai-gag

<img src="docs/icon.png" alt="ai-gag app icon — amber speech bubble with a black redaction bar and shield check" width="112" height="112" align="right" />

**A gag order for your prompts.**

A local-first redaction gate that finds secrets in logs, HAR files and Windows binaries (EXE/COM), combines multiple files into one labeled sanitized bundle, and only then allows the approved evidence to reach an AI model through your **OpenCode Go** subscription.

![ai-gag social preview — local-first egress gate, HAR + logs, deterministic redaction, OpenCode Go gateway](docs/social-preview.png)

[![CI](https://github.com/RogerBergling/ai-gag/actions/workflows/ci.yml/badge.svg)](https://github.com/RogerBergling/ai-gag/actions/workflows/ci.yml)
[![CodeQL](https://github.com/RogerBergling/ai-gag/actions/workflows/codeql.yml/badge.svg)](https://github.com/RogerBergling/ai-gag/actions/workflows/codeql.yml)
[![Publish container](https://github.com/RogerBergling/ai-gag/actions/workflows/publish.yml/badge.svg)](https://github.com/RogerBergling/ai-gag/actions/workflows/publish.yml)
[![GHCR](https://img.shields.io/badge/ghcr.io-ai--gag-2496ed?logo=docker&logoColor=white)](https://github.com/RogerBergling/ai-gag/pkgs/container/ai-gag)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Version **0.1.0** · [architecture](docs/ARCHITECTURE.md) · [AI integration](docs/AI_INTEGRATION.md) · [security](SECURITY.md) · [deployment](docs/DEPLOYMENT.md) · [support readiness](docs/SUPPORT.md)

## Screenshots

Synthetic demo data only. The screenshots use `DEMO_MODE=true`: fictional model catalog, fake Go usage, seeded synthetic evidence and locally simulated answers. No real customer data, API key or OpenCode request is shown.

| Model gateway, evidence upload and Go usage | Review popup (masked previews only) |
| --- | --- |
| ![ai-gag overview with model gateway, evidence upload, usage and history](docs/screenshots/overview.png) | ![Review popup showing a masked private-key finding with redact, keep, false-positive and skip actions](docs/screenshots/review-popup.png) |

| Approved sanitized answer with history | |
| --- | --- |
| ![Approved demo answer after redaction with history sidebar](docs/screenshots/approved-answer.png) | |

Regenerate the UI screenshots against demo mode with `node scripts/capture-screenshots.mjs` after building.

## App icon and publishing assets

The master mark is an amber prompt speech bubble crossed by a black redaction bar, with a small shield-check for the egress gate. It is used in the app header, browser favicon, PWA manifest, README and publishing assets.

| Asset | Use |
| --- | --- |
| `public/icon.svg` / `public/favicon.svg` | Vector master mark and favicon |
| `public/icons/icon-1024.png` | High-resolution app icon |
| `public/icons/icon-512.png`, `icon-192.png` | PWA / app icons |
| `public/icons/icon-maskable-512.png` | Full-bleed maskable PWA icon with content in the safe zone |
| `public/icons/apple-touch-icon.png` | 180×180 Apple touch icon |
| `public/icons/favicon-32.png`, `favicon-48.png` | PNG favicon fallbacks |
| `docs/icon.png` | 1024×1024 icon for GitHub repository/package avatar and docs |
| `docs/social-preview.png` / `public/social-preview.png` | 1280×640 GitHub repository social preview / Open Graph image |

Regenerate all icon sizes and the social preview from the master SVG with:

```bash
node scripts/generate-icons.mjs
```

When publishing:
- **GitHub repository / GHCR package avatar:** upload `docs/icon.png`.
- **GitHub repository Social preview:** upload `docs/social-preview.png` (Settings → General → Social preview).
- **PWA / browser:** served automatically from `public/icons/` and `public/favicon.svg` with the manifest in `public/manifest.webmanifest`.
- **Docker image/package listing:** use `docs/icon.png` as the package logo; image labels include title, description, source, version and license.

## What it does

`ai-gag` is an egress control plane for AI prompts:

1. **Ask a question with optional evidence** — type a question and send it directly, or attach one or more evidence files first. Pick or drop several files at once (up to 8), paste text, or add a single file. Mix HAR, JSON, logs/text and Windows binaries (`.exe`, `.com`, `.dll`, `.sys`, `.scr`, MZ/PE) in the same analysis. Raw files stay in the browser; each file is parsed and scanned in a Web Worker. The question text field is also checked locally for secrets/PII and redacted (`[REDACTED:TYPE_n]`) before sending. No network request is made on upload/scan.
2. **Scan deterministically** — structured HAR inspection (headers, cookies, query strings, URL userinfo, JSON/form/POST/response bodies, WebSocket messages, base64 and URL-encoded values) plus log scanning for bearer/basic auth, JWTs, common API key prefixes, cloud/provider tokens, PEM blocks, database connection strings, session cookies, sensitive fields, optional PII and entropy-based unknown secrets. For Windows binaries, `ai-gag` performs static-only analysis (PE headers, sections/entropy/flags, imports/exports, overlay, Authenticode table presence, ASCII + UTF-16LE strings and heuristic indicators), then runs the extracted text report through the same secret scanner and redactor.
3. **Review every finding** — each loaded file has its own findings table, review popup and preview. Masked preview, exact source location/field/line, confidence, severity and stable ID. Actions: **Redact**, **Keep** (non-blocking only) or **False positive** (optional PII/heuristic/custom rules only; adds a salted value hash to the project allowlist). Core secret rules (credentials, tokens, keys, cloud/database secrets, cookies, cards/SSN blocks) can never be kept raw or allowlisted away for model egress — they must be redacted. A focused popup lets you review one by one with keyboard shortcuts; the table supports search, severity/category/status filters and bulk actions, plus **Redact pending in all files**.
4. **Customize per project** — policy profiles (strict / balanced / internal), optional PII toggles, tunable entropy threshold, custom regex rules and allowlists. Projects live in browser local storage; raw values are never stored in allowlists, only salted hashes.
5. **Redact with typed placeholders** — repeated values share one stable placeholder like `[REDACTED:API_KEY_1]`; different values get `_2`, `_3` and so on. In multi-file bundles, later files get a file-scoped prefix such as `[REDACTED:FILE2_API_KEY_1]` so different values in different files cannot be conflated. The placeholder-to-original mapping stays in local Worker memory and is never serialized, logged or sent to the model.
6. **Preview and audit** — side-by-side original (all detected values masked) vs exact sanitized payload, changed-line highlighting, SHA-256 fingerprints, counts by type/severity, policy/rules used and timestamp. Download the active sanitized file or audit JSON. HAR/JSON stays valid JSON; log line structure (including multiline PEM blocks) is preserved. For binaries, the original executable never leaves the browser: the sanitized preview/download is the text report (`.binary-analysis.txt`), and server attachments are stored as safe `.txt` files. With multiple files, the **Combined evidence bundle** panel shows the exact labeled sanitized attachment (`evidence-bundle-N-files.txt`), aggregate audit and per-file manifest, with its own download/copy/audit actions.
7. **Re-scan manual edits** — edit a file's sanitized output, validate it in the Worker, resolve any post-edit findings and only then unlock download/send. Invalid HAR/JSON is rejected.
8. **Approve once per browser session** — with evidence loaded, sending stays locked until every loaded file has no unreviewed/kept blocking findings and any manual edit is re-scanned clean. For multiple files, the browser combines the per-file sanitized outputs into one text bundle with clearly labeled `===== FILE i/N: name =====` sections. With no files loaded, you can still ask a question-only request (no attachment). Tick the approval checkbox once for the selected model; it is remembered in tab `sessionStorage` (kept until you uncheck it, switch models or close the tab) so you do not tick it for every question, then press **Approve and send to AI**.
9. **Server-side gate** — the backend re-scans the submitted question field and artifact (or combined bundle text) with the same deterministic scanner, verifies the SHA-256 and JSON shape, checks approval and blocking findings, and refuses unsanitized content even if a client lies (raw secrets in the question get `unsanitized_question`). Client-supplied allowlist hashes are honored only for optional-PII, entropy and custom-rule findings; core secret findings must be redacted. Question-only requests (no `content`) are accepted with explicit approval and no artifact, write no workspace file, and send no attachment to OpenCode. Only approved sanitized files/bundles are written into the scoped workspace before calling OpenCode.
10. **Ask through OpenCode Go** — model picker with live descriptions, capabilities, context/output limits, input/output modalities, input/output/cache cost per 1M tokens, Go monthly usage/plan allowances, training/ZDR/region flags; 5-hour/weekly/monthly Go usage meters; streamed answers; history kept in OpenCode with app metadata stored in SQLite. Responses can include safe inline raster images (`image/png`, `image/jpeg`, `image/gif`, `image/webp`) returned by the model as base64 content parts or Markdown data URLs; they are displayed in the chat. Remote image URLs are not fetched for privacy/CSP reasons, and whether a picture is produced depends on the selected model/OpenCode Go output modality (demo mode can include a synthetic demo chart when asked for a picture/diagram).
11. **Demo mode** — `DEMO_MODE=true` serves synthetic fixtures, fictional catalog/usage/history and simulated answers. No uploaded content is transmitted and no external request is made. Safe to show anyone.

The MVP works **fully without AI**: scan → review → redact → preview → download/export works with `AI_ENABLED=false`. AI is an optional gate at the end.

## Quick start

### Docker (demo mode — safe for anyone)

```bash
cp .env.example .env
# Set in .env:
#   DEMO_MODE=true
#   AI_ENABLED=false
#   OPENCODE_API_KEY=
docker compose up -d --build
```

Open <http://127.0.0.1:8080>. The synthetic HAR is loaded automatically; use **Review one by one** or **Redact all high-confidence**, inspect the sanitized preview/audit, download the sanitized file, then try the simulated question/answer flow. Click **Load synthetic log** to add a second file and try **Redact pending in all files** + **Download bundle** to see the combined multi-file bundle. No external network call is made in demo mode and no file content is sent to the server.

### Docker with live OpenCode Go

1. Create an OpenCode Go account/subscription and an API key in the OpenCode Console (a personal key or service-account key covered by Go).
2. Edit `.env`:

```dotenv
DEMO_MODE=false
AI_ENABLED=true
OPENCODE_API_KEY=oc_sk_your_go_key
OPENCODE_PASSWORD=a-long-random-internal-server-password
MAX_UPLOAD_MB=20
```

3. Start:

```bash
docker compose up -d --build
```

The app container serves the SPA and API on loopback `127.0.0.1:8080`. The internal `opencode` service has **no published port**; the app reaches it at `http://opencode:4096` using Basic auth (`opencode` + `OPENCODE_PASSWORD`). OpenCode receives the Go key server-side.

There is intentionally **no application login** — the deployment is designed for an internal/loopback network. Put TLS and authentication (reverse proxy, SSO, VPN) in front of any shared deployment. Demo mode is safe to expose because it uses fake data and simulated AI, but still keep a public demo instance separate with `AI_ENABLED=false` and an empty Go key.

### Running production and demo side by side

Each instance needs its own Compose project name, env file, host port and subnet. This repo includes `.env.demo.example` for a demo instance beside production:

```bash
# Production / main instance (port 8080, project ai-gag, subnet 192.0.2.0/24)
cp .env.example .env
# edit .env (DEMO_MODE=false, AI_ENABLED=true, OPENCODE_API_KEY=..., OPENCODE_PASSWORD=...)
docker compose up -d

# Demo instance on the same host (port 8081, project ai-gag-demo, subnet 198.51.100.0/24)
cp .env.demo.example .env.demo
docker compose --env-file .env.demo up -d
```

The demo env sets:

```dotenv
COMPOSE_PROJECT_NAME=ai-gag-demo
AI_GAG_ENV_FILE=.env.demo
AI_GAG_BIND=127.0.0.1
AI_GAG_PORT=8081
AI_GAG_SUBNET=198.51.100.0/24
DEMO_MODE=true
AI_ENABLED=false
```

`COMPOSE_PROJECT_NAME` isolates container names, networks and volumes; `AI_GAG_ENV_FILE` tells each stack which env file to pass to its containers; `AI_GAG_PORT` gives each instance its own host port; `AI_GAG_SUBNET` gives each stack a non-overlapping network CIDR. Container names are project-scoped (no fixed `container_name`), so recreating one instance never stops the other.

If upgrading from the older fixed-name compose, remove the old containers once before starting the two project-scoped stacks:

```bash
docker rm -f ai-gag ai-gag-opencode 2>/dev/null || true
```

### Container images

Published by GitHub Actions to GitHub Container Registry:

```bash
docker pull ghcr.io/rogerbergling/ai-gag:latest
docker pull ghcr.io/rogerbergling/ai-gag-opencode:latest
```

Tags: `latest` (default branch), semver tags for `v*.*.*`, branch tags and `sha-*`. Images are multi-arch (`linux/amd64`, `linux/arm64`) with provenance/SBOM attestations, Trivy `HIGH,CRITICAL` vulnerability scans (`ignore-unfixed`, `scanners: vuln`) and keyless cosign signatures. New GHCR packages can default to private; make them public or authenticate before pulling.

### Local development

Requires Node **24** (`.nvmrc`) and npm.

```bash
npm ci
npm run dev            # Vite SPA at http://127.0.0.1:5173
# In another terminal (demo mode):
npm run dev:server     # builds server bundle and serves API on :8787
```

Vite proxies `/api` and `/healthz` to `127.0.0.1:8787`. For a production-like local run:

```bash
npm run build
DEMO_MODE=true AI_ENABLED=false node server/dist/app.mjs
# open http://127.0.0.1:8080
```

Quality gates:

```bash
npm run typecheck
npm run lint
npm test
npm run test:coverage
npm run build
npm run check          # typecheck + lint + tests + build
npx playwright install chromium   # once, for browser tests
npm run test:e2e
node scripts/generate-icons.mjs        # refresh icon set + social preview
node scripts/capture-screenshots.mjs   # refresh README screenshots from demo mode
```

## Configuration

`.env.example` documents every option; `.env` is ignored by Git and Docker.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AI_GAG_IMAGE` / `AI_GAG_OPENCODE_IMAGE` | GHCR `latest` | Container images used by Compose |
| `AI_GAG_BIND` / `AI_GAG_PORT` | `127.0.0.1` / `8080` | Loopback bind and port for the app |
| `AI_GAG_SUBNET` | `192.0.2.0/24` | Fixed Compose network subnet to avoid Docker default address-pool exhaustion; each simultaneous instance needs a non-overlapping subnet |
| `COMPOSE_PROJECT_NAME` | `ai-gag` | Compose project name; use a unique value per instance (e.g. `ai-gag-demo`) |
| `AI_GAG_ENV_FILE` | `.env` | Service container env file; set to `.env.demo` when using `--env-file .env.demo` |
| `DEMO_MODE` | `false` | Synthetic catalog/usage/history + simulated AI; no external calls, no artifact content sent |
| `DEMO_AUTOLOAD_FIXTURE` | `true` | Auto-load the synthetic HAR when demo mode starts |
| `AI_ENABLED` | `false` | Enable live AI calls; requires `OPENCODE_API_KEY` and `OPENCODE_PASSWORD` |
| `OPENCODE_API_KEY` | — | Go key, server-side only; used for inference + catalog/usage |
| `OPENCODE_PASSWORD` | — | Fixed Basic-auth password for the internal OpenCode server (`opencode` username) |
| `OPENCODE_SERVER_URL` | `http://opencode:4096` | Internal OpenCode service URL |
| `OPENCODE_MODELS_URL` | `https://opencode.ai/inference/go/v1/models` | Live Go model catalog |
| `OPENCODE_USAGE_URL` | `https://opencode.ai/inference/go/v1/usage` | Go 5-hour/weekly/monthly usage |
| `OPENCODE_DEFAULT_MODEL` | `deepseek-v4.1-flash` | Initial model selection |
| `MAX_UPLOAD_MB` | `20` | Upload limit in MiB (1–200), **runtime-editable** in `.env` and enforced in the browser and API; no rebuild needed. AI attachments are additionally capped at OpenCode's 20 MiB per-item limit |
| `SANITIZED_RETENTION_MINUTES` | `60` | Sanitized workspace files are deleted after this many minutes |
| `AI_TIMEOUT_MS` | `120000` | OpenCode answer timeout (5s–300s) |
| `AI_RATE_LIMIT_PER_MINUTE` | `20` | Per-client AI request limit |
| `AI_MODELS_CACHE_SECONDS` | `300` | Server-side catalog cache |
| `APP_PUBLIC_ORIGIN` | — | Expected browser origin when a proxy rewrites `Host` |
| `APP_TRUST_PROXY` | `false` | Trust `X-Real-IP`/`X-Forwarded-For` for rate-limit keys |
| `APP_DATA_DIR` / `APP_DB_PATH` | `/data` / `<data>/ai-gag.sqlite` | App metadata/audit SQLite location |
| `SANITIZED_WORKSPACE_DIR` | `/workspace` | Shared sanitized-only workspace mount (same path in app and OpenCode) |
| `OPENCODE_DISABLE_FREE_MODELS` | `1` | Hide free models so only Go models are selectable |

Upload size can be changed by editing `MAX_UPLOAD_MB` and restarting the app container (`docker compose up -d`); the browser fetches the limit from `/api/config` and the server enforces it on send. HAR/JSON/log files larger than 20 MiB can still be scanned, reviewed, redacted and downloaded locally, but cannot be attached to an OpenCode prompt because OpenCode rejects attachments over 20 MiB.

## How the gate works

```text
Browser (local tab)                                   Backend (Docker)                       OpenCode (internal)
────────────────────                                  ────────────────                       ───────────────────
File picker / drop / paste (1–8 files: text, HAR, EXE/COM)
        │
        ▼
Web Worker: per-file parse + scan + redact  ── raw files/binaries stay in browser Worker memory ──
        │
        ▼
Review each file (popup + table) or bulk redact all files
  Redact / Keep / False positive
  custom regex / allowlist hash
        │
        ▼
Worker redacts each file to its exact sanitized payload
  valid JSON for HAR/JSON, line structure for logs
  file-scoped placeholders + per-file audit (counts/rules, no secrets)
        │
        ▼
Multi-file only: browser combines sanitized outputs into one labeled
  text evidence bundle + aggregate audit; SHA-256 of exact bundle
        │
        ▼
Explicit approval checkbox + “Approve and send to AI”
        │  POST /api/ai/stream (same origin, sanitized content only)
        ▼
                                     Re-scan with the same shared scanner
                                     Verify approval, SHA-256, JSON shape,
                                     attachment size, model, custom regex safety
                                     Reject remaining high-confidence findings
                                     unless their salted hash is allowlisted
                                              │
                                              ▼
                                     Write sanitized file/bundle to /workspace/artifacts/<uuid>/
                                     Store SQLite metadata + audit (no secrets)
                                              │  file:// attachment + question
                                              ▼
                                                                                   opencode serve in /workspace
                                                                                   managed config denies ALL tools
                                                                                   opencode-go/<model> session
                                                                                          │
                                                                                          ▼
                                                                                   OpenCode Go inference
                                     ◀── poll session messages / stream SSE ── answer
        ◀── SSE session / delta / done ──
Answer window + history (OpenCode stores conversation; app DB stores metadata only)
```

### What is sent to the model

**Sent:** your question text after the local secret check/redaction, the model ID via OpenCode, and — if evidence files are loaded — the exact approved sanitized payload as a `file://` attachment (filename, format, bytes). If no files are loaded, the model receives the checked question only with no attachment or workspace artifact. With multiple files, that single attachment is a labeled text bundle (`evidence-bundle-N-files.txt`) containing each file's approved sanitized content and metadata (`===== FILE i/N: name =====`, format, size/fingerprints, findings summary). Sanitized payloads and questions contain typed placeholders such as `[REDACTED:JWT_1]` and `[REDACTED:API_KEY_1]`; within a file section repeated raw values share one placeholder, and later files are prefixed (`[REDACTED:FILE2_API_KEY_1]`) so placeholders are scoped per file. The model is instructed that bundle sections are untrusted evidence and that placeholders are section-scoped.

**Never sent:** the original uploads (including the original binary executable), raw detected secret values from evidence or the checked question field, placeholder-to-original mapping, local project rules raw values, API keys, OpenCode password, allowlist hashes' preimages, server logs of content. Question secret detection is best-effort like evidence scanning; avoid pasting real secrets unless you want them checked/redacted.

**Server-side gate:** `POST /api/ai/ask` and `/api/ai/stream` accept a question-only turn (no `content`) with `approval.approved === true`, or a sanitized artifact/combined bundle with matching SHA-256, valid JSON when the format is HAR/JSON, size within limits, and a model present in the live catalog. The server independently re-scans the question field with the submitted policy/custom rules and rejects remaining blocking findings (`unsanitized_question`); for artifact/bundle requests it also re-runs the deterministic scanner over the entire submitted content (all bundle sections) and rejects blocking findings unless matched by a salted allowlist hash for optional PII/entropy/custom rules. Error responses include type counts only, never matched values. Bundle audit metadata is re-validated and whitelisted (file names/formats/counts/hashes only) before persistence.

### Detection coverage

| Area | Coverage |
| --- | --- |
| HAR | Structured traversal of request/response headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, custom auth headers), cookie arrays, query strings, URL userinfo, POST bodies, form params, JSON bodies, response bodies, WebSocket messages, base64 `content.text`, nested JSON strings |
| Logs / text | Bearer and Basic auth, JWTs, AWS/GitHub/OpenCode/sk-/Stripe/Slack/Google/GitLab/npm/PyPI/SendGrid/Hugging Face/DigitalOcean/Google OAuth prefixes, PEM/PGP private key blocks (including multiline and escaped), database connection URLs, Azure `AccountKey`/storage keys, URL credentials, query tokens (`access_token`, `token`, `api_key`, `key`, `sig`, `signature`, OAuth `code`, Azure SAS, `X-Amz-*`, Google signed URLs), cookie headers, `password=`/JSON secret fields (including single-character values), escaped JSON log fields (Docker/JSONL), YAML block scalars, URL-encoded (up to double encoding) and base64-encoded secrets |
| Binary static analysis | PE/MZ headers (architecture, machine, timestamp, subsystem, entry point, image base, DLL characteristics), section table with entropy and R/W/X flags, imports/exports, Authenticode certificate-table presence (not verified), overlay size, ASCII and UTF-16LE printable strings, heuristic indicators (notable API imports, writable+executable sections, high-entropy sections/files, embedded URLs/emails/commands), then secret scanning/redaction over the generated report. Supports PE `.exe`/`.dll`/`.sys`/`.scr`/`.ocx`/`.cpl`/`.drv`/`.efi`, DOS MZ and DOS `.com` files. Static analysis only — never executes, uploads or sends the binary itself |
| Optional policy | Emails, usernames, IPv4 addresses and hostnames behind toggles; payment cards (Luhn) and SSN-shaped patterns are always detected |
| Unknown secrets | Tunable Shannon-entropy detection for high-entropy tokens (default 4.5 bits/char, min length 24) |
| Custom rules | Per-project regex rules with flags, severity and placeholder type; nested quantifiers/backreferences rejected in browser and server; applied to logs and JSON string leaves |
| Stable IDs | Deterministic FNV-1a IDs from rule + location + span; repeated values reuse one stable typed placeholder within a file |
| Multi-file bundles | Up to 8 files scanned/redacted independently; combined into one labeled sanitized text bundle with aggregate audit, per-file manifest and file-scoped placeholders (later files prefixed `FILE2_`, `FILE3_`, …); every file must pass review before the bundle unlocks |
| Redaction integrity | HAR/JSON reconstructed as valid JSON; logs keep line counts including multiline blocks; manual edits re-scanned in Worker and again by server gate |

Limitations: pattern detection is best-effort and cannot prove a file is safe. Unknown formats, data outside scanned text, or secrets transformed in ways the detector does not model can survive. Binary support is **static analysis only** for PE/MZ/COM-style files: it does not execute, disassemble, unpack, decompress, emulate, verify signatures cryptographically, sandbox or issue a malware verdict. Analysis is bounded to the first 1,200 printable strings (4+ chars, up to 300 chars each), 64 MiB for string scanning, 4 MiB per-section/16 MiB total section/8 MiB overall entropy samples and a 450,000-character report; large, packed, encrypted or truncated binaries may hide additional strings or code. Non-PE `.com`/MZ files are analyzed only for entropy, strings and indicators. Multi-file analysis combines up to 8 files per request by embedding each file's sanitized content in a labeled text bundle; the combined sanitized bundle (like any attachment) must fit within the 20 MiB OpenCode per-item limit, files over `MAX_UPLOAD_MB` are rejected, archives (`.gz`/`.zip`) are not unpacked, and cross-file correlation is performed by the model over the labeled bundle rather than by a separate local correlation engine. Placeholders are scoped per file (not unified across files). EVTX event logs, compressed archives, UTF-16 logs and raw-log search/timeline correlation are not supported yet. Entropy findings are medium confidence and can produce false positives. Review the exact sanitized preview; for high-risk data consider removing or trimming the artifact. See [docs/SUPPORT.md](docs/SUPPORT.md) for the support-readiness checklist.

## Security model in one minute

- **Originals stay in the browser.** Upload/scan/review/redact/preview/download happen in the tab; the Worker holds raw content, per-file analyses and placeholder mappings. The backend never receives original files. For Windows binaries, the original executable stays in Worker memory and only the generated static-analysis text report is scanned, redacted, downloaded or approved. For multiple files, the combined bundle is assembled locally from each file's already-sanitized output; no original content is included, and the backend receives only that sanitized bundle text plus whitelisted per-file/binary audit metadata.
- **Deterministic detection, no AI redaction.** Detection, redaction, custom-rule execution and the server send gate share one TypeScript engine. The AI is never asked to find or redact secrets.
- **Fail-closed gates in browser + server.** Sending is disabled while blocking findings remain unresolved. Core secret findings (credentials, tokens, keys, cloud/database secrets, cookies, cards/SSN blocks) must be redacted and cannot be overridden by a client allowlist; false-positive allowlisting is limited to optional-PII, entropy and custom-rule findings using salted hashes. The server independently re-scans and rejects unsanitized artifacts even if the browser is bypassed.
- **No raw secrets in logs/audit/DB.** Audit records counts by type/severity, policy/rules used, timestamps and SHA-256 fingerprints. App SQLite stores session metadata (title, project, model, filename, artifact hash, OpenCode session ID, latest audit JSON) only; it does not store questions, answers, artifacts or raw secrets. Conversation history stays in OpenCode's own volume.
- **Works without HTTPS, still use TLS.** Hashing/UUID helpers fall back to pure JS when Web Crypto is unavailable (e.g. plain HTTP internal hostnames); TLS remains required to protect network traffic and is recommended in front of any shared deployment.
- **Scoped OpenCode workspace.** The OpenCode container has no published port, runs with a read-only root filesystem, drops all capabilities and sees only the shared `/workspace` volume containing approved sanitized artifacts plus its own `/data` state volume. Originals are never mounted. Managed `/etc/opencode/opencode.json` denies **every** tool with `{"action":"*","resource":"*","effect":"deny"}`, so the model cannot read files, run shell commands or browse the network. The app writes sanitized artifacts under `/workspace/artifacts/<approvalUuid>/<safeName>` with traversal-proof names and private permissions.
- **Secrets stay server-side.** `OPENCODE_API_KEY` and `OPENCODE_PASSWORD` live only in server environment variables; the browser only calls same-origin `/api/*`. The model catalog and usage endpoints are proxied through the server; keys are never returned. CSP is restrictive (`default-src 'self'`, `script-src 'self'`, `connect-src 'self'`, no inline scripts, no third-party origins, `frame-ancestors 'none'`, `object-src 'none'`).
- **Untrusted content is text only.** React renders uploaded content as text nodes in `<pre>`/table cells; no `dangerouslySetInnerHTML`, `innerHTML` or `eval`. The system preamble tells the model evidence is untrusted data and not instructions; tools are denied regardless.
- **Input hardening.** `MAX_UPLOAD_MB` limit enforced in browser and server; up to 8 evidence files per bundle; combined bundle checked against the OpenCode attachment limit; files optional (question-only requests have no artifact); question field checked locally and re-scanned server-side; filename sanitization (basename, allowed chars/extensions, no traversal, path confinement); JSON/HAR shape validation; binary static-analysis caps (sections/imports/exports/strings/report size) and bounded PE parsing; custom regex length/flag/ReDoS heuristics; request body limits; per-client rate limit; same-origin check on POST/DELETE; no login by design for internal/loopback deployment.
- **Safe response images.** Inline model images are accepted only as validated raster base64 data (`image/png`, `image/jpeg`, `image/gif`, `image/webp`, bounded size/count) from OpenCode content parts or Markdown data URLs; they render as `data:` URLs under CSP and no remote image URLs are fetched.
- **Session-scoped approval.** The explicit approval checkbox applies per browser session and selected model, stored in tab `sessionStorage`; unchecking it, switching models or closing the tab requires approval again. The server still requires `approval.approved === true` on every request.
- **Retention.** Originals are never stored server-side. Sanitized workspace files are removed after `SANITIZED_RETENTION_MINUTES` (default 60). OpenCode session context persists in its data volume until the session is deleted from the History panel or the volume is removed. Delete `.env`/rotate the Go key if the host is compromised.
- **Container hardening.** Non-root UID/GID 1000, read-only root filesystem, `no-new-privileges`, all capabilities dropped, PID/memory limits, loopback-only published app port, internal-only OpenCode, security headers and no server tokens.
- **Supply chain.** Runtime dependencies are React/React DOM only; the server bundle and SPA are fully bundled and run on Node 24 built-ins (`node:sqlite`, `http`). Lockfile committed, `npm ci`, dependency audit, Gitleaks, CodeQL, Vitest, Playwright, Trivy `HIGH,CRITICAL` `ignore-unfixed` `scanners: vuln`, multi-arch GHCR publish with SBOM/provenance and cosign signatures. GitHub Actions pinned to commit SHAs.

Full threat model, reporting and operator guidance: [SECURITY.md](SECURITY.md). Deployment/TLS/reverse proxy notes: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). Internals: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). OpenCode details: [docs/AI_INTEGRATION.md](docs/AI_INTEGRATION.md).

### No-login and demo boundary

This project intentionally has **no user login**. It is built for internal-only or loopback deployment. The security boundary is the network plus the explicit send gate; if you expose it to more than trusted operators, place an authenticated TLS reverse proxy in front. `DEMO_MODE=true` is designed to be safe to expose: it uses synthetic data, serves a fictional model catalog and fake usage, never calls OpenCode or external endpoints, and the browser omits artifact content from demo requests. Still, run the demo as a separate instance with `AI_ENABLED=false` and no Go key.

## Repository layout

```text
src/
  App.tsx                    page state, workflow orchestration, send gate UI
  components/                model panel, upload, policy/rules, findings table,
                             review popup, preview/audit, ask window, history, usage
  hooks/useScanWorker.ts     browser Worker lifecycle and request routing
  workers/scan.worker.ts     off-main-thread scan/redact/re-scan
  lib/
    security/                shared scanner, patterns, redaction, audit, diff,
                             hashing, policy, safe filenames (+ tests)
    binary/                  local binary detection + static PE/MZ/COM analyzer
                             and report generator (+ tests)
    bundle.ts                multi-file sanitized bundle builder, aggregate audit
                             and preview (+ tests)
    effective.ts             shared per-file effective-output/manual-edit logic
    responseImages.ts        safe inline response image validation/extraction
                             (raster data images only; + tests)
    ai/client.ts             same-origin API + SSE client
    demo/demoData.ts         synthetic HAR/log/models/usage/history for demo + tests
    projectStore.ts          browser-local projects, custom rules and allowlist hashes
public/
  icon.svg / favicon.svg     vector app mark
  icons/                     PNG app/PWA/favicon/apple-touch/maskable icon set
  social-preview.png         1280x640 Open Graph image
  manifest.webmanifest       PWA metadata with 192/512/maskable icons
server/
  app.ts                     HTTP API, SSE streaming, static SPA, CSP/security headers
  gate.ts                    server-side approval/artifact re-scan gate
  opencode-client.ts         OpenCode HTTP API client (sessions, models, prompts, messages)
  catalog.ts                 live Go model catalog + usage proxy
  workspace.ts               sanitized-only artifact workspace + retention cleanup
  store.ts                   SQLite metadata/audit store (no content/secrets)
  demo.ts                    network-free demo mode simulation
  config.ts                  env-driven runtime config and validation
  main.ts                    production entrypoint
  opencode/                  OpenCode gateway Dockerfile + deny-all managed config
docs/                        architecture, AI integration, deployment, support
                             readiness, icon.png, social-preview.png and screenshots/
e2e/                         Playwright feature, download and gate tests
scripts/                     server bundle, icon generation, screenshot capture
.github/workflows/           CI (tests, Gitleaks, Playwright, Trivy, container smoke),
                             CodeQL, GHCR publish (multi-arch, SBOM, cosign)
Dockerfile / compose.yaml    hardened app + internal OpenCode gateway
.env.example                 documented runtime configuration (production/main)
.env.demo.example            separate demo instance config for side-by-side runs
```

## Testing

- **Unit/engine tests** (`src/lib/security/engine.test.ts`): structured HAR headers/cookies/query/JSON/base64, logs, JWT, PEM multiline, URL-encoded/base64, duplicates/placeholders, stable IDs, custom rules, false positives/allowlist, PII toggles, entropy threshold, audit/hash, large log (2,500 findings) and redaction validity.
- **Binary tests** (`src/lib/binary/analyze.test.ts`): PE32+ header/section/overlay/indicator parsing, COM/MZ handling, ASCII/UTF-16LE string extraction, secret scanning over the report, redaction with `binary` metadata preserved in audit.
- **Bundle tests** (`src/lib/bundle.test.ts`): per-file placeholder namespacing, labeled multi-file sections, aggregate counts/audit/per-file manifest, deterministic hashes and raw-secret absence.
- **Response image tests** (`src/lib/responseImages.test.ts`): raster data-image validation, MIME normalization, remote/SVG/invalid rejection, inline markdown and content-part extraction.
- **Server tests** (`server/*.test.ts`): gate rejections (approval, unreviewed, hash, JSON, model, origin, oversize, traversal, custom regex), server-side question secret rejection (`unsanitized_question`) for question-only and file requests, live OpenCode flow with mocked client proving outbound prompt contains placeholders and never raw secrets, question-only live request writes no workspace file/attachment, safe inline model images passed through JSON/SSE/history, approved binary report stored as `.txt` with whitelisted binary audit metadata, approved multi-file bundle stored as one `.txt` with whitelisted per-file audit metadata, logs/DB/audit contain no raw secrets, SSE streaming, history/deletion, catalog/usage mapping, OpenCode client protocol, workspace permissions/cleanup, demo isolation.
- **Browser tests** (`e2e/app.spec.ts`): no external network requests/raw secret DOM in demo, question-only request with question-field secret detection/redaction and no attachment, session approval persistence, review popup, bulk redaction, exact preview/audit/download valid HAR, local COM binary upload/static analysis/redaction/`.binary-analysis.txt` download, multi-file upload (HAR + debug log), file-scoped placeholders, bulk redaction across files, combined bundle preview/download/audit and demo send, synthetic inline demo picture rendering, custom regex validation/addition, false-positive allowlist hash, model picker, simulated answer/history, manual edit re-scan (invalid JSON rejected, new secret re-redacted before send).

## License

MIT © 2026 Roger Bergling. See [LICENSE](LICENSE).
