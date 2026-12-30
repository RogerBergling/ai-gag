# Architecture

`ai-gag` is a local-first egress gate made of three runtime parts:

1. **Browser SPA** (`src/`) — React 19 + Vite 7. Ingests files, runs the shared security engine in a Web Worker, presents review/policy/preview/audit UI, and talks only to same-origin `/api/*`.
2. **App server** (`server/`, bundled to `server/dist/app.mjs`) — Node 24 + built-in `http`/`node:sqlite`. Serves the static SPA, enforces the server send gate, stores app metadata/audit, manages the sanitized-only workspace, proxies Go model catalog/usage, and drives OpenCode sessions over its HTTP API.
3. **OpenCode gateway** (`opencode/`) — pinned OpenCode 2.7.0 image with a deny-all managed config, no published port, and only sanitized workspace + OpenCode data volumes mounted.

```text
Browser tab (untrusted input, trusted execution boundary for raw data)
  File/paste ──► scan.worker.ts
                   ├─ text path: detectFormat (HAR / JSON / text)
                   │    ├─ scanStringContent (patterns, URL/cookies, encoded values, PII, entropy, custom rules)
                   │    ├─ JSON tree walker (paths, headers/cookies/query/form objects, embedded JSON/base64)
                   │    └─ overlap resolution + allowlist hash filtering + placeholder mapping
                   ├─ binary path (EXE/PE/MZ/COM): isBinaryUpload ──► analyzeBinary
                   │    ├─ bounded PE header/section/import/export/overlay parsing
                   │    ├─ entropy, ASCII + UTF-16LE strings, heuristic indicators
                   │    └─ local text report ──► analyzeDocument (same secret scanner as text path)
                   ├─ redactDocument (text spans or edit-tree JSON transforms)
                   └─ audit + SHA-256 + side-by-side diff (binary metadata added to audit)
  Main thread ──► findings table + review popup + policy/rules/allowlist UI
              ──► exact sanitized preview + download/export
              ──► question + explicit approval
                        │ POST /api/ai/stream (SSE)
                        ▼
App server
  ├─ same-origin + rate limit + JSON body cap
  ├─ verifyApprovedPayload (server/gate.ts)
  │    ├─ approval / question / model in live catalog
  │    ├─ content size (MAX_UPLOAD_MB and 20 MiB OpenCode cap)
  │    ├─ SHA-256, HAR/JSON shape, custom regex validation
  │    └─ re-run shared analyzeDocument + allowlist hash check
  ├─ workspace.writeArtifact(/workspace/artifacts/<uuid>/<safeName>)
  ├─ SQLite metadata + audit (no content, questions or answers)
  └─ OpenCodeClient (Basic auth: opencode:<OPENCODE_PASSWORD>)
        ├─ GET/POST /api/session           (opencode-go/<model>)
        ├─ POST   /api/session/:id/prompt  (file:///workspace/...)
        ├─ GET    /api/session/:id/message (poll assistant text/completion)
        └─ DELETE /api/session/:id
                        │ internal network only
                        ▼
OpenCode server (cwd /workspace, /etc/opencode/opencode.json denies all tools)
  ├─ /workspace  ← shared sanitized-only artifact volume
  ├─ /data       ← OpenCode SQLite, config, sessions (history)
  └─ OpenCode Go inference (opencode-go/<model>)
```

## Shared security engine

`src/lib/security/` is imported both by the browser Worker and by the server bundle, so the browser preview and the server gate use the same detection/redaction rules.

| Module | Responsibility |
| --- | --- |
| `types.ts` | Finding, policy, audit, target and redaction result types |
| `policy.ts` | Default profiles, PII presets, entropy defaults, custom regex validation and flag normalisation |
| `patterns.ts` | Built-in regex patterns, assignment/query/header/cookie/PII/entropy/custom scanning, masking, base64/percent decoding helpers |
| `engine.ts` | Format detection, recursive HAR/JSON walker, overlap resolution, stable IDs, placeholder assignment, allowlist filtering, redaction edit tree, preview diff, audit summary |
| `diff.ts` | Bounded side-by-side line diff for previews |
| `sha256.ts` | Web Crypto SHA-256 + salted finding value hash (`sha256("ruleId\nrawValue")`) |
| `filenames.ts` | Basename/extension sanitization, redacted download names and `.binary-analysis.txt` report names |
| `text.ts` | Control-character stripping without regex control escapes |

### Binary static analysis

`src/lib/binary/` handles Windows executable/dump evidence locally in the Worker, without executing or uploading the binary:

- **`detect.ts`** — extension/MZ-magic routing for `.exe`, `.com`, `.dll`, `.sys`, `.scr`, `.ocx`, `.cpl`, `.drv`, `.efi` and MZ-PE files. Binary uploads are read as an `ArrayBuffer` and sent only to the Worker.
- **`analyze.ts`** — `analyzeBinary` performs bounded static parsing: PE/COFF optional header (PE32/PE32+), machine/architecture, compile timestamp, subsystem, entry point, image base, DLL characteristics, Authenticode certificate-table presence (not verified), section table with entropy and R/W/X flags, imports/exports, overlay size, ASCII/UTF-16LE strings and heuristic indicators (notable APIs, W+X sections, high-entropy sections/files, embedded URLs/emails/scripts). DOS `.com` and MZ-without-PE inputs get entropy/string/indicator analysis.
- **Report → shared scanner** — the analyzer emits a deterministic text report (file hashes/size, headers, sections, imports/exports, indicators, strings, notes) capped at 450,000 chars. `analyzeBinaryDocument` runs `analyzeDocument` over that text and attaches `meta.sourceKind = 'binary'` plus `meta.binary` metadata. Redaction, preview, audit, approval and the server gate therefore use the normal text path; the original binary is never persisted or sent. Sanitized downloads use `.binary-analysis.txt`; safe filename sanitization turns the server attachment into a `.txt` file, and the server audit whitelists only the binary metadata summary.
- **Limits** — up to 1,200 strings (4+ printable chars, 300 chars each), 64 MiB string scan, 128 sections, 128 import DLLs/500 functions, 200 exports, 4 MiB per-section / 16 MiB total section / 8 MiB overall entropy samples. Truncation is surfaced as a warning. Static analysis only: no execution, disassembly, unpacking, sandboxing, signature verification or malware verdict.

### Format handling

- **HAR detection:** valid JSON whose root has `log.entries` array. Generic JSON is everything else that parses. Anything else (or invalid JSON) is treated as text with a warning; manual edits of HAR/JSON use a strict format hint so broken JSON is rejected.
- **JSON/HAR findings** carry a path of keys/indices plus transform markers:
  - `{json:true}` for embedded JSON strings (e.g. `postData.text`, `response.content.text`, nested serialized JSON),
  - `{base64:true}` for HAR content/postData with `encoding: "base64"`.
  Redaction builds an edit tree, clones the parsed document, applies string edits bottom-up, parses/stringifies embedded JSON and decodes/re-encodes base64 transforms, then serializes valid JSON with matching pretty/compact style.
- **Structured HAR context:** header/cookie/query/form objects (`{name, value}`) are recognized by path and scanned using their sibling name, so `X-Api-Key: rawsecret` and cookie values are handled even when the value has no recognisable token prefix. Authorization Bearer/Basic patterns generalise inner token spans, preserving the `Bearer `/`Basic ` prefix while redacting the credential.
- **Text/log findings** carry character offsets; line/column are computed from a line-start index. Multiline matches (PEM blocks) preserve the newline count so line structure stays stable. Percent-encoded and base64-encoded secrets map back to the raw encoded span and are replaced as a whole; HAR base64 bodies are decoded, scanned structurally and re-encoded.
- **Overlap resolution:** candidates are sorted by priority (explicit token patterns > cookie/auth header > structured field > custom > named assignment > PII > entropy), then confidence/severity/document order. Overlapping candidates are dropped so one span is never redacted twice. The remaining set is sorted in document order for placeholder numbering.

### Stable IDs, placeholders and allowlist

- Finding IDs are deterministic FNV-1a hashes of `ruleId + target path/span + offsets`, with a collision suffix if needed. Repeat scans produce the same IDs.
- Placeholders are `[REDACTED:<TYPE>_<n>]`, numbered per placeholder type in document order. A raw value map ensures every occurrence of the same value reuses the same placeholder; different values increment the counter.
- Raw values never leave Worker memory in public findings. A salted SHA-256 value hash (`ruleId + "\n" + rawValue`) is returned for allowlisting. False-positive decisions add `{ruleId, valueHash, label, createdAt}` to the browser project allowlist and emit the hash in the approval payload, but **only for optional-PII, entropy and custom-rule findings**. Core secret categories (credential/token/key/cloud/database/cookie and card/SSN) are always blocking and non-allowlistable; the server gate ignores client hashes for them. See `isAllowlistableFinding` / `isBlockingFinding` in `policy.ts`.

### Manual edits

Editing the sanitized text marks the manual draft dirty and clears the effective output. **Validate & re-scan** sends the edited text to a fresh Worker `analyzeDocument` with the original format hint (strict JSON/HAR). Findings are default-redacted, producing a new cleaned draft and a rescan audit. Further per-finding keep/false-positive choices recompute redaction. Only a clean, non-dirty rescan yields an effective output; the server gate still re-verifies the final text.

## Server modules

| Module | Responsibility |
| --- | --- |
| `config.ts` | Parses env vars, clamps limits, derives `maxAttachmentBytes`, validates live AI requirements |
| `app.ts` | HTTP routing, static SPA with CSP/security headers, SSE streaming, rate limiting, same-origin checks, metadata endpoints |
| `gate.ts` | Approval/artifact validation, server-side re-scan, allowlist hash matching, audit sanitization/merge with server verification, whitelisted binary audit summary |
| `workspace.ts` | Sanitized artifact writing under `/workspace/artifacts/<uuid>/<safeName>` (mode 0600/0700), path confinement, retention cleanup |
| `store.ts` | SQLite schema: `sessions` + `audits`; metadata/audit only; follow-up audit rows; latest-audit subquery per session (no duplicate rows); cascade delete |
| `opencode-client.ts` | Basic-auth client: health, create session with `{providerID:'opencode-go', id}`, model switch, latest-assistant baseline, prompt with `file://` attachment, assistant message polling with previous-message exclusion, session interrupt, cursor-paginated history extraction (questions unwrapped from `<question>`), best-effort delete |
| `catalog.ts` | Live Go models/usage fetch + mapping, in-memory model cache, error redaction |
| `demo.ts` | In-memory seeded history, demo catalog/usage, fake audit and simulated answer (streaming/JSON) with no OpenCode/external calls |
| `main.ts` | Wires dependencies, starts server, cleanup timer, graceful shutdown |

### API surface

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Liveness `ok` |
| `GET` | `/api/config` | Public mode/limits/version/reason |
| `GET` | `/api/models` | Live Go catalog (or demo catalog); 503 when AI disabled |
| `GET` | `/api/usage` | Live Go usage meters (or demo usage) |
| `GET` | `/api/sessions` | App metadata + audit summaries (or demo history) |
| `GET` | `/api/sessions/:id` | Session metadata + messages from OpenCode (or demo messages) |
| `DELETE` | `/api/sessions/:id` | Delete app metadata/audit + OpenCode session |
| `POST` | `/api/ai/ask` | Gate + wait for answer, JSON response (also used by tests) |
| `POST` | `/api/ai/stream` | Gate + SSE `session` / `delta` / `done` / `error` events |

### SSE streaming

The server sends JSON SSE events:

```text
data: {"type":"session","appSessionId":"...","opencodeSessionId":"ses_...","artifactSha256":"...","demo":false}
data: {"type":"delta","text":"partial cumulative assistant text"}
data: {"type":"done","appSessionId":"...","answer":"final text","audit":{...},"demo":false}
data: {"type":"error","code":"opencode_failed","message":"Safe error message"}
```

For live mode, the app records the previous assistant message ID as a baseline, then polls OpenCode's assistant message endpoint (`order=desc&limit=10`) for a new message created at/after the prompt timestamp until `time.completed`, emitting cumulative text changes. `res.close` aborts the wait and calls OpenCode's session interrupt endpoint. Gate errors happen before SSE headers and return a normal JSON 4xx/5xx response.

## Demo mode

When `DEMO_MODE=true`:

- `/api/config` reports `aiMode: "demo"`.
- `/api/models` and `/api/usage` return fixtures from `src/lib/demo/demoData.ts` without fetching.
- `/api/sessions` returns two seeded fake sessions; `/api/sessions/:id` returns fake conversation messages.
- `/api/ai/ask` and `/api/ai/stream` only validate question/model, then call `simulateDemoRequest` which builds a canned answer from metadata/question/audit counts and stores it in the in-memory `DemoStore`. No OpenCode client, workspace writes, models provider or usage provider is touched.
- The browser omits `content` (the sanitized artifact) from demo requests, so even uploaded content stays in the tab. Demo sessions reset on restart.

## Frontend state flow

- `useScanWorker` owns one module Worker; requests are correlated by id with a 60s timeout. Scan progress events update a progress bar.
- A new file resets scan/manual/chat state and starts a Worker scan. Text files are decoded as UTF-8 and sent as text; binary uploads are kept as an `ArrayBuffer` only for the Worker's local static analysis. Binary `ScanMeta`/`BinaryInfo` drives the file badge, report notice and `.binary-analysis.txt` download name. Policy, project, custom-rule or allowlist-project changes trigger a re-scan preserving decisions by stable finding ID.
- A redaction effect runs `worker.redact` whenever decisions change, updating the side-by-side preview, audit and effective payload. Raw secrets never cross the Worker boundary in public findings; the sanitized string itself is returned for the approved preview/download/send path (and stays in tab memory).
- `effective` is non-null only when no high-confidence finding remains unresolved/kept raw and any manual edit has been re-scanned clean; this gates download, copy, approval checkbox and send.
- History loading fetches metadata/messages from `/api/sessions/:id`; sending with an active session appends to that OpenCode session (new artifact appended to workspace, new audit row, model switched if needed). App DB never stores chat text.

## Build and deployment

- **Client:** Vite 7 + TypeScript 5.9 + React 19, no source maps, Worker emitted as a separate asset, CSS variables with automatic light/dark.
- **Server:** esbuild bundles `server/main.ts` (including shared security engine) into `server/dist/app.mjs`; no production npm dependencies at runtime.
- **App container:** multi-stage Node 24 Alpine build → Node 24 Alpine runtime running as UID 1000, read-only rootfs, source-free image (only `dist/`, `server/dist/`, `package.json`).
- **OpenCode container:** `opencode/Dockerfile` extends pinned official `ghcr.io/anomalyco/opencode:2.7.0` digest, copies deny-all `/etc/opencode/opencode.json`, prepares `/data` + `/workspace/artifacts` owned by UID 1000, sets XDG paths under `/data`, exposes no ports.
- **Compose:** app + opencode on an internal network; shared `sanitized-workspace` volume at `/workspace`; app DB `ai-gag-data`; OpenCode `opencode-data`. Both non-root, cap-drop ALL, no-new-privileges, read-only rootfs, tmpfs `/tmp`, resource limits, log rotation, healthchecks.
- **CI:** typecheck/lint/Vitest coverage/build; Gitleaks; Playwright; compose validation, image builds, Trivy `HIGH,CRITICAL` scans, hardened container smoke test; CodeQL; publish to GHCR multi-arch with provenance/SBOM/cosign.
