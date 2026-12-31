# AI integration — OpenCode Go gateway

AI is optional and gated. With `AI_ENABLED=false` the app remains fully usable for local scan, review, redaction, preview, download and audit export. With `DEMO_MODE=true` the AI experience is simulated locally with no network calls.

## Components

```text
Browser ── same-origin /api/ai/stream ──► ai-gag app server
                                             ├── server/gate.ts re-scan + approval
                                             ├── server/workspace.ts /workspace/artifacts
                                             ├── server/catalog.ts Go models + usage
                                             └── server/opencode-client.ts Basic auth
                                                        │ internal network only
                                                        ▼
                                             opencode serve (OpenCode 2.7.0)
                                             cwd /workspace · tools denied
                                                        │ OPENCODE_API_KEY
                                                        ▼
                                             OpenCode Go inference (opencode-go/<model>)
```

- The browser never calls `opencode.ai` or the OpenCode server directly. Its CSP restricts network access to same-origin `/api/*`.
- `OPENCODE_API_KEY` and `OPENCODE_PASSWORD` are read only by server processes (`ai-gag` and the internal OpenCode container). They are never returned to the browser.
- The app uses the OpenCode v2 HTTP API: `POST /api/session` with model `{providerID:"opencode-go", id:"<model-id>"}`, `POST /api/session/:id/prompt` with `files: [{uri:"file:///workspace/artifacts/<uuid>/<safeName>"}]`, `GET /api/session/:id/message?order=desc&limit=10` for polling assistant text/completion, `POST /api/session/:id/model` to switch models, `GET /api/session/:id/message?order=asc&limit=200` for history, and `DELETE /api/session/:id`.
- OpenCode stores the session and conversation history in `/data` (its `opencode-data` volume). The app stores only metadata/audit rows in SQLite.

## Model catalog and usage

Fetched live server-side, never hardcoded in the browser:

- `GET https://opencode.ai/inference/go/v1/models` (optional Bearer key for workspace-scoped catalog) → filtered to `type === "chat"` models with a supported API family and mapped to:
  - `id`, `openCodeModel` (`opencode-go/<id>`), `name`, `provider`, `description`, `family`, `openWeights`;
  - capabilities: tools, reasoning + effort levels, structured output;
  - modalities input/output;
  - context/output limits;
  - cost per 1M tokens: input, output, cache read, cache write (null when absent);
  - Go metadata: monthly usage allowance per Go / Go Plus / Go Teams, training flag, ZDR flag, limited regions, featured, default.
- `GET https://opencode.ai/inference/go/v1/usage` with `Authorization: Bearer <OPENCODE_API_KEY>` → `rolling` (5-hour), `weekly`, `monthly` meters with `status`, `percent`, `resetsAt`.

The server caches the catalog for `AI_MODELS_CACHE_SECONDS` (default 300). Errors are mapped to generic messages; keys and upstream bodies are not returned. In demo mode both endpoints return fictional fixtures without any network request.

The UI shows the model picker, description, capability/privacy badges, limits, cost per 1M tokens, Go allowance per plan, warnings when training is allowed or ZDR is false, and Go usage meters. Prices are always live from the catalog, not hardcoded.

## Workspace and container boundary

- OpenCode is a separate internal container with no published port.
- Shared volume `sanitized-workspace` is mounted at `/workspace` in both the app and OpenCode containers. The app writes approved sanitized artifacts to `/workspace/artifacts/<approvalUUID>/<safeName>` with mode `0600` in `0700` directories; both services use UID/GID `1000`.
- Original files are never mounted or stored. The OpenCode container has only `/workspace` (sanitized artifacts) and `/data` (its own state). Windows binaries are analyzed locally in the browser; only their sanitized text report is attached, with a safe `.txt` filename. Multiple files are combined locally from their already-sanitized outputs into one labeled `evidence-bundle-N-files.txt` attachment; original files are never included in the bundle. Question-only requests write no workspace artifact and attach no file.
- Managed config `/etc/opencode/opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "opencode-go/deepseek-v4.1-flash",
  "permissions": [
    { "action": "*", "resource": "*", "effect": "deny" }
  ]
}
```

  The deny rule is appended after OpenCode's base defaults and denies every tool action (read/edit/shell/webfetch/websearch/MCP/etc.). OpenCode only answers using the prompt and its file attachment; it cannot browse or execute anything.
- `OPENCODE_DISABLE_FREE_MODELS=1` hides free models so only Go-session models are selectable.
- Attachments are referenced by `file://` URI, not inline base64 blobs, and respect OpenCode's 20 MiB per-item limit. `MAX_UPLOAD_MB` can be raised for local scanning/download, but AI sends reject artifacts larger than 20 MiB (for multi-file analysis this applies to the combined sanitized bundle).

### Running live locally outside Compose

If you run the app server and `opencode serve` directly on the host for live development, start `opencode serve` with its working directory set to the same absolute directory as `SANITIZED_WORKSPACE_DIR`, and put a copy of `opencode/opencode.json` in that directory (or a parent) so the deny-all tool policy is loaded. Set `OPENCODE_SERVER_URL=http://127.0.0.1:4096`, `OPENCODE_PASSWORD` and `OPENCODE_API_KEY` for both processes. In Compose the shared path is `/workspace`, so the default configuration needs no changes.

## Send flow

1. Browser confirms every loaded file has no unreviewed high-confidence findings, no high-confidence finding is kept raw, any manual edit is re-scanned clean, a question is entered, the model is chosen, and the explicit approval checkbox is ticked (remembered per browser session/model in `sessionStorage`). The question field is scanned/redacted locally in the Worker; the outbound preview/chat use the sanitized question. With multiple files, it also builds the combined sanitized bundle and verifies it fits the attachment limit. Files are optional: with no files loaded, only the checked question + model + approval are required.
2. Browser sends `POST /api/ai/stream`:
   - **with files**: sanitized question, model id, project, filename, format, exact sanitized content (single artifact or combined bundle text), SHA-256, policy summary, custom rules, allowlist hashes, audit summary, approval object and optional `sessionId`;
   - **question-only**: sanitized question, model id, project, `fileName: "question-only"`, `format: "text"`, policy summary, allowlist hashes, approval object and optional `sessionId` — no `content`, hashes or audit. (Demo question-only payloads omit policy/custom rules so regex patterns are not sent to the demo endpoint; the browser still sanitizes locally.)
3. Server validates and re-scans with the shared engine (`verifyApprovedPayload`): it re-scans the submitted question text against the policy/custom rules and rejects remaining blocking findings (`unsanitized_question`); for artifact/bundle requests it also re-scans the entire submitted content (all bundle sections/headers for multi-file bundles) and rejects remaining blocking findings; client allowlist hashes are honored only for optional-PII, entropy and custom-rule findings, never for core secret rules. For question-only requests it accepts the approved checked question with a zero-count audit and no artifact checks. It never logs or returns content/matches.
4. Server writes the artifact/bundle to the workspace (skipped for question-only) and creates or continues an OpenCode session using `opencode-go/<model>`. Question-only sessions store `fileName: "question-only"` and an empty artifact hash.
5. Server sends a fixed system preamble plus `<question>…</question>` and, when present, attaches the sanitized file via `file://`. Evidence requests use a preamble that explains untrusted evidence, labeled multi-file sections and file-scoped placeholders; question-only requests use a preamble stating that no evidence file is attached and that the model must not claim to have inspected one. Both preambles state the model has no tools and must return plain text.
6. If the model/OpenCode response includes safe inline raster images (validated base64 `png/jpeg/gif/webp` content parts or Markdown data URLs, bounded size/count), they are passed through the `done` event / JSON response and history and rendered in the chat as `data:` images. Remote image URLs and SVG are ignored; no external image request is made.
6. Server records the previous assistant message ID, polls OpenCode messages for the new assistant response, streams cumulative deltas to the browser over SSE, then persists/returns the audit summary. A Stop action aborts the browser stream and calls OpenCode's `/interrupt` endpoint. On completion the artifact remains in the workspace until `SANITIZED_RETENTION_MINUTES` cleanup; failed/cancelled requests remove the artifact in `finally`. History loads cursor-paginated messages from OpenCode for the session; deleting history deletes the OpenCode session and app metadata/audit.

### API request example (server-side gate input)

```json
{
  "question": "What are the highest-risk requests? (checked/sanitized locally and re-scanned server-side)",
  "model": "deepseek-v4.1-flash",
  "project": "Default project",
  "fileName": "checkout.har",
  "format": "har",
  "content": "…exact sanitized HAR with [REDACTED:…] placeholders… (for question-only omit content/fileName/format/sha256/audit; policy/allowlistHashes are optional but allow question re-scan with custom rules)…",
  "sha256": "<64 hex sha256 of content>",
  "originalSha256": "<64 hex fingerprint of original>",
  "originalBytes": 12345,
  "policy": {
    "profile": "balanced",
    "pii": { "emails": true, "usernames": false, "ips": false, "hostnames": false },
    "entropy": { "enabled": true, "threshold": 4.5, "minLength": 24 },
    "customRules": []
  },
  "allowlistHashes": ["<salted sha256 for each false-positive finding>"],
  "audit": { "…audit summary counts, policy and hashes only…": true },
  "approval": { "approved": true, "approvedAt": "2026-12-30T12:00:00.000Z", "unreviewedHighConfidence": 0 }
}
```

## What is / is not sent to the model

| Sent | Not sent |
| --- | --- |
| Sanitized user question (≤ 4,000 chars; detected secrets/PII replaced with placeholders locally and re-checked server-side) | Original file or original binary executable |
| If files are loaded: exact approved sanitized artifact, sanitized binary static-analysis report, or labeled multi-file sanitized bundle as one `file://` attachment (≤ 20 MiB); if no files, no attachment | Original files, raw evidence secret values or masked previews |
| Typed placeholders like `[REDACTED:API_KEY_1]` (later files in a multi-file bundle prefixed, e.g. `[REDACTED:FILE2_API_KEY_1]`) | Placeholder-to-original mapping |
| Filename (sanitized basename, or `question-only`), format/size metadata | OpenCode key, OpenCode password, allowlist hashes' preimages |
| Model reference `opencode-go/<id>` and safe inline raster images returned by the model to the chat UI | Local raw logs, local project storage, other sessions' artifacts, remote image fetches |

If the selected model outputs images (depends on the live OpenCode Go catalog's output modalities; chat models typically return text only), safe inline raster images are displayed. Remote image URLs are never fetched by the browser.

The model provider receives the request according to its own privacy terms; the catalog's `go.training`/`go.zdr` flags are shown in the UI. If a model trains on data or is not ZDR, the UI displays a warning. Approve only if that matches your data policy.

## OpenCode Go key setup

1. Subscribe to OpenCode Go in the OpenCode Console.
2. Create a personal API key or service-account key covered by Go (Console → API keys).
3. Put it in `.env` as `OPENCODE_API_KEY=...` along with a long random `OPENCODE_PASSWORD=...`.
4. Set `AI_ENABLED=true`, `DEMO_MODE=false`. The app passes the key to the OpenCode container via `.env`; the container exposes Go models as `opencode-go/<model-id>`.
5. `docker compose up -d --build` and open the UI. The model picker loads the live Go catalog; the sidebar shows Go 5-hour/weekly/monthly usage. If the catalog or usage endpoint fails, check key validity/subscription and container logs (never paste keys into logs).

## Demo mode

With `DEMO_MODE=true`:

- No OpenCode request is made even if services are running.
- The browser does not send `content` to `/api/ai/stream`; only question, model id, project, filename, format, policy/audit metadata and approval are sent to the local demo endpoint.
- Server returns a canned answer referencing the audit counts and explaining the gate; streaming emits incremental demo chunks.
- Demo sessions/models/usage are fictional and reset on restart (two seeded history entries remain). Safe to show to anyone.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `/api/models` returns 503 `ai_disabled` | `AI_ENABLED=true`, `DEMO_MODE=false`, `OPENCODE_PASSWORD` and `OPENCODE_API_KEY` set; restart app |
| Model catalog fetch fails | `OPENCODE_MODELS_URL` reachable from server; Go key valid; `AI_ENABLED=true` |
| Send returns `unsanitized_artifact` | A high-confidence finding is still raw in the artifact; redact it or mark false positive in review, then re-approve |
| Send returns `attachment_too_large` | Sanitized artifact exceeds 20 MiB OpenCode per-item limit; trim/split or raise nothing beyond OpenCode's limit |
| `opencode_unreachable` / 502 | OpenCode container healthy (`docker compose ps`), `OPENCODE_PASSWORD` matches, `OPENCODE_SERVER_URL=http://opencode:4096` |
| Model unavailable / provider 400 | Go key subscription/model access/privacy settings; container logs show only sanitized provider error, never raw prompt |
| History empty after restart | `opencode-data` volume mounted at `/data`; sessions persist there; app DB stores metadata only |
| Demo answer looks canned | Expected in `DEMO_MODE=true`; it is a local simulation with no model call |
