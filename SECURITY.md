# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security vulnerability.

Use GitHub's private vulnerability reporting on this repository:
<https://github.com/RogerBergling/ai-gag/security/advisories/new>.

Include the affected version/commit, a minimal reproduction, impact and any suggested fix. Do not attach a real HAR/log file or real credentials. Use synthetic fixtures with fake secrets (`src/lib/demo/demoData.ts` is a good example). There is no bounty program.

## Supported versions

| Version | Supported |
| --- | --- |
| `0.1.x` / `latest` image | Yes |
| `main` | Yes |

## Security model

`ai-gag` is an egress gate: the original evidence stays in the browser, and a deterministic scan → review → redact → preview → approve flow decides what may cross into the AI boundary.

### Data path

1. **Browser only until approval.** Selected files (one or more, up to 8 per analysis; files are optional) are read in the tab and sent to a module Web Worker. Parsing, detection, hashing, custom rules, redaction, diff preview and audit generation run per file in the Worker. The question text field is also scanned/redacted locally in the Worker with the active policy before sending, showing a secret-check notice and sanitized outbound preview. Windows binaries (PE/MZ/EXE/COM and related executable extensions) are analyzed statically inside the Worker (headers, sections/entropy, imports/exports, overlay, printable ASCII/UTF-16LE strings, heuristic indicators) and converted to a bounded text report that is then scanned and redacted by the same engine; the original binary is never posted to the backend, executed, written to server disk or included in the report. Text originals likewise stay in the tab. For multiple files, the browser assembles the combined evidence bundle locally from the already-sanitized per-file outputs only; original files are never included in the bundle or sent to the backend. With no files loaded, only the checked/redacted question is sent after approval.
2. **Placeholder mapping stays local.** Raw matched values are kept only inside Worker memory. The main thread receives masked previews, metadata and salted value hashes (for allowlisting false positives). The mapping to typed placeholders such as `[REDACTED:API_KEY_1]` is never serialized, logged, stored in local storage, included in audit metadata or sent to the model. In multi-file bundles, later files are given a file-scoped placeholder prefix (for example `[REDACTED:FILE2_API_KEY_1]`) so different values across files cannot be conflated.
3. **Explicit approval.** Every loaded file must have its sanitized preview unlocked before download/send is allowed; any unreviewed or kept blocking finding in any file keeps the combined bundle locked. Core secret findings (credentials, tokens, keys, cloud/database secrets, cookies, cards/SSN blocks) cannot be kept raw and cannot be allowlisted away for model egress; they must be redacted. False-positive allowlisting is limited to optional PII (emails/usernames/IPs/hostnames), entropy and custom-rule findings and stores only a salted SHA-256 value hash in the project allowlist, never the raw value. A manual edit to a file's sanitized output marks that file's preview stale and requires a Worker re-scan; invalid HAR/JSON is rejected. Approval is explicit per browser session and selected model, stored in tab `sessionStorage` until unchecked, switched to another model or the tab closes; every request still sends `approval.approved === true` and the server re-validates it. When no files are loaded, approval sends only the checked/redacted question (no attachment).
4. **Server-side gate.** `POST /api/ai/ask` and `/api/ai/stream` verify: explicit `approval.approved === true`; `unreviewedHighConfidence === 0`; valid `approvedAt`; question/model validation against the live Go catalog; question text is re-scanned with the submitted policy/custom rules and remaining blocking findings are rejected with `unsanitized_question` (counts only, no values); for artifact/bundle requests, sanitized size within `MAX_UPLOAD_MB` and the 20 MiB OpenCode attachment limit; declared SHA-256 matches; HAR/JSON remains valid JSON; policy and custom regex rules are safe; then the server re-runs the same deterministic scanner on the submitted artifact. For a combined bundle, the entire bundle text (all labeled file sections and headers) is re-scanned. The blocking predicate covers core secret categories (including encoded/percent wrappers, cookies, OAuth codes and other derived secrets) regardless of the 85% confidence cutoff. Any remaining blocking finding is rejected with type counts only (no values). Client-supplied `allowlistHashes` are honored only for optional-PII, entropy and custom-rule findings; they are ignored for core secret rules. Question-only requests (no `content`) are accepted with explicit approval, optional policy summary/allowlist hashes, produce a zero-count server audit, write no workspace artifact and include no `files` attachment in the OpenCode prompt. Binary requests carry only the sanitized text report; server attachment names are sanitized (binary reports become `.txt`), and the persisted audit keeps only a whitelisted binary metadata summary (kind, label, SHA-256, architecture, indicators, string count) and a whitelisted bundle summary (per-file names/formats/sizes/hashes/counts, up to 16 entries), dropping arbitrary extra fields. The server writes the verified sanitized file to a scoped workspace and calls OpenCode.
5. **Scoped OpenCode boundary.** The OpenCode container has no published port, runs read-only with all capabilities dropped, and sees only:
   - `/workspace` — the shared sanitized-artifact volume (same path in app and OpenCode), containing only files written by the gate; and
   - `/data` — its own SQLite/config/session state volume.

   Original uploads are never mounted or copied into the OpenCode container. Managed `/etc/opencode/opencode.json` sets `permissions: [{"action":"*","resource":"*","effect":"deny"}]`, so OpenCode tools (read/edit/shell/webfetch/websearch/etc.) are denied. The model receives only the fixed preamble, the user question and (when files are loaded) one sanitized file attachment (a single artifact or a combined multi-file sanitized bundle) as untrusted evidence; question-only prompts have no attachment.
6. **App metadata only.** SQLite stores session metadata (title derived from filename/model/date, project name, model, filename, artifact SHA-256 or empty for question-only sessions, OpenCode session ID, timestamps) and audit JSON (counts by type/severity, policy/rules used, timestamps, hashes, server verification counts, whitelisted binary/bundle metadata). Questions, answers, artifact content and raw secret values are not stored in the app database. Conversation history lives in OpenCode's `/data` volume.
7. **No network calls on upload/scan.** With demo mode, no external requests happen at all. In live mode, the browser talks only to same-origin `/api/*` (CSP `connect-src 'self'`); only server-side code contacts OpenCode or the Go catalog/usage endpoints. No AI request is triggered on page load, upload, scan or preview.
8. **Retention.** Originals are never stored server-side. Sanitized workspace files are deleted after `SANITIZED_RETENTION_MINUTES` (default 60; cleanup runs periodically and on AI requests). OpenCode session context remains in `opencode-data` until the user deletes the session from History or the volume is removed. Audit metadata remains in `ai-gag-data` until sessions are deleted or the volume is removed; document your own retention policy.

### Why no login?

The default deployment is internal-only and loopback-bound (`127.0.0.1:8080`). There is no user account or session cookie, so there is no password database, browser-held credential or CSRF token to steal. Browser POST/DELETE requests are checked for same-origin `Origin`/`Sec-Fetch-Site` and the API has no CORS allowance. If you expose the app to a wider network, terminate TLS and authenticate at a reverse proxy (SSO, VPN, mTLS, etc.) and set `APP_PUBLIC_ORIGIN` when the proxy rewrites `Host`.

Demo mode is safe to show to anyone: it uses synthetic fixtures, a fictional model catalog, fake Go usage and simulated responses; the browser omits artifact content from demo requests and the server makes no OpenCode or external calls. Run a public demo as a separate instance with `AI_ENABLED=false` and no Go key.

### Rendering untrusted content

- All uploaded/derived strings are rendered as React text nodes or inside `<pre>`/table cells. The app does not use `dangerouslySetInnerHTML`, `innerHTML`, `eval` or `new Function`.
- The sanitized preview stays locked until high-confidence findings are reviewed; the masked original replaces all detected values with `[MASKED:TYPE]` in the side-by-side view.
- Assistant response images are accepted only as validated raster base64 data (`image/png`, `image/jpeg`, `image/gif`, `image/webp`; up to 4 images per message, bounded encoded size) from OpenCode content parts or Markdown data URLs, then rendered as `data:` URLs under `img-src 'self' data:`. Remote image URLs, SVG images and malformed/oversized image data are ignored; no external image fetch is made.
- Error responses from the gate contain counts/types only, never matched values or excerpts.
- Downloaded sanitized files use safe base names and are generated from the exact sanitized payload; object URLs are revoked after download.

### Input and abuse limits

| Limit | Default | Notes |
| --- | --- | --- |
| Upload size | 20 MiB per file (`MAX_UPLOAD_MB`, 1–200) | Enforced in the browser before reading and server-side on AI requests; runtime-editable in `.env` |
| Evidence files | 8 per analysis | Multi-file bundle; each file is scanned/redacted separately, then combined locally into one sanitized text bundle |
| OpenCode attachment | 20 MiB per item | Hard limit from OpenCode; for multi-file bundles the combined sanitized bundle must fit; larger sanitized artifacts can still be scanned/redacted/downloaded locally but cannot be sent |
| Question length | 4,000 characters | Server-enforced |
| Request body | ~4× attachment limit + 1 MB | Streaming read cap; rejects oversized bodies with 413 |
| Custom rules | 20 rules; pattern ≤ 300 chars | Nested quantifiers, doubled quantifiers and backreferences rejected; flags limited to `dgimsuvy` |
| Findings | 5,000 per scan | Extra matches beyond the cap produce a warning |
| Binary static analysis | 1,200 strings; 300 chars/string; 64 MiB string scan; 450,000-char report; 4 MiB section / 16 MiB total section / 8 MiB overall entropy sample | Bounded no-execution PE/MZ/COM parser; up to 128 sections, 128 import DLL descriptors/500 functions and 200 export names; truncation is reported as a warning and never executes the binary |
| AI requests | `AI_RATE_LIMIT_PER_MINUTE` (default 20) | In-memory per-client sliding window |
| AI answer timeout | `AI_TIMEOUT_MS` (default 120s, max 300s) | Server-side timeout; SSE keepalive ping events are sent every 15s; proxy timeouts should exceed the AI timeout |
| Sanitized artifact retention | 60 minutes (1–10080) | Workspace cleanup; OpenCode history retention is separate |

### Redaction limits

- Redaction is **best-effort**. Pattern and entropy scanners can miss unknown formats, data outside scanned text, binary payloads or secrets transformed in ways not modelled. For Windows binaries, only extracted printable strings and the generated static report are scanned; packed/encrypted/compressed data, non-printable or truncated content, resources and anything beyond the extraction limits can hide secrets or behaviour. Binary analysis is static-only and does not execute, disassemble, unpack, verify signatures cryptographically or produce a malware verdict. For multi-file bundles, each file is scanned/redacted independently and the combined text bundle (including all sections and metadata) is re-scanned by the server gate; placeholders are scoped per file and are not unified across files, and cross-file correlation is model analysis rather than a deterministic local join. Review the exact sanitized output/bundle preview.
- **Question text is checked, but detection is still best-effort.** Files are optional; the question field is scanned/redacted locally with the active policy before sending and independently re-scanned by the server gate (blocking raw secrets rejected). Like evidence scanning, pattern/entropy detection cannot prove a string is free of secrets — avoid pasting real secrets into the question field.
- HAR/JSON redaction re-serializes the parsed document; output remains valid JSON but whitespace/formatting may change. Log redaction preserves line counts and surrounding text, including preserving newline count inside multiline PEM blocks (following lines become blank).
- Entropy findings are medium confidence by design; lower thresholds catch more unknown tokens with more false positives. Payment cards (Luhn) and SSN-shaped strings are always detected; optional PII categories (emails/usernames/IPs/hostnames) follow policy toggles.
- False positives can be explicitly allowlisted by salted SHA-256 hash (`sha256("ruleId\nrawValue")`) only for optional PII, entropy and custom rules. Core secret rules (credentials, tokens, keys, cloud/database secrets, cookies, cards/SSN) are never allowlistable for egress and must be redacted; the server gate ignores client-supplied hashes for those rules. Hashes are not raw secrets, but low-entropy values could theoretically be guessed offline from a hash; treat allowlists and audit fingerprints as sensitive metadata. They are not logged or sent to the model.
- Browser hashing/UUID helpers include pure-JS fallbacks for insecure-context HTTP origins, but network traffic still needs TLS in front of any shared or remote deployment.
- Manual edits are re-scanned in the Worker and again by the server gate; the server gate does not blindly trust client findings or audit counts.

### Container and supply-chain hardening

- App and OpenCode images: non-root UID/GID `1000` at runtime, read-only root filesystems, `/tmp` tmpfs with `noexec,nosuid,nodev`, all Linux capabilities dropped, `no-new-privileges`, PID/memory limits, log rotation.
- App port binds to `127.0.0.1` by default; OpenCode has no published port. Both use the same UID so the shared sanitized workspace volume works without world-readable files (artifact files are mode `0600`, directories `0700`).
- Security headers on static and API responses: strict CSP (`default-src 'self'`, `script-src 'self'`, `connect-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'none'`, `worker-src 'self'`), HSTS, `nosniff`, frame denial, no-referrer, permissions policy, COOP/COEP/CORP. Static paths reject traversal and non-GET/HEAD methods.
- Runtime dependencies are limited to React/React DOM; the production server is bundled and uses Node 24 built-ins. `package-lock.json` is committed; CI runs `npm ci`, `npm audit --omit=dev --audit-level=high`, typecheck, ESLint, Vitest coverage, build, Gitleaks, CodeQL, Playwright tests, Trivy `HIGH,CRITICAL` scans with `ignore-unfixed` and `scanners: vuln`, and a hardened-container smoke test. Workflows pin actions to commit SHAs; publish builds multi-arch images with provenance/SBOM and keyless cosign signatures.
- OpenCode image is pinned to `ghcr.io/anomalyco/opencode:2.7.0` by digest and copies a deny-all managed config.

## Threat model summary

| Risk | Mitigation |
| --- | --- |
| Raw secret reaches model via UI or bundle | Question field checked/redacted locally before send; per-file preview/send locked until high-confidence findings are reviewed; combined bundle locked until every file is resolved; high-confidence keep disabled; typed file-scoped placeholders; lockstep Worker redaction of each file |
| Malicious/compromised browser bypasses UI | Server re-scans submitted question and artifact/bundle with shared scanner, verifies hash/format/approval/size/model, rejects remaining blocking findings unless allowlisted (`unsanitized_question` / `unsanitized_artifact`); bundle audit metadata is whitelisted and re-bounded |
| Model returns unsafe response content | Assistant content rendered as plain text; inline images only validated raster data URLs (no remote fetch/SVG), bounded size/count; tools denied in OpenCode |
| Original files or binaries leak to backend or OpenCode | Originals never leave browser Worker; binaries are converted locally to a text report; multi-file bundles are assembled locally from sanitized per-file outputs only; backend receives only approved sanitized artifact/bundle; OpenCode volume contains only sanitized artifacts; originals/binaries never mounted |
| Model/tools read other files or the host | OpenCode has no published port, separate container, read-only rootfs, tools denied by managed config, cwd `/workspace`; only sanitized workspace + its own data volume mounted |
| Prompt injection in evidence | Fixed preamble treats evidence as untrusted data; tools denied; plain-text answers; deterministic findings remain primary |
| Secret in logs/audit/DB/console | Server logs method/path/status/duration only; gate error bodies contain type counts only; audit/DB store counts/rules/hashes only; no content logging; browser never logs secrets |
| API key theft / exposure | `OPENCODE_API_KEY` and `OPENCODE_PASSWORD` server-side env only; browser uses same-origin API; CSP blocks external origins; keys never returned by proxied catalog/usage |
| Path traversal / unsafe filenames | Basename sanitization, allowed extensions, control-char stripping, generated approval UUID directories, workspace root confinement, no-overwrite/symlink-safe file creation |
| Oversized input / DoS / cost | Browser and server upload caps, 8-file bundle cap, combined bundle size check, streaming body limit, 20 MiB attachment cap, rate limits, request timeout, question length, custom-regex safety checks, container resource limits |
| Cross-site request abuse | No CORS allowance; POST/DELETE same-origin + `Sec-Fetch-Site` checks; no cookies; restrictive CSP; put shared deployments behind TLS/auth proxy |
| Session/context retention | Sanitized workspace cleanup timer; explicit delete in History removes app metadata + audit + OpenCode session; document OpenCode data volume retention |
| Demo data exposure | Demo uses synthetic fixtures and fictional catalog/usage/history; simulated AI; artifact content omitted from demo requests; no external calls |
| Supply chain compromise | Minimal runtime dependencies, lockfile, pinned actions and images, SBOM/provenance, Trivy, Gitleaks, CodeQL, cosign |

## Out of scope

- Real credentials in uploaded evidence. That is expected input; the product provides deterministic redaction and a review gate, but the operator must handle the original file and dispose of it safely.
- False positives/negatives from pattern, entropy, PII or static binary analysis; malware verdicts or dynamic binary analysis (execution, unpacking, emulation, sandboxing, cryptographic signature verification) are out of scope.
- Automatic cross-file deterministic correlation, archive decompression, EVTX/UTF-16 log parsing or multi-file format conversion beyond the labeled sanitized text bundle are out of scope.
- Remote image fetching, SVG/vector response rendering, OCR/image input analysis and image generation guarantees are out of scope; inline raster response images are displayed only when the selected model/OpenCode returns safe base64 data images.
- Attacks requiring control of the user's machine, browser profile, clipboard or the OpenCode host/volumes.
- Availability under a denial-of-service attack; put shared deployments behind an authenticated, rate-limited proxy.
- Verifying the truth of a model's answer; answers are untrusted analysis of sanitized evidence, not verified root causes.
- OpenCode itself or third-party inference providers (report upstream vulnerabilities to their projects; keep the pinned image updated).

## Operator recommendations

- Keep the app bound to loopback or a private network; put TLS and authentication in front for any shared deployment.
- For a public/internal demo, run a separate instance with `DEMO_MODE=true`, `AI_ENABLED=false` and an empty `OPENCODE_API_KEY`.
- Generate a long random `OPENCODE_PASSWORD`; never reuse another password. Keep `.env` mode `0600`.
- Use a Go key scoped to the intended workspace; rotate it if the host is compromised.
- Review `DEMO_MODE`, `MAX_UPLOAD_MB`, `SANITIZED_RETENTION_MINUTES` and `APP_PUBLIC_ORIGIN` before exposing the app.
- Pin images by digest for production; rebuild/redeploy after base-image or dependency security updates.
- Back up only if you need OpenCode conversation history; app metadata/audit volume contains only metadata and hashes.
- Delete sessions from the History panel or drop the `opencode-data` volume when history is no longer needed.
