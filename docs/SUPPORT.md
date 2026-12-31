# Internal support readiness

`ai-gag` is a redaction gate and AI handoff for **small evidence sets** (one file or up to 8 files combined into one sanitized bundle), not a full ticketing or forensic case-management workbench. This page records what is ready for internal support use and what remains out of scope.

## Ready for a controlled internal pilot

- Single plain-text logs: application logs, syslog-style lines, key/value logs, stack traces, nginx/Apache-style lines, Docker/JSONL escaped fields, structured JSON/JSONL, YAML config snippets (including block scalars), PEM blocks and HAR files.
- Windows binary files: static-only local analysis for PE/MZ/EXE/DLL/etc. and DOS `.com` files (headers, sections/entropy/flags, imports/exports, overlay, Authenticode table presence, ASCII + UTF-16LE strings, heuristic indicators), with the generated text report scanned/redacted like any other evidence. The original binary never leaves the browser; only the sanitized report can be downloaded as `.binary-analysis.txt` or approved for model egress.
- Multi-file analysis: upload/drop up to 8 mixed files (for example a HAR plus a debug log), review each file independently or bulk-redact pending findings across all files, then approve one combined labeled sanitized text bundle (`evidence-bundle-N-files.txt`) so the model can compare the files. Placeholders are scoped per file; the combined bundle must fit the 20 MiB attachment limit.
- Question-only requests: ask a question with no file loaded; the question field is checked locally for secrets/PII and redacted, then re-scanned by the server gate; no attachment or workspace artifact is created, and question-only history shows "no file attachment".
- Session approval: tick the approval checkbox once for the selected model; it stays checked for the browser tab session (until unchecked, model changed or tab closed).
- Inline response images: safe raster base64 images returned by OpenCode/model (content parts or Markdown data URLs) render in the chat; remote image URLs and SVG are ignored. Demo mode adds a synthetic demo chart when asked for a picture/diagram; live image availability depends on the selected model's output modalities.
- Deterministic scanning in a browser Web Worker; no upload/network/AI call on upload or scan. Binary files are never executed, disassembled, unpacked, uploaded or sent to the model; originals are never included in multi-file bundles.
- Review popup and findings table, bulk redaction, custom per-project regex rules, policy profiles/PII/entropy tuning, optional-PII/heuristic/custom allowlists (salted hashes only), manual-edit re-scan.
- Exact sanitized preview/diff, audit summary, SHA-256, sanitized file download, audit JSON export.
- Explicit approval gate and server-side re-scan before file attachment to a scoped OpenCode Go session; OpenCode tools are denied and originals never enter the server or OpenCode workspace.
- Live Go model catalog/usage, privacy/training/ZDR warnings, streamed answers, Stop/cancel with OpenCode interrupt, best-effort history metadata and OpenCode-backed conversation history.
- Demo mode for safe presentations: synthetic fixtures/catalog/usage/history and simulated answers; no uploaded content leaves the browser to the demo endpoint.

## Fixed blockers from the deep review

- Server gate no longer accepts client-computed allowlist hashes for core secret rules; only optional PII, entropy and custom-rule findings can be allowlisted.
- Blocking predicate covers core secret categories (credentials, tokens, keys, cloud/database secrets, cookies, card/SSN) regardless of the 85% cutoff; encoded/percent/cookie/OAuth/Azure detections are high/blocking.
- Pure-JS SHA-256 and UUID fallbacks keep scanning working on plain HTTP internal hostnames.
- History SQLite queries return one session row and the latest follow-up audit.
- OpenCode answer polling excludes the previous assistant message and uses the prompt timestamp; history paginates with cursors; Stop calls interrupt.
- Additional log coverage: escaped Docker/JSONL fields, YAML block scalars, Azure storage/account keys, single-character passwords, double URL encoding.

## Known support gaps / roadmap

- **Multi-file scope:** up to 8 files per analysis; files are scanned/redacted independently and combined into one labeled sanitized text bundle. Cross-file comparison is performed by the model over the bundle; there is no automatic local timeline/request-correlation engine, no ZIP/TAR/GZ decompression, no UTF-16 log parser and no EVTX event log support.
- **Static binary scope:** PE/MZ/COM analysis is heuristic and bounded (1,200 strings, 64 MiB string scan, 450,000-char report, 4 MiB section / 16 MiB total section / 8 MiB overall entropy samples). No execution, disassembly, unpacking, emulation, signature verification or malware verdict; packed/encrypted/truncated binaries can hide strings and behavior, and non-PE `.com`/MZ files get only entropy/string/indicator analysis.
- **Investigation UX:** no raw-log search, level/time filters, timeline or request correlation; preview is capped (~160k chars/2,500 lines) and findings are capped at 5,000 per file; combined bundle preview is capped separately.
- **Limits:** `MAX_UPLOAD_MB` default 20 MiB per file; combined sanitized bundle must fit OpenCode's 20 MiB per-item attachment hard limit; default answer timeout 120s.
- **Persistence:** project rules/allowlists live in browser `localStorage` (per browser); no server-side shared project rules. App SQLite stores metadata/audit only; OpenCode stores conversation history in its data volume.
- **Access:** intentionally no application login; put TLS + auth/SSO in front of any shared deployment. Demo mode is safe to share; run it as a separate instance with `AI_ENABLED=false` and an empty Go key.
- **Detection limits:** best-effort patterns/entropy; standalone unencoded high-entropy secrets can still be missed in evidence or question text; binary analysis is static-only and cannot prove an executable is benign or malicious; multi-file placeholders are scoped per file (not unified across files); allowlists/audit hashes are metadata and should be protected; model answers are hypotheses, not verified root causes; inline response images depend on model support and remote/SVG images are not rendered.
- **Runtime smoke:** CI builds/scans both images, exercises the hardened app container and brings up the Compose stack (app + OpenCode gateway) in demo mode to verify non-root startup, health and deny-all config.

## Support-technician pre-flight

1. Access the app through HTTPS (or localhost) even though insecure-origin fallbacks exist.
2. Keep `AI_ENABLED=false` until the Go key and internal OpenCode gateway are configured; demo mode never calls OpenCode.
3. Enter a focused question (for example compare the HAR requests with the debug log). Files are optional — skip file loading for a general question-only turn. If attaching evidence, load one file or a small set (including a `.exe`/`.com` when a static binary report is needed — never rely on it as a malware verdict), review every file's blocking findings (or use **Redact pending in all files**; false-positive only optional PII/heuristic/custom findings), inspect the per-file and combined bundle preview, and download/archive the sanitized file/bundle if needed.
4. Tick explicit approval once (remembered for the browser tab session/model), send, and use Stop if needed. Copy the answer or save the audit JSON. Ask for a picture/diagram to test inline response image display in demo mode (or with a model that returns images).
5. Delete history sessions when no longer needed and observe `SANITIZED_RETENTION_MINUTES` for workspace artifacts.
