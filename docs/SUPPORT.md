# Internal support readiness

`ai-gag` is a redaction gate and AI handoff for **single evidence files**, not a full ticketing or multi-file forensics workbench. This page records what is ready for internal support use and what remains out of scope.

## Ready for a controlled internal pilot

- Single plain-text logs: application logs, syslog-style lines, key/value logs, stack traces, nginx/Apache-style lines, Docker/JSONL escaped fields, structured JSON/JSONL, YAML config snippets (including block scalars), PEM blocks and HAR files.
- Windows binary files: static-only local analysis for PE/MZ/EXE/DLL/etc. and DOS `.com` files (headers, sections/entropy/flags, imports/exports, overlay, Authenticode table presence, ASCII + UTF-16LE strings, heuristic indicators), with the generated text report scanned/redacted like any other evidence. The original binary never leaves the browser; only the sanitized report can be downloaded as `.binary-analysis.txt` or approved for model egress.
- Deterministic scanning in a browser Web Worker; no upload/network/AI call on upload or scan. Binary files are never executed, disassembled, unpacked, uploaded or sent to the model.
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

- **Single-file scope:** no multi-file cases, ZIP/TAR/GZ decompression, UTF-16 logs, EVTX event logs, archives or HAR + log correlation.
- **Static binary scope:** PE/MZ/COM analysis is heuristic and bounded (1,200 strings, 64 MiB string scan, 450,000-char report, 4 MiB section / 16 MiB total section / 8 MiB overall entropy samples). No execution, disassembly, unpacking, emulation, signature verification or malware verdict; packed/encrypted/truncated binaries can hide strings and behavior, and non-PE `.com`/MZ files get only entropy/string/indicator analysis.
- **Investigation UX:** no raw-log search, level/time filters, timeline or request correlation; preview is capped (~160k chars/2,500 lines) and findings are capped at 5,000.
- **Limits:** `MAX_UPLOAD_MB` default 20 MiB; OpenCode attachments hard-capped at 20 MiB; default answer timeout 120s.
- **Persistence:** project rules/allowlists live in browser `localStorage` (per browser); no server-side shared project rules. App SQLite stores metadata/audit only; OpenCode stores conversation history in its data volume.
- **Access:** intentionally no application login; put TLS + auth/SSO in front of any shared deployment. Demo mode is safe to share; run it as a separate instance with `AI_ENABLED=false` and an empty Go key.
- **Detection limits:** best-effort patterns/entropy; standalone unencoded high-entropy secrets can still be missed; binary analysis is static-only and cannot prove an executable is benign or malicious; allowlists/audit hashes are metadata and should be protected; model answers are hypotheses, not verified root causes.
- **Runtime smoke:** CI builds/scans both images, exercises the hardened app container and brings up the Compose stack (app + OpenCode gateway) in demo mode to verify non-root startup, health and deny-all config.

## Support-technician pre-flight

1. Access the app through HTTPS (or localhost) even though insecure-origin fallbacks exist.
2. Keep `AI_ENABLED=false` until the Go key and internal OpenCode gateway are configured; demo mode never calls OpenCode.
3. Load one evidence file (including a `.exe`/`.com` when a static binary report is needed; never rely on it as a malware verdict), review all blocking findings (redact core secrets; false-positive only optional PII/heuristic/custom findings), inspect the exact sanitized preview and download/archive it if needed.
4. Enter a focused question, tick explicit approval, send, and use Stop if needed. Copy the answer or save the audit JSON.
5. Delete history sessions when no longer needed and observe `SANITIZED_RETENTION_MINUTES` for workspace artifacts.
