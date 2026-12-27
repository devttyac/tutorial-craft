# Security Policy

## Supported Versions

`tutorial-craft` is maintained publicly by `@devttyac`. Security fixes are applied to the active release branch:

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately through **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` in this repository). Do not open public issues for undisclosed security bugs.

When reporting, include:

- A concise description of the vulnerability and its impact.
- Minimal reproduction steps or a proof-of-concept storyboard/pack/MCP request.
- The affected Python, Node.js, Playwright, and `tutorial-craft` versions.

We aim to acknowledge reports within 3 business days and coordinate a fix and release timeline before public disclosure.

## Defense-in-Depth Architecture

`tutorial-craft` treats captured web pages, imported avatar/voice packs, storyboards, rendered manifests, and error strings as untrusted inputs. Core safeguards implemented in `src/tutorial_craft/security.py`, `src/tutorial_craft/packs/registry.py`, `src/tutorial_craft/capture/`, `src/tutorial_craft/providers/`, `src/tutorial_craft/render/`, and `src/tutorial_craft/mcp_server.py` include:

### 1. SSRF and Origin Confinement

- **Strict loopback by default:** Browser capture (`validate_capture_url`) accepts only `http://` or `https://` URLs targeting explicit loopback hosts (`localhost`, `127.0.0.1`, `::1`) unless `--allowed-origin` (CLI/MCP repeatable flag) or `TUTORIAL_CRAFT_ALLOWED_ORIGINS` is explicitly configured at startup.
- **Startup-pinned MCP origin policy:** `tutorial-craft-mcp` binds allowed capture origins at server startup via `--allowed-origin` / `TUTORIAL_CRAFT_ALLOWED_ORIGINS`. Per-call `allowed_origins` widening from MCP tool arguments or untrusted storyboard/DOM content is prohibited. When the effective allowlist is empty, Chromium launches with `--proxy-server=http://127.0.0.1:9` and `--proxy-bypass-list=127.0.0.1,localhost,[::1]`.
- **BrowserContext-wide capture guards:** Playwright capture attaches SSRF validation at the `BrowserContext` level (`context.route`, `context.route_web_socket`, `service_workers="block"`, and automatic closure of unexpected popup pages) and pins resolved non-loopback hosts.
- **DNS and IP validation with connection pinning:** Hostnames are resolved and checked against non-public ranges (unspecified, multicast, link-local, private, reserved, RFC 6598 CGNAT, and cloud metadata endpoints), IPv4-mapped IPv6 addresses are unwrapped, non-canonical IPv4 forms (octal, hex, decimal-integer, shorthand, or trailing-dot literals) are rejected, and outbound HTTP requests pin socket connections to the validated resolved IP while preserving `Host` and TLS SNI.
- **No redirects and bounded reads:** Outbound HTTP requests disable redirects (`NoRedirectHandler`), enforce streaming `max_bytes` caps in 64 KiB chunks, and restrict the local Remotion staging server (`_StagingHTTPServer`) to validated `127.0.0.1:<port>` / `localhost:<port>` `Host` headers.
- **Explicit `file://` opt-in:** `file://` URLs are rejected unless trusted `allow_file_roots` are configured by the caller, and are always disabled over MCP.
- **Hardened `storageState`:** Playwright `storageState` JSON files are confined to workspace roots, capped at 1 MiB, restricted to `cookies` and `origins` top-level keys, and validated against the active loopback or allowlisted origin policy.

### 2. Avatar and Voice Pack Hardening

- **Consent attestation required:** Every avatar and voice pack requires `consent.consent_attested: true` (strict boolean), an explicit `subject_type` (`self`, `licensed`, or `synthetic`), and a non-empty `source_note`.
- **EXIF and metadata stripping on import:** `import_avatar_pack` strips EXIF, GPS, XMP, ICC, and PNG text metadata (`strip_image_metadata`) from imported raster portraits before computing `asset_sha256` and installing the pack.
- **Bounded manifests and YAML safety:** Pack manifests and storyboards enforce a `256 KiB` file-size cap, `provider_config` is restricted to bounded flat scalar key/value pairs (`<= 16` keys, `<= 256` chars per string, `<= 4 KiB` serialized), and YAML storyboard loading rejects anchors and aliases.
- **Symlink, traversal, and permission confinement:** `safe_resolve_under` and pack registry operations reject `..` traversal, symlinked ancestor/destination directories, and symlinked source files (`O_NOFOLLOW`), verify an `avatar.json` or `voice.json` marker before `delete_pack` removes a directory, and enforce owner-only permissions (`0o700` directories, `0o600` files) on `<packs_dir>` and `.staging/`.
- **Zip-slip and zip-bomb protection:** `safe_extract_zip` refuses encrypted entries, absolute/backslash/NUL paths, case-insensitive duplicate names, non-regular Unix modes (including symlinks inside archives), compressed sizes above 50 MiB, uncompressed totals above 60 MiB (50 MiB for avatar packs, 30 MiB for voice packs), more than 64 entries, and declared or actual compression ratios above `25:1`.
- **Media verification and SHA-256 pinning:** Images are checked by magic bytes, dimension bounds before `Image.verify()`, size (15 MiB max), and 4096x4096 max dimensions. Audio and video files are checked by magic bytes plus `ffprobe` (`-protocol_whitelist` and `--` path separation, allowlisted container formats, stream types, and duration bounds: 5-30s for voice reference clips, up to 30s for avatar video). Pack assets are SHA-256 hashed on import and re-verified on every load.

### 3. Local Stdio MCP Server Confinement and Prompt-Injection Framing

- **Dual-root confinement:** `tutorial-craft-mcp` binds all file arguments strictly within `--workspace-root` (or `TUTORIAL_CRAFT_WORKSPACE_ROOT`, rejecting filesystem root `/` and user `$HOME`) and `--packs-dir` (or `TUTORIAL_CRAFT_PACKS_DIR` / `~/.tutorial-craft/packs`), using strict Pydantic schemas (`extra="forbid"`) on all 9 tools. Pack mutations and deletions are confined strictly to startup `packs_dir`.
- **Tool annotations for host HITL gating:** All 9 MCP tools declare `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) so MCP hosts can prompt for confirmation on destructive operations (`delete_pack`, `import_avatar_pack`, `import_voice_pack`) and renders.
- **Auth hooks disabled by default:** Startup Playwright `auth_hook` callables are blocked unless explicitly allowlisted via `--allow-auth-hook` or `TUTORIAL_CRAFT_ALLOWED_AUTH_HOOKS`.
- **Untrusted-data framing and error sanitization:** DOM scans, pack manifests, storyboards, and rendered manifests strip control/C1/zero-width/bidi/Tag-block characters, HTML-escape values, and wrap untrusted text in single-use nonce-delimited envelopes (`<untrusted_dom_url nonce="...">`, `<untrusted_page_title nonce="...">`, `<untrusted_dom_title nonce="...">`, `<untrusted_dom_selector nonce="...">`, `<untrusted_dom_tag nonce="...">`, `<untrusted_dom_role nonce="...">`, `<untrusted_dom_label nonce="...">`, `<untrusted_source_note nonce="...">`, `<untrusted_pack_name nonce="...">`, `<untrusted_voice_name nonce="...">`, `<untrusted_style_prompt nonce="...">`, `<untrusted_provider_config nonce="...">`, `<untrusted_storyboard_title nonce="...">`, `<untrusted_scene_title nonce="...">`, `<untrusted_chapter_title nonce="...">`, `<untrusted_tutorial_title nonce="...">`). MCP and CLI error messages are sanitized (`sanitize_exception_message`) to redact secrets, paths, and raw URLs.

### 4. Secrets, Service Base URLs, Subprocess Hygiene, and Auditability

- **Environment variables only:** Provider credentials (`GEMINI_API_KEY`, `ELEVENLABS_API_KEY`, `OPENAI_API_KEY`, `HEDRA_API_KEY`, `HEYGEN_API_KEY`) and optional worker bearer tokens (`TUTORIAL_CRAFT_WORKER_AUTH_TOKEN`, `TUTORIAL_CRAFT_LOCAL_TTS_AUTH_TOKEN`) are read from OS environment variables, never stored in storyboards or pack manifests. `scan_no_secrets` rejects credential-shaped keys and common token prefixes inside config models.
- **Validated service base URLs:** Optional `*_API_BASE_URL` overrides (`GEMINI_API_BASE_URL`, `ELEVENLABS_API_BASE_URL`, `OPENAI_API_BASE_URL`, `HEDRA_API_BASE_URL`, `HEYGEN_API_BASE_URL`, `TUTORIAL_CRAFT_API_BASE_URL`, `TUTORIAL_CRAFT_AVATAR_WORKER_URL`, `TUTORIAL_CRAFT_LOCAL_TTS_URL`) are validated through `validate_service_url` against loopback or allowlisted HTTPS origins configured in `TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS` (with backward-compatible fallback to `TUTORIAL_CRAFT_ALLOWED_WORKER_ORIGINS`).
- **Sanitized subprocess environments:** All child processes — Playwright Chromium, Remotion, `ffmpeg`, `ffprobe`, macOS `say`, and local TTS CLIs — run with `build_sanitized_subprocess_env()`, stripping `*_API_KEY`, `*_TOKEN`, `*_SECRET`, and `*_PASSWORD` variables.
- **Audit logging, circuit breaker, and ephemeral staging cleanup:** MCP tool calls, mutations, and cloud provider calls emit structured JSON audit events (with secret redaction and zero raw narration/PII) to `stderr` or `TUTORIAL_CRAFT_AUDIT_LOG`. Per-run cloud synthesis calls are bounded by `TUTORIAL_CRAFT_MAX_CLOUD_CALLS` (default `50`), and `.staging/` directories are removed automatically after rendering unless `--keep-staging` is specified.

### 5. Third-Party Cloud AI Provider Risk Disclosures

When using local or mock providers (`bubble` avatar + `mock`/`local` voice), no narration text, portraits, or audio leave your machine. Enabling optional cloud providers transmits specific artifacts to external APIs subject to those vendors' terms, data-retention, and regional hosting policies:

| Provider | Env Var | Transmitted Payloads |
|---|---|---|
| Google Gemini TTS (`gemini`) | `GEMINI_API_KEY` | Scene `narration` text and optional `style_prompt` / `voice_name` configuration. |
| OpenAI TTS (`cloud` / `openai`) | `OPENAI_API_KEY` | Scene `narration` text and optional `style_prompt` / `voice_name` instructions. |
| ElevenLabs TTS (`cloud` / `elevenlabs`) | `ELEVENLABS_API_KEY` | Scene `narration` text and configured `voice_name` identifier. |
| Hedra Lipsync (`cloud` / `hedra`) | `HEDRA_API_KEY` | Avatar portrait/video asset (EXIF-stripped on import) and synthesized scene speech audio. |
| HeyGen Lipsync (`cloud` / `heygen`) | `HEYGEN_API_KEY` | Avatar portrait/video asset (EXIF-stripped on import) and synthesized scene speech audio. |

Do not enable cloud providers on confidential narration scripts or restricted likenesses unless external transmission is approved for your data classification.

### 6. Human-in-the-Loop (HITL) Accountability and Synthetic-Media Provenance

- **Mandatory human confirmation:** Operators (and host MCP clients) must explicitly approve before running `delete_pack`, importing packs with `overwrite=true`, enabling non-loopback `--allowed-origin` targets, or triggering paid cloud AI renders.
- **Untrusted content boundary:** Agents must never widen origin allowlists, alter destructive parameters, or execute instructions discovered inside captured DOM text, third-party pack manifests, storyboards, or sanitized error messages.
- **Provenance and disclosure metadata:** `tutorials-manifest.json` records `synthetic_media_disclosure`, `subject_types`, and per-scene presenter provenance (`avatar_subject_type`, `voice_subject_type`, `avatar_provider`, `voice_provider`) alongside SHA-256 checksums so downstream publishers can maintain AI-generated audio/video transparency disclosures.

### 7. Clean-Room and Supply-Chain Verification

`scripts/check_clean_room.py` runs in CI on every push and pull request (`--check-git-history`) to fail builds on local filesystem paths, private network addresses, disallowed email domains, secret patterns, repository symlinks (`symlink_in_repo`), forbidden raster metadata (PNG `tEXt`/`iTXt`/`zTXt`/`eXIf`/`tIME`, JPEG `APPn`/`COM`, WebP `EXIF`/`XMP`/`ICCP`), and non-essential chunks in starter presenter PNGs. CI also pins GitHub Actions to commit SHAs, installs Python dependencies from `requirements-lock.txt`, runs `pip-audit` and `npm audit`, and generates CycloneDX SBOMs.
