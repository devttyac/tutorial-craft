# Changelog

All notable changes to `tutorial-craft` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Initial Release

### Added

- **Core Pipeline & Data Models (`src/tutorial_craft/models.py`, `src/tutorial_craft/render/`):**
  - Strict Pydantic v2 schemas (`extra="forbid"`) for storyboards (`16:9`, `9:16`, `1:1`), avatar packs, voice packs, timelines, and published manifests.
  - Per-video default presenters and per-scene mid-video presenter swaps (`avatar_id` / `voice_id` overrides).
  - Full render pipeline emitting MP4 video, WebVTT (`.vtt`) captions, poster JPG (`.poster.jpg`), timeline JSON (`.timeline.json`), and verified `tutorials-manifest.json` with SHA-256 checksums and `ffprobe` metadata.
  - Single-scene preview rendering (`preview_scene`) and Remotion composition studio (`remotion/`) with FFmpeg fallback renderer.
- **Headless UI Capture (`src/tutorial_craft/capture/`):**
  - Playwright-driven UI target inspector (`inspect_ui_targets`) and scene capture runner supporting interactive actions (`click`, `fill`, `hover`, `scroll`, `wait`, `press`, `navigate`), optional `storageState`, and allowlisted startup `auth_hook` callables.
- **Swappable Presenter Packs & Providers (`src/tutorial_craft/packs/`, `src/tutorial_craft/providers/`):**
  - Hardened local pack registry (`import_avatar_pack`, `import_voice_pack`, `list_packs`, `delete_pack`, `resolve_avatar_pack`, `resolve_voice_pack`) with atomic installs, mandatory consent attestation, zip-slip/zip-bomb protection, symlink refusal, media verification, and SHA-256 pinning.
  - Starter presenter packs (`avatar-maya`, `avatar-liam`, `voice-warm-guide`, `voice-crisp-analyst`), sample demo web app (`examples/demo-app/`), and multi-presenter example storyboards (`examples/storyboards/`).
  - Pluggable voice providers (`mock`, `gemini`, `local`, `cloud` for ElevenLabs/OpenAI) and avatar providers (`bubble`, `http_worker`, `cloud` for Hedra/HeyGen) using OS env vars and validated optional `*_API_BASE_URL` overrides.
- **CLI & Local Stdio MCP Server (`src/tutorial_craft/cli.py`, `src/tutorial_craft/mcp_server.py`):**
  - `tutorial-craft` CLI and `tutorial-craft-mcp` local stdio MCP server exposing 9 strictly validated tools (`inspect_ui_targets`, `import_avatar_pack`, `import_voice_pack`, `list_packs`, `delete_pack`, `validate_storyboard`, `preview_scene`, `render_tutorial`, `publish_manifest`) with dual-root path confinement and nonce-delimited untrusted-data framing.
- **Security & Clean-Room Tooling (`src/tutorial_craft/security.py`, `scripts/check_clean_room.py`):**
  - Strict loopback default SSRF/origin validation, redirect blocking, `storageState` verification, secret pattern scanning, and raster image metadata inspection/stripping.
  - Automated clean-room hygiene and image metadata scanner integrated into GitHub Actions CI across Linux and macOS (Python 3.11-3.13) alongside Remotion TypeScript typechecking and `pytest`.
