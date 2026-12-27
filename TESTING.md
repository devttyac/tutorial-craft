# Testing Guide

`tutorial-craft` uses a layered test pyramid combining fast deterministic unit/security/contract tests, TypeScript static typechecking for the Remotion studio, clean-room hygiene scanning, and real end-to-end rendering with Playwright, Remotion, and FFmpeg.

## Prerequisites

- Python virtual environment with dev dependencies installed (`python -m pip install -e ".[dev]"`)
- `ffmpeg` and `ffprobe` installed on `PATH`
- Node.js `22` with Remotion studio dependencies installed (`npm --prefix remotion ci --ignore-scripts`)
- Chromium installed for Playwright capture/E2E suites (`.venv/bin/playwright install chromium`)

## Test Pyramid Overview

### L1-L2: Unit, Security, Pack, Provider, Capture, MCP/CLI, and Clean-Room Suites

Fast, deterministic `pytest` suites under `tests/` (excluding `test_e2e_render.py`):

| Test Module | Scope |
| --- | --- |
| `tests/test_models.py` | Pydantic v2 strict models, storyboard invariants, pack schemas, and consent validation |
| `tests/test_security_ssrf.py` | Loopback-by-default SSRF guards, origin allowlists, non-canonical IP rejection, `storageState` checks, `safe_resolve_under` symlink/traversal confinement, secret scanning, and untrusted-data framing |
| `tests/test_packs_security.py` | Avatar/voice pack import, zip-slip and zip-bomb defenses, symlink refusal, image/audio/video magic + `ffprobe` validation, and SHA-256 pinning |
| `tests/test_providers.py` | `AvatarProvider` and `VoiceProvider` contracts, retry behavior, `validate_service_url` checks, redirect blocking, and API key redaction |
| `tests/test_capture.py` | Headless Playwright capture, SSRF redirect guards, allowlisted `auth_hook` execution, and `source_video` handling |
| `tests/test_render_and_remotion.py` | WebVTT caption generation, Remotion studio checks, local staging HTTP server, FFmpeg fallback renderer, and manifest verification |
| `tests/test_mcp_and_cli.py` | All 9 MCP tool schemas and JSON-RPC dispatch contracts, dual-root path confinement, untrusted-data framing, and `tutorial-craft` CLI commands |
| `tests/test_challenger_regressions.py` | Targeted security and reliability regression tests |
| `tests/test_clean_room.py` | `scripts/check_clean_room.py` unit rules (local paths, private network patterns, secret patterns, PNG/JPEG/WebP metadata, git history checks) and live repository scan |

Run all L1-L2 suites:

```bash
.venv/bin/pytest -v -k "not e2e"
```

Run focused security and clean-room suites:

```bash
.venv/bin/pytest -v tests/test_clean_room.py tests/test_packs_security.py tests/test_security_ssrf.py tests/test_mcp_and_cli.py
```

### Static Typechecking & Clean-Room Hygiene Gate

Verify the Remotion TypeScript workspace compiles cleanly without emitting artifacts:

```bash
npm --prefix remotion run typecheck
```

Run the clean-room repository and image metadata scanner (including git history checks):

```bash
.venv/bin/python scripts/check_clean_room.py --check-git-history --json
```

Verify `"ok": true` and `"violations": []`.

### L4: Real End-to-End 2-Pack Render Verification

`tests/test_e2e_render.py` exercises the complete production render stack with no mocked renderers:

- Imports both starter avatar packs (`avatar-maya`, `avatar-liam`) and both starter voice packs (`voice-warm-guide`, `voice-crisp-analyst`).
- Serves `examples/demo-app/index.html` on an ephemeral `127.0.0.1` loopback port and drives real headless Playwright browser capture.
- Renders both `examples/storyboards/demo-walkthrough-maya.yaml` (including the mid-video presenter swap to Liam on `settings-handoff`) and `examples/storyboards/demo-walkthrough-liam.yaml` through real Remotion + FFmpeg.
- Runs `publish_manifest` and verifies every MP4 via `ffprobe` (video stream `1280x720`, audio stream present, positive duration), valid `WEBVTT` captions, poster JPGs, timeline JSONs, and exact SHA-256 checksums in `tutorials-manifest.json`.

Run the L4 end-to-end suite:

```bash
.venv/bin/pytest -v tests/test_e2e_render.py
```

Run the entire test suite (L1-L2 + L4):

```bash
.venv/bin/pytest -v
```

### CLI & MCP Entrypoint Smoke Tests

```bash
.venv/bin/tutorial-craft --help
.venv/bin/tutorial-craft-mcp --help
```

## Continuous Integration

GitHub Actions (`.github/workflows/ci.yml`) runs on every push and pull request targeting `main` across `ubuntu-latest` and `macos-latest` on Python `3.11`, `3.12`, and `3.13`:

1. Installs `ffmpeg` and `tutorial-craft` with `.[dev]`.
2. Runs `npm --prefix remotion ci --ignore-scripts` and `npm --prefix remotion run typecheck`.
3. Runs `python scripts/check_clean_room.py --check-git-history`.
4. Runs `pytest -q`.
5. Runs `tutorial-craft --help` and `tutorial-craft-mcp --help`.
