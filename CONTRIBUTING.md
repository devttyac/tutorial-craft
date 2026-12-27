# Contributing to `tutorial-craft`

Thank you for contributing to `tutorial-craft`. This project follows strict clean-room, security, and verification standards so the repository remains portable, reproducible, and safe for public use.

## Development Setup

### Prerequisites

- Python `>=3.11` (CI tests `3.11`, `3.12`, and `3.13`)
- Node.js `22` and `npm` (for the Remotion studio in `remotion/`)
- `ffmpeg` and `ffprobe` available on `PATH`

### Local Environment

Create an isolated virtual environment and install the package with dev dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Install and typecheck the Remotion studio workspace:

```bash
npm --prefix remotion ci --ignore-scripts
npm --prefix remotion run typecheck
```

If you plan to run real Playwright browser capture or end-to-end render tests, ensure a Playwright Chromium browser is installed:

```bash
.venv/bin/playwright install chromium
```

## Pull Request Workflow

1. Fork the repository and create a topic branch from `main`.
2. Keep changes focused and include tests for new behavior or bug fixes.
3. Run all local verification checks before opening a pull request:

```bash
.venv/bin/python scripts/check_clean_room.py --check-git-history
.venv/bin/pytest -v -k "not e2e"
npm --prefix remotion run typecheck
```

4. For changes affecting capture, rendering, starter packs, or Remotion compositions, also run the full end-to-end render test:

```bash
.venv/bin/pytest -v tests/test_e2e_render.py
```

5. Smoke test both CLI entrypoints:

```bash
.venv/bin/tutorial-craft --help
.venv/bin/tutorial-craft-mcp --help
```

6. Open a pull request against `main` describing the motivation, changes, and verification results. CI (`.github/workflows/ci.yml`) runs on `ubuntu-latest` and `macos-latest` across Python `3.11`, `3.12`, and `3.13`.

## Clean-Room & Security Conventions

Every commit and pull request must adhere to these rules:

- **No secrets in code, configs, storyboards, or fixtures:** Pass API keys only through OS environment variables (for example `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ELEVENLABS_API_KEY`, `HEDRA_API_KEY`, `HEYGEN_API_KEY`). Never commit `.env` files, tokens, private keys, or credential keys inside JSON/YAML.
- **No personal or machine-specific paths/identifiers:** Do not include absolute home directory paths, private network/overlay addresses, internal hostnames, or personal email addresses anywhere in code, docs, tests, or commit messages.
- **Metadata-stripped starter images:** Any raster image committed under `examples/starter-packs/` must be stripped of all EXIF, XMP, ICC, and text chunks (PNG files in starter packs are restricted to essential image chunks such as `IHDR`, `IDAT`, and `IEND`), with `asset_sha256` updated in `avatar.json`.
- **Consent attestation for packs:** Every avatar and voice pack manifest must declare explicit `consent.consent_attested: true`, `subject_type` (`self`, `licensed`, or `synthetic`), and an accurate `source_note`.
- **Security guard parity:** Changes touching URL handling, subprocess invocation, file extraction, pack resolution, or MCP tool dispatch must preserve SSRF/origin validation, symlink/`O_NOFOLLOW` path confinement, zip-bomb/zip-slip guards, and untrusted-data framing in `src/tutorial_craft/security.py` and `src/tutorial_craft/mcp_server.py`.
- **Clean-room check required:** Always pass `python scripts/check_clean_room.py --check-git-history` before pushing.
