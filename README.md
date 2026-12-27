<div align="center">

# tutorial-craft

[![MIT License](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-%3E%3D3.11-4f46e5?style=flat-square)](pyproject.toml)
[![CI](https://img.shields.io/github/actions/workflow/status/devttyac/tutorial-craft/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/devttyac/tutorial-craft/actions/workflows/ci.yml)

Turn YAML storyboards into reproducible UI walkthrough videos with floating human presenters, automated browser capture, and verified delivery manifests.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/pipeline-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/pipeline-light.svg">
  <img alt="Four-stage tutorial-craft pipeline: Storyboard and Packs, Playwright Capture, Voice and Avatar Synthesis, and Remotion Studio with SHA-256 Manifest" src="assets/pipeline-light.svg" width="840">
</picture>

</div>

## Why tutorial-craft?

Product demos go stale as soon as a UI shifts. Re-recording screen captures, trimming voiceovers, and re-aligning presenter overlays by hand turns every release into a bottleneck.

| Manual Screen Recording | With `tutorial-craft` |
| --- | --- |
| Re-record the entire walkthrough after every UI change | Re-run one YAML storyboard to regenerate video, captions, and poster |
| Static corner overlay covers buttons or form fields | Dynamic per-scene corner docking keeps the presenter clear of active controls |
| Locked to a single speaker and recording setup | Swap portable Avatar and Voice packs per video or mid-video per scene |
| Unverified ad-hoc MP4 exports with no provenance | `ffprobe`-verified MP4, WebVTT, poster JPG, timeline JSON, and SHA-256 manifest |

## Swappable Starter Presenters

The repository ships two EXIF-stripped synthetic starter presenter packs. Teams can switch presenters across tutorials, hand off mid-video on any scene, or import custom consented portraits and voice clips.

| Maya (`avatar-maya` + `voice-warm-guide`) | Liam (`avatar-liam` + `voice-crisp-analyst`) |
| :---: | :---: |
| <img src="examples/starter-packs/avatar-maya/portrait.png" alt="Maya synthetic starter presenter portrait" width="140"> | <img src="examples/starter-packs/avatar-liam/portrait.png" alt="Liam synthetic starter presenter portrait" width="140"> |
| Circular Live-Bubble with blue speaking halo and waveform ring | Rounded-pill Live-Bubble with teal speaking halo and waveform ring |

## What You Get

- **Automated UI framing** — Captures live web flows, zooms onto target interface controls, and docks the presenter in any corner (`bottom-right`, `bottom-left`, `top-right`, `top-left`, or `hidden`).
- **Publish-ready deliverables** — Renders `16:9`, `9:16`, or `1:1` MP4 video alongside WebVTT captions, a poster thumbnail, a frame-accurate timeline, and `tutorials-manifest.json` with chapter markers and synthetic-media disclosure metadata.
- **Zero-GPU local default** — Works offline out of the box using the built-in Live-Bubble presenter and deterministic audio, with optional upgrades to local Apple Silicon TTS, self-hosted GPU lipsync workers, or hosted cloud APIs.
- **Human and agent parity** — Exposes the same nine workflow operations through the `tutorial-craft` CLI, the `tutorial-craft-mcp` local `stdio` MCP server, and a portable Agent Skill.

---

## Quick Start

Requires Python `>=3.11`, Node.js `22` (for Remotion), and `ffmpeg` / `ffprobe` on `PATH`.

### 1. Install `tutorial-craft`, Chromium, and Remotion

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
playwright install chromium
npm --prefix remotion ci --ignore-scripts
```

### 2. Import starter packs and serve the local demo app

```bash
tutorial-craft pack import-avatar examples/starter-packs/avatar-maya --avatar-id avatar-maya --name "Maya" --consent-attested true --subject-type synthetic --source-note "Starter synthetic portrait" --bubble-shape circle --accent-color "#2563eb"
tutorial-craft pack import-avatar examples/starter-packs/avatar-liam --avatar-id avatar-liam --name "Liam" --consent-attested true --subject-type synthetic --source-note "Starter synthetic portrait" --bubble-shape pill --accent-color "#0d9488"
tutorial-craft pack import-voice --voice-id voice-warm-guide --name "Warm Guide" --voice-name "warm-guide" --consent-attested true --subject-type synthetic --source-note "Starter synthetic voice preset" --provider mock
tutorial-craft pack import-voice --voice-id voice-crisp-analyst --name "Crisp Analyst" --voice-name "crisp-analyst" --consent-attested true --subject-type synthetic --source-note "Starter synthetic voice preset" --provider mock
python3 -m http.server 4173 --bind 127.0.0.1 --directory examples/demo-app &
```

### 3. Validate, render offline, and publish the manifest

```bash
tutorial-craft validate examples/storyboards/demo-walkthrough-maya.yaml
tutorial-craft render examples/storyboards/demo-walkthrough-maya.yaml --out-dir dist --voice-provider mock
tutorial-craft publish dist
```

Expected output in `dist/`:

```text
dist/
├── demo-walkthrough-maya.mp4            # 1280x720 H.264 walkthrough with mid-video Maya -> Liam handoff
├── demo-walkthrough-maya.vtt            # Synchronized WebVTT captions
├── demo-walkthrough-maya.poster.jpg     # Poster thumbnail
├── demo-walkthrough-maya.timeline.json  # Scene timings, focus rectangles, and presenter metadata
└── tutorials-manifest.json              # ffprobe-verified streams, SHA-256 digests, and provenance
```

## Architecture

`tutorial-craft` separates untrusted inputs (captured web pages, third-party packs, storyboards) from execution boundaries using dual-root path confinement, loopback-first SSRF routing, and sanitized subprocess environments.

```mermaid
flowchart LR
    accTitle: tutorial-craft Runtime Architecture
    accDescr: Data flow from CLI or stdio MCP server through Pydantic validation and pack registry, Playwright loopback capture and voice/avatar providers, Remotion studio or FFmpeg fallback, to ffprobe and SHA-256 manifest publication.
    A[CLI or stdio MCP] --> B[Pydantic Validator & Pack Registry]
    B --> C[Playwright Loopback Capture]
    B --> D[Voice & Avatar Providers]
    C --> E[Remotion Studio or FFmpeg Fallback]
    D --> E
    E --> F[ffprobe + SHA-256 Manifest Publisher]
```

## CLI & MCP Server

All nine operations map 1:1 between the `tutorial-craft` CLI and the `tutorial-craft-mcp` local `stdio` server (each tool declares MCP `ToolAnnotations` for host confirmation gates):

| Workflow Stage | CLI Subcommand | MCP Tool |
| --- | --- | --- |
| Discover selectors | `tutorial-craft inspect` | `inspect_ui_targets` |
| Manage packs | `tutorial-craft pack import-avatar` / `import-voice` / `list` / `delete` | `import_avatar_pack` / `import_voice_pack` / `list_packs` / `delete_pack` |
| Validate & preview | `tutorial-craft validate` / `preview` | `validate_storyboard` / `preview_scene` |
| Render & publish | `tutorial-craft render` / `publish` | `render_tutorial` / `publish_manifest` |

See the portable Agent Skill in [skill/tutorial-craft/SKILL.md](skill/tutorial-craft/SKILL.md) and host setup snippets (Claude Desktop, Cursor, Windsurf, generic `stdio`) in [skill/tutorial-craft/references/mcp-clients.md](skill/tutorial-craft/references/mcp-clients.md).

<details>
<summary>Providers, Environment Variables &amp; Security Safeguards</summary>

### Avatar & Voice Providers

| Layer | Provider | Configuration |
| --- | --- | --- |
| Avatar | `bubble` (default) | Built-in zero-GPU floating circular or pill presenter with speaking halo |
| Avatar | `cloud` | Hedra (`HEDRA_API_KEY`) or HeyGen (`HEYGEN_API_KEY`) |
| Avatar | `http_worker` | Self-hosted GPU `POST /lipsync` via `TUTORIAL_CRAFT_AVATAR_WORKER_URL` |
| Voice | `mock` | Offline deterministic WAV generator (optional `--use-macos-say`) |
| Voice | `gemini` | Google Gemini TTS via `GEMINI_API_KEY` |
| Voice | `local` | Apple Silicon HTTP bridge (`TUTORIAL_CRAFT_LOCAL_TTS_URL`) or allowlisted CLI (`kokoro`, `chatterbox`, `f5-tts`) with 5–30s zero-shot voice cloning |
| Voice | `cloud` | ElevenLabs (`ELEVENLABS_API_KEY`) or OpenAI (`OPENAI_API_KEY`) |

### Defense-in-Depth Highlights

- **Loopback-first SSRF guard:** Browser capture restricts targets to `127.0.0.1`, `localhost`, and `::1` unless origins are explicitly allowlisted at startup (`--allowed-origin` or `TUTORIAL_CRAFT_ALLOWED_ORIGINS`).
- **Pack hygiene & consent:** Every pack requires `consent_attested: true`, `subject_type`, and `source_note`; imports strip EXIF/XMP/ICC/text metadata, pin SHA-256 hashes, enforce `O_NOFOLLOW`, and defend against zip-slip and zip-bomb archives.
- **Dual-root MCP confinement & framing:** `tutorial-craft-mcp` confines file access to `--workspace-root` and `--packs-dir`, strips secrets from child subprocesses, bounds cloud calls via `TUTORIAL_CRAFT_MAX_CLOUD_CALLS`, and wraps untrusted DOM/pack/storyboard strings in nonce-delimited envelopes.

Full threat model, third-party cloud disclosures, and vulnerability reporting instructions are documented in [SECURITY.md](SECURITY.md).

</details>

## FAQ

**Can I run `tutorial-craft` completely offline without a GPU?**
Yes. Use the default `bubble` avatar provider with `--voice-provider mock` (or `--use-macos-say` on macOS). No narration text, portraits, or audio leave your machine.

**How do I swap presenters mid-video?**
Set a default `presenter` at the top of `storyboard.yaml`, then add a `presenter` override (`avatar_id`, `voice_id`, or both) to any individual scene. `examples/storyboards/demo-walkthrough-maya.yaml` demonstrates a Maya-to-Liam handoff on `settings-handoff`.

**How are likeness consent and image metadata handled?**
Every pack import enforces explicit consent attestation (`self`, `licensed`, or `synthetic`), strips raster EXIF/XMP/ICC/text chunks on import, pins `asset_sha256`, and writes `synthetic_media_disclosure` and `subject_types` into `tutorials-manifest.json`.

**How do I connect an AI coding client to the MCP server?**
Launch `tutorial-craft-mcp --workspace-root /path/to/workspace` over `stdio` and supply optional provider keys only via environment variables. Ready-to-use JSON snippets live in [skill/tutorial-craft/references/mcp-clients.md](skill/tutorial-craft/references/mcp-clients.md).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for local setup and PR checks, and [TESTING.md](TESTING.md) for the full unit, security, clean-room, and end-to-end render test pyramid.

## License

Released under the [MIT License](LICENSE). See [Security Policy](SECURITY.md) for vulnerability reporting and security architecture details.

<!-- readme-craft:style=deliverable-showcase palette=deep-indigo-emerald layout=centered-wordmark-showcase diagram=pipeline-svg-and-mermaid -->
