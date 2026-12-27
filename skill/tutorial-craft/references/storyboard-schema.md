# Storyboard, Timeline & Manifest Reference

Authoritative schema reference for `tutorial-craft` storyboards (`storyboard.yaml` / `storyboard.json`), intermediate `<slug>.timeline.json`, and published `tutorials-manifest.json`.

---

## 1. Storyboard Schema (`storyboard.yaml` / `storyboard.json`)

Storyboard files are capped at `256 KiB` (`262144` bytes), and YAML loading rejects anchors and aliases (`&` / `*`). Top-level fields (`extra="forbid"`):

| Field | Type | Default | Constraints |
|---|---|---|---|
| `title` | `string` | *required* | `1..160` characters. |
| `slug` | `string` | *required* | `^[a-z0-9]+(?:-[a-z0-9]+)*$`, max `64` chars. |
| `presenter` | `object` | *required* | `{ "avatar_id": "<slug>", "voice_id": "<slug>" }`. |
| `aspect_ratio` | `enum` | `"16:9"` | `"16:9"` (`1280x720`), `"9:16"` (`720x1280`), `"1:1"` (`1080x1080`). |
| `fps` | `int` | `30` | `24..60`. |
| `theme` | `object` | defaults | Optional `accent_color`, `background_color`, `surface_color`, `text_color` (`#RRGGBB`), `bubble_style` (`"circle"` \| `"pill"`). |
| `intro` | `object` | enabled | `enabled` (`bool`), `subtitle` (`string`), `duration_sec` (`0.5..10.0`). When `enabled: false`, effective duration is `0.0s`. |
| `outro` | `object` | enabled | `enabled` (`bool`), `headline` (`string`), `cta` (`string`), `duration_sec` (`0.5..10.0`). When `enabled: false`, effective duration is `0.0s`. |
| `scenes` | `array` | *required* | `1..30` scene objects with unique `id` slugs. |

### 1.1 Scene Object Fields

| Field | Type | Required | Constraints |
|---|---|---|---|
| `id` | `string` | yes | Unique per storyboard; `^[a-z0-9]+(?:-[a-z0-9]+)*$`. |
| `title` | `string` | yes | Chapter/step label (`1..120` chars). |
| `narration` | `string` | yes | Non-empty spoken script (`1..2000` chars). |
| `url` | `string` | XOR `source_video` | HTTP/HTTPS target URL (loopback by default, or startup-allowlisted via `--allowed-origin` / `TUTORIAL_CRAFT_ALLOWED_ORIGINS`). Mutually exclusive with `source_video`. |
| `source_video` | `string` | XOR `url` | Local `.mp4`, `.webm`, or `.mov` path inside workspace root. Mutually exclusive with `url`. |
| `actions` | `array` | no | `0..32` Playwright actions executed during scene capture. |
| `focus_selector` | `string` | no | CSS/`data-testid` selector tracked for camera zoom bounding box. |
| `focus_bbox` | `[x,y,w,h]` | no | Manual `[x, y, w, h]` fallback inside viewport coordinates. |
| `zoom_scale` | `float` | no | `1.0..2.5` (defaults to `1.0` when no focus target is set). |
| `callout` | `string` | no | Short badge anchored near focus target (`<= 80` chars). |
| `dock` | `enum` | `"bottom-right"` | `"bottom-right"` \| `"bottom-left"` \| `"top-right"` \| `"top-left"` \| `"hidden"`. |
| `presenter` | `object` | no | Optional per-scene swap: `{ "avatar_id"?: "<slug>", "voice_id"?: "<slug>" }`. Omitted keys inherit from top-level `presenter`. |
| `duration_sec` | `float` | no | Optional floor duration; effective scene duration is `max(duration_sec, audio_duration + 0.6)`. |

### 1.2 Action Types (`scenes[].actions[]`)

| `type` | `selector` | `value` | `ms` |
|---|---|---|---|
| `wait` | optional | ignored | wait duration (`0..30000`) |
| `click` | required | ignored | post-action pause (`0..30000`) |
| `fill` | required | text to type | post-action pause (`0..30000`) |
| `hover` | required | ignored | post-action pause (`0..30000`) |
| `scroll` | optional | scroll delta or target | post-action pause (`0..30000`) |
| `press` | optional | keyboard key (e.g., `"Enter"`) | post-action pause (`0..30000`) |
| `navigate` | ignored | URL (SSRF-validated) | post-action pause (`0..30000`) |

---

## 2. Minimal Example (`storyboard.yaml`)

```yaml
title: "Product Tour"
slug: "product-tour"
presenter:
  avatar_id: "avatar-maya"
  voice_id: "voice-warm-guide"
aspect_ratio: "16:9"
fps: 30
scenes:
  - id: "overview"
    title: "Overview"
    narration: "Here is the live KPI grid showing system health at a glance."
    url: "http://127.0.0.1:4173/index.html"
    actions:
      - type: "wait"
        selector: "[data-testid='kpi-grid']"
        ms: 400
    focus_selector: "[data-testid='kpi-grid']"
    zoom_scale: 1.25
    callout: "Live KPIs"
    dock: "bottom-right"
  - id: "handoff"
    title: "Settings Handoff"
    narration: "Switching to our second presenter for workspace configuration."
    url: "http://127.0.0.1:4173/index.html"
    actions:
      - type: "click"
        selector: "[data-testid='settings-tab']"
        ms: 300
    focus_selector: "[data-testid='save-settings-btn']"
    zoom_scale: 1.3
    dock: "bottom-left"
    presenter:
      avatar_id: "avatar-liam"
      voice_id: "voice-crisp-analyst"
```

---

## 3. Intermediate Timeline (`<slug>.timeline.json`)

Generated during `render_tutorial` and written into `out_dir`:

- Records resolved dimensions (`width`, `height`, `fps`), `renderer` (`"remotion"` | `"ffmpeg"`), `total_duration_sec`, `intro`, `outro`, `chapters[]`, and per-scene entries.
- Each scene entry carries `start_sec`, `duration_sec`, `clip_path`, `audio_path`, `audio_duration_sec`, `amplitude_envelope` (normalized `0.0..1.0` floats sampled at `fps`), `focus_bboxes[]`, `zoom_scale`, `callout`, `dock`, resolved `presenter` metadata (`avatar_id`, `avatar_asset_path`, `avatar_video_path`, `avatar_video_duration_sec`, `voice_id`, `accent_color` validated `#RRGGBB`, `bubble_style`, `avatar_subject_type`, `voice_subject_type`, `avatar_provider`, `voice_provider`), and timed `caption_cues[]`.
- Ephemeral `.staging/<slug>/` build artifacts are automatically removed after rendering finishes unless `--keep-staging` is passed.

---

## 4. Published Manifest (`tutorials-manifest.json`)

Generated by `publish_manifest` (`tutorial-craft publish`) from `<slug>.timeline.json` files in `out_dir`:

- Confirms each `.mp4` has valid `video` and `audio` streams via `ffprobe`.
- Confirms `.vtt` and `.poster.jpg` exist on disk.
- Records `mp4_sha256`, `vtt_sha256`, `poster_sha256`, `timeline_sha256`, `default_presenter`, `scene_presenters[]` (including `avatar_subject_type`, `voice_subject_type`, `avatar_provider`, `voice_provider`), `synthetic_media_disclosure` (`bool`), `subject_types[]`, and `chapters[]` (`scene_id`, `title`, `start_sec`, `end_sec`).
- When returned through MCP or CLI JSON responses, untrusted titles (`title`, `scenes[].title`, `chapters[].title`, `tutorials[].title`) are framed in nonce-delimited `<untrusted_storyboard_title nonce="...">`, `<untrusted_scene_title nonce="...">`, `<untrusted_chapter_title nonce="...">`, and `<untrusted_tutorial_title nonce="...">` envelopes.
