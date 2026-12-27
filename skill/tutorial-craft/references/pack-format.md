# Portable Avatar & Voice Pack Format

Authoritative reference for portable Avatar and Voice packs managed by `tutorial-craft`.

---

## 1. Directory & Precedence Layout

Default pack root: `~/.tutorial-craft/packs/`

Override precedence (highest to lowest):
1. `--packs-dir` CLI flag (in `tutorial-craft-mcp`, all pack reads, imports, and deletions are strictly confined to the startup `--packs-dir`)
2. `TUTORIAL_CRAFT_PACKS_DIR` environment variable
3. `~/.tutorial-craft/packs/`

Directory tree:

```text
<packs_dir>/
├── avatars/
│   └── <avatar_id>/
│       ├── avatar.json
│       └── <asset_path>          # portrait.png/.jpg/.webp or idle_loop.mp4/.webm
└── voices/
    └── <voice_id>/
        ├── voice.json
        └── <reference_audio>     # optional 5–30s WAV/MP3 for local voice cloning
```

Pack IDs must match `^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$`. Installed pack directories enforce `0o700` permissions and files enforce `0o600` permissions.

---

## 2. Required Consent Attestation Block

Every `avatar.json` and `voice.json` MUST include a valid `consent` object:

```json
"consent": {
  "consent_attested": true,
  "subject_type": "synthetic",
  "source_note": "Synthetically rendered studio portrait with metadata stripped."
}
```

| Field | Constraints |
|---|---|
| `consent_attested` | Must be literal boolean `true`. |
| `subject_type` | `"self"` \| `"licensed"` \| `"synthetic"`. |
| `source_note` | Non-empty string, `3..500` characters, free of secrets/PII. |

---

## 3. `avatar.json` Schema

Manifest files are capped at `256 KiB` (`262144` bytes).

| Field | Type | Required | Constraints |
|---|---|---|---|
| `schema_version` | `string` | yes | `"1.0"` |
| `id` | `string` | yes | Pack slug matching parent directory name. |
| `name` | `string` | yes | Display name (`1..80` chars). |
| `provider` | `enum` | yes | `"bubble"` \| `"cloud"` \| `"http_worker"`. |
| `asset_path` | `string` | yes | Relative filename inside pack dir (no `/`, `..`, or symlinks). |
| `asset_sha256` | `string` | yes | 64-hex lowercase SHA-256 of asset bytes (computed after metadata stripping on import and verified on every load). |
| `media_type` | `enum` | yes | `"image"` \| `"video"`. |
| `accent_color` | `string` | no | `#RRGGBB` hex color for speaking halo. |
| `bubble_shape` | `enum` | no | `"circle"` \| `"pill"` (default `"circle"`). |
| `consent` | `object` | yes | Consent Attestation Block above. |
| `provider_config` | `object` | no | Bounded flat scalar metadata (`<= 16` keys, key `<= 64` chars, scalar value `<= 256` chars, `<= 4 KiB` serialized, no nested containers). When `provider == "cloud"`, `vendor` MUST be `"hedra"` or `"heygen"`. Never store API keys or tokens here. |

---

## 4. `voice.json` Schema

Manifest files are capped at `256 KiB` (`262144` bytes).

| Field | Type | Required | Constraints |
|---|---|---|---|
| `schema_version` | `string` | yes | `"1.0"` |
| `id` | `string` | yes | Pack slug matching parent directory name. |
| `name` | `string` | yes | Display name (`1..80` chars). |
| `provider` | `enum` | yes | `"gemini"` \| `"local"` \| `"cloud"` \| `"mock"`. |
| `voice_name` | `string` | yes | Preset voice identifier (e.g., Gemini `"Aoede"`/`"Charon"`, OpenAI `"alloy"`, Kokoro preset, ElevenLabs voice ID). |
| `style_prompt` | `string` | no | Optional speaking guidance (`<= 240` chars; control, C1, zero-width, bidi, and Tag-block characters stripped). |
| `reference_audio_path` | `string` | no | Relative WAV/MP3 filename (`5.0s..30.0s` clip for `local` zero-shot cloning). |
| `reference_audio_sha256` | `string` | conditional | 64-hex lowercase SHA-256 (required when `reference_audio_path` is set). |
| `sample_rate_hz` | `int` | no | Defaults to `24000`. |
| `consent` | `object` | yes | Consent Attestation Block above. |
| `provider_config` | `object` | no | Bounded flat scalar metadata (`<= 16` keys, key `<= 64` chars, scalar value `<= 256` chars, `<= 4 KiB` serialized, no nested containers). When `provider == "cloud"`, `vendor` MUST be `"elevenlabs"` or `"openai"`. Never store API keys or tokens here. |

---

## 5. Import, Deletion & Output Framing Security

All imports (`import_avatar_pack` / `import_voice_pack` from directories, files, or `.zip` archives) and pack operations enforce fail-closed validation:

1. **Duplicate Protection & HITL Approval:** Refuses overwriting an existing `avatar_id` / `voice_id` unless `overwrite=true` (`--overwrite`). `delete_pack` verifies a valid `avatar.json` or `voice.json` marker matching `pack_id` before removal. Both operations declare `destructiveHint=true` in MCP `ToolAnnotations` and require explicit human approval.
2. **Symlink & Traversal Refusal:** Walks paths with `O_NOFOLLOW` / `os.lstat` and ancestor symlink checks; rejects any symlink in source or destination paths.
3. **Zip Archive Caps:**
   - Compressed archive `<= 50 MiB`, total uncompressed `<= 60 MiB`, max `64` entries, max compression ratio `<= 25:1`.
   - Refuses encrypted entries, backslashes (`\`), drive letters (`:`), case-insensitive duplicate member names, `..` traversal, absolute paths, and non-regular Unix file modes (FIFOs/sockets/devices/symlinks).
   - Verifies actual extracted byte counts incrementally during streaming.
4. **Media Caps, Metadata Stripping & Magic-Byte / `ffprobe` Checks:**
   - **Avatars:** total `<= 50 MiB`; image `<= 15 MiB` (`max 4096x4096` checked before `Image.verify()`, PNG/JPEG/WebP magic bytes); `import_avatar_pack` strips EXIF/GPS/XMP/ICC/PNG text chunks (`strip_image_metadata`) before hashing and installation. Video `<= 40 MiB` (`<= 30s`, MP4/WebM magic bytes + `ffprobe` with `-protocol_whitelist file,pipe` & allowlisted container format).
   - **Voices:** total `<= 30 MiB`; reference audio `<= 20 MiB` (`5.0s..30.0s`, WAV/MP3 magic bytes + `ffprobe` `audio` stream & allowlisted container format).
5. **Metadata Hygiene (Starter Portraits):** Starter PNG portraits contain strictly safe rendering chunks (`IHDR`, `IDAT`, `IEND`) with zero `tEXt`, `iTXt`, `zTXt`, `eXIf`, or `tIME` metadata.
6. **Untrusted Output Framing:** Pack free-text fields (`name`, `voice_name`, `style_prompt`, `provider_config` strings, `consent.source_note`) returned via MCP or CLI JSON are wrapped in nonce-delimited `<untrusted_pack_name nonce="...">`, `<untrusted_voice_name nonce="...">`, `<untrusted_style_prompt nonce="...">`, `<untrusted_provider_config nonce="...">`, and `<untrusted_source_note nonce="...">` envelopes.
