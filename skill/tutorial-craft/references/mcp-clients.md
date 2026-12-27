# Generic `stdio` MCP Client Configurations

`tutorial-craft-mcp` exposes 9 schema-validated tools over `stdio` JSON-RPC (`mcp>=1.0`) with strict workspace and pack-directory confinement, MCP `ToolAnnotations` for host HITL prompts, and startup-pinned origin allowlists.

Configure your host to launch `tutorial-craft-mcp` (from an installed virtual environment or `PATH`) with an explicit project `--workspace-root` (filesystem root `/` and `$HOME` are rejected) and optional `--packs-dir`, passing provider keys solely via environment variables.

---

## 1. Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "tutorial-craft": {
      "command": "tutorial-craft-mcp",
      "args": [
        "--workspace-root",
        "/path/to/your/workspace",
        "--packs-dir",
        "/path/to/your/.tutorial-craft/packs"
      ],
      "env": {
        "GEMINI_API_KEY": "${GEMINI_API_KEY}"
      }
    }
  }
}
```

---

## 2. Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "tutorial-craft": {
      "command": "/path/to/tutorial-craft/.venv/bin/tutorial-craft-mcp",
      "args": [
        "--workspace-root",
        "/path/to/your/workspace"
      ],
      "env": {
        "GEMINI_API_KEY": "${env:GEMINI_API_KEY}"
      }
    }
  }
}
```

---

## 3. Windsurf (`mcp_config.json`)

```json
{
  "mcpServers": {
    "tutorial-craft": {
      "command": "/path/to/tutorial-craft/.venv/bin/tutorial-craft-mcp",
      "args": [
        "--workspace-root",
        "/path/to/your/workspace"
      ],
      "env": {
        "GEMINI_API_KEY": "${GEMINI_API_KEY}"
      }
    }
  }
}
```

---

## 4. Generic Python Module Invocation (`stdio` Host)

When running directly from a Python environment without relying on `PATH`:

```json
{
  "command": "/path/to/python3",
  "args": [
    "-m",
    "tutorial_craft.mcp_server",
    "--workspace-root",
    "/path/to/your/workspace"
  ],
  "env": {
    "TUTORIAL_CRAFT_PACKS_DIR": "/path/to/your/.tutorial-craft/packs",
    "GEMINI_API_KEY": "${GEMINI_API_KEY}"
  }
}
```

---

## 5. Available Flags & Optional Environment Variables

| Option / Env Var | Purpose |
|---|---|
| `--workspace-root` / `TUTORIAL_CRAFT_WORKSPACE_ROOT` | Confines storyboard, `source_path`, `source_video`, `storage_state`, `out_dir`, and `manifest_path` reads/writes. Rejects `/` and `$HOME`. |
| `--packs-dir` / `TUTORIAL_CRAFT_PACKS_DIR` | Confines installed avatar and voice pack storage (including `delete_pack` and imports). Defaults to `~/.tutorial-craft/packs/`. |
| `--allowed-origin` / `TUTORIAL_CRAFT_ALLOWED_ORIGINS` | Repeatable startup flag (or comma-separated env var) allowlisting non-loopback `http://` / `https://` UI capture origins. Per-call LLM widening is prohibited. |
| `--allow-auth-hook` / `TUTORIAL_CRAFT_ALLOWED_AUTH_HOOKS` | Repeatable startup allowlist (`module:callable`) for Playwright authentication hooks. Disabled by default. |
| `GEMINI_API_KEY`, `HEDRA_API_KEY`, `HEYGEN_API_KEY`, `ELEVENLABS_API_KEY`, `OPENAI_API_KEY` | Optional cloud provider API keys (never stored in storyboards or pack manifests; stripped from child subprocesses). |
| `TUTORIAL_CRAFT_ALLOWED_SERVICE_ORIGINS` | Canonical allowlist for custom non-loopback `*_API_BASE_URL` or worker endpoints (falls back to `TUTORIAL_CRAFT_ALLOWED_WORKER_ORIGINS` if unset). |
| `TUTORIAL_CRAFT_AVATAR_WORKER_URL` / `TUTORIAL_CRAFT_WORKER_AUTH_TOKEN` | Optional self-hosted `POST /lipsync` GPU worker URL (SSRF-validated) and optional bearer auth token. |
| `TUTORIAL_CRAFT_LOCAL_TTS_URL` / `TUTORIAL_CRAFT_LOCAL_TTS_AUTH_TOKEN` / `TUTORIAL_CRAFT_LOCAL_TTS_CMD` | Optional local Apple Silicon TTS HTTP bridge (with optional bearer auth token) or allowlisted CLI (`kokoro`, `chatterbox`, `f5-tts`). |
| `TUTORIAL_CRAFT_MAX_CLOUD_CALLS` | Per-run circuit breaker cap on cloud TTS/avatar synthesis calls (default `50`). |
| `TUTORIAL_CRAFT_AUDIT_LOG` | Optional regular file path (`0o600`, non-symlink) for structured JSON security audit events (defaults to `stderr`). |
