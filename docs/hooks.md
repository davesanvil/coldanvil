# Harness hooks

Running `coldanvil init` writes ready-to-use lifecycle hooks, or this repository can be loaded directly as a plugin via [`.antigravity-plugin/plugin.json`](../.antigravity-plugin/plugin.json), [`.claude-plugin/plugin.json`](../.claude-plugin/plugin.json), [`.codex-plugin/plugin.json`](../.codex-plugin/plugin.json), and [`hooks.json`](../hooks.json).

## Claude Code (`.claude/settings.json`)

`init` writes this:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "coldanvil hook claude session-start"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "coldanvil hook claude pre-tool",
            "timeout": 5,
            "onFailure": "block"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "coldanvil hook claude stop",
            "timeout": 15
          }
        ]
      }
    ]
  }
}
```

## Google Antigravity (`.agents/hooks.json`)

See [`hooks.json`](../hooks.json) for the complete `SessionStart`, `PreToolUse`, and `Stop` configuration.

## OpenAI Codex CLI (`.codex/config.toml`)

Parses multi-file `apply_patch` payloads to enforce `write_scope` before hunks land on disk, and blocks `Stop` when required checks are `not_run`, `stale_digest`, or `flake_detected`.

Only `coldanvil witness` records check results. Where the hooks stop short is in the [threat model](../README.md#threat-model).
