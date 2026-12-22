# guard (`fleet-guard`)

Fast, deterministic, stdlib-only Go shell-command guard for coding agents.

Replaces `dcg` with a compiled-in policy, an O(n) POSIX shell lexer that skips heredoc data bodies, real `argv` parsing, zero config files, and zero `INDETERMINATE` verdicts.

## Install & Usage

```sh
# Evaluate a command directly (exit 0 allow, 1 deny)
fleet-guard test "git reset --hard"
fleet-guard test --format json "rm -rf /private/tmp/smoke"

# Wire into all 5 harnesses (Claude Code, Codex, Antigravity, OpenCode, Pi)
fleet-guard install --all --replace-dcg

# Verify all 5 harness hooks and executable paths
fleet-guard doctor
```

In default mode (no subcommand), `fleet-guard` reads hook JSON from stdin and supports:

- Claude Code (`tool_input.command`, `PreToolUse`)
- Codex (`tool_input.command`, `PreToolUse`)
- Antigravity (`tool_input.CommandLine`, `PreToolUse`)
- OpenCode (`~/.config/opencode/plugins/fleet-guard.js`, v1 & v2)
- Pi (`~/.pi/agent/extensions/fleet-guard.ts`)

Passing `explicit_verdict: true` (or `dcg_explicit_verdict: true`) returns `{"verdict":"allow","dcg_verdict":"allow"}` on allow.

## Development

```sh
go vet ./...
go test -race ./...
go build -ldflags="-s -w" -o fleet-guard ./cmd/fleet-guard
```

MIT License.
