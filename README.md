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

## Heavy commands and manners run

`manners.required` denies heavy test and build commands that do not go through `manners run`:

```sh
FOO=1 vitest run                  # denied
FOO=1 manners run -- vitest run   # allowed
```

It covers these runners, also when started by `npx`, `bunx`, `pnpm exec` and the like:

- `playwright test`, `vitest`, `jest`, `tsc`, `everystate`, `vitepress build`
- `bun test|build`, `go test|build|vet`, `npm|pnpm|yarn test`
- `cargo test|build|check|clippy|bench|nextest`

In a compound command, each heavy command needs its own `manners run`.

- Detection: the rule is active only when `manners` 0.6.0 or later is on `PATH`. If `manners` is missing, older, failing or slower than 200 ms, the command is allowed. The version check runs only when a command is about to be denied; other commands start no process.
- No bypass: no variable turns the rule off, `MANNERS_TICKET` included.
- Exempt: a sole `--version`, `-V`, `--help` or `-h` (not `-v`), `vitest list` and `playwright test --list`.
- Not checked: package scripts such as `bun run test`.

`manners.invalid-flag` denies `manners run` with any flag other than `--label <text>`, `--no-nice` and `--`. All other rules still apply to the command inside `manners run`, with or without `manners` installed.

## Development

```sh
go vet ./...
go test -race ./...
go build -ldflags="-s -w" -o fleet-guard ./cmd/fleet-guard
```

MIT License.
