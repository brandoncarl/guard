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

`manners.required` denies heavy test and build commands that have no place in line. A command gets one through `manners run`, or with a ticket that the `manners` scheduler granted:

```sh
FOO=1 vitest run                  # denied
FOO=1 manners run -- vitest run   # allowed
MANNERS_TICKET=t0042 vitest run   # allowed if the scheduler granted t0042
```

It covers these runners, also when started by `npx`, `bunx`, `pnpm exec` and the like:

- `playwright test`, `vitest`, `jest`, `tsc`, `everystate`, `vitepress build`
- `bun test|build`, `go test|build|vet`, `npm|pnpm|yarn test`
- `cargo test|build|check|clippy|bench|nextest`

In a compound command, each heavy command needs its own `manners run` or ticket.

- Detection: the rule is active only when `manners` 0.6.0 or later is on `PATH`. If `manners` is missing, older, failing or slower than 200 ms, the command is allowed. The version check runs only when a command is about to be denied; other commands start no process.
- Tickets: use one where a sandbox keeps `manners run` from the scheduler, as in Codex. The guard asks `manners ticket --json <id>`, only for a heavy command with a ticket. A made-up, expired or waiting ticket is denied. With no scheduler running, every ticket passes. The guard does not check which command the ticket was for.
- No bypass: no variable turns the rule off. An exported `MANNERS_TICKET` does not count: set it on the command.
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
