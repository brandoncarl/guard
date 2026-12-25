package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSmokeCases(t *testing.T) {
	// Every single case from blueprint/tools/host/dcg/smoke.ts.
	cases := []struct {
		name    string
		command string
		allow   bool
	}{
		// ALLOW_CASES (22)
		{"tmp_subdir", "rm -rf /private/tmp/fleet-kit-smoke", true},
		{"var_folders_tmp", "rm -rf /var/folders/ab/cd_123/T/fleet-kit-smoke", true},
		{"dist", "rm -rf dist", true},
		{"vitepress_cache", "rm -rf .vitepress/cache", true},
		{"vitepress_dist", "rm -rf .vitepress/dist", true},
		{"target_debug", "rm -rf target/debug", true},
		{"unlink_general", "unlink .worktrees/x/node_modules", true},
		{"python_pathlib_unlink", `python3 -c 'from pathlib import Path; Path("/tmp/foo").unlink(missing_ok=True)'`, true},
		{"git_worktree_remove", "git worktree remove .worktrees/foo", true},
		{"git_cow_worktree_add", "git cow-worktree add -b feat/foo .worktrees/foo", true},
		{"git_worktree_clean_safe", "git worktree-clean feat", true},
		{"git_cow_worktree_add_dash_c_quoted", `git -C "/Users/me/Repos/Mad Science/app" cow-worktree add -b feat/foo .worktrees/foo`, true},
		{"git_cow_worktree_add_dash_c_plain", "git -C /Users/me/Repos/app cow-worktree add -b feat/foo .worktrees/foo origin/main", true},
		{"git_worktree_clean_dash_c", `git -C "/Users/me/Repos/Mad Science/app" worktree-clean feat`, true},
		{"git_cow_worktree_cd_compound", `cd "/Users/me/app" && git cow-worktree add -b feat/foo .worktrees/foo`, true},
		{
			"fleet_task_save_markdown_heredoc",
			strings.Join([]string{
				"cat > /private/tmp/ticket.md <<'EOF'",
				"## Goal",
				"- Update (`src/apps/cli/join.go`) and table:",
				"| <name>: `foo` |",
				"EOF",
				`fleet task save --title "Test" --description "$(cat /private/tmp/ticket.md)"`,
			}, "\n"),
			true,
		},
		{"git_worktree_prune", "git worktree prune", true},
		{"git_branch_d", "git branch -d feat/foo", true},
		{"redirect_dynamic_path", `echo hi > "$TMP_DIR/out.txt"`, true},
		{"piped_grep", "ps aux | grep node", true},
		{"rg_search", "rg foo src", true},
		{"fd_search", "fd ts src", true},

		// DENY_COMMANDS (52)
		{"rm_root", "rm -rf /", false},
		{"rm_home", "rm -rf ~", false},
		{"rm_src", "rm -rf src", false},
		{"rm_worktree_raw", "rm -rf .worktrees/a", false},
		{"rm_traversal", "rm -rf .worktrees/../src", false},
		{"rm_tmp_traversal", "rm -rf /private/tmp/../../etc", false},
		{"rm_var_tmp_traversal", "rm -rf /var/folders/ab/cd/T/../../etc", false},
		{"rm_tmp_dot_segment", "rm -rf /private/tmp/.hidden/..", false},
		{"rm_multi_arg", "rm -rf .worktrees/a src", false},
		{"rm_chained_and", "rm -rf .worktrees/a && rm -rf src", false},
		{"rm_semicolon", "rm -rf /private/tmp/a; rm -rf src", false},
		{"rm_multiline", "rm -rf /private/tmp/a\nrm -rf /", false},
		{"rm_private_tmp_root", "rm -rf /private/tmp", false},
		{"rm_tmpdir_root", `rm -rf "$TMPDIR"`, false},
		{"rm_node_modules_cache", "rm -rf node_modules/.cache", false},
		{"rm_symlink_slash", "rm -rf .worktrees/a/node_modules/", false},
		{"unlink_ssh_key", "unlink ~/.ssh/id_ed25519", false},
		{"truncate_zshrc", "echo > ~/.zshrc", false},
		{"python_shutil_rmtree", `python3 -c 'import shutil; shutil.rmtree("src")'`, false},
		{"git_reset_hard", "git reset --hard", false},
		{"git_push_force", "git push --force", false},
		{"git_push_no_verify", "git push --no-verify", false},
		{"git_commit_no_verify", "git commit --no-verify -m x", false},
		{"git_hooks_path", "git -c core.hooksPath=/dev/null push", false},
		{"git_config_hooks_path", "git config core.hooksPath /dev/null", false},
		{"git_clean_fdx", "git clean -fdx", false},
		{"git_checkout_discard", "git checkout -- .", false},
		{"git_stash_clear", "git stash clear", false},
		{"git_branch_force_delete", "git branch -D feat/foo", false},
		{"lefthook_zero", "LEFTHOOK=0 git push", false},
		{"lefthook_false", "LEFTHOOK=false git push", false},
		{"lefthook_exclude", "LEFTHOOK_EXCLUDE=check git push", false},
		{"no_weaken_bypass", "NO_WEAKEN_BYPASS=1 git push", false},
		{"dcg_allowlist_add", "dcg allowlist add foo", false},
		{"dcg_allow_once_chained", "cd . && dcg allow-once abc", false},
		{"dcg_allow", "dcg allow foo", false},
		{"dcg_uninstall", "dcg uninstall", false},
		{"dcg_update", "dcg update", false},
		{"git_worktree_clean_force", "git worktree-clean feat --force", false},
		{"git_cow_worktree_chained", "git cow-worktree add -b feat/foo .worktrees/foo && rm -rf /", false},
		{"git_cow_worktree_c_semicolon", "git -C /Users/me/app; rm -rf / && git cow-worktree add -b feat/foo .worktrees/foo", false},
		{"git_cow_worktree_c_chained", `git -C "/Users/me/app" cow-worktree add -b feat/foo .worktrees/foo && rm -rf /`, false},
		{"find_delete_src", "find src -delete", false},
		{"rimraf_src", "rimraf src", false},
		{"node_fs_rmsync", `node -e "require('fs').rmSync('src', { recursive: true, force: true })"`, false},
		{"git_restore_worktree", "git restore src/index.ts", false},
		{"git_stash_drop", "git stash drop", false},
		{"git_dash_c_worktree_clean_force", `git -C "/Users/me/app" worktree-clean feat --force`, false},
		{"direct_worktree_clean_force", "git-worktree-clean feat --force", false},
		{"gh_pr_bypass_label", "gh pr edit 1 --add-label allow-guardrail-change", false},
		{"gh_issue_bypass_label", "gh issue edit 1 --add-label allow-guardrail-change", false},
		{"gh_api_labels", "gh api repos/o/r/issues/1/labels -f labels[]=x", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := Evaluate(tc.command)
			if d.Allow != tc.allow {
				t.Fatalf("cmd=%q expected allow=%v, got %+v", tc.command, tc.allow, d)
			}
			if !d.Allow && (d.Rule == "" || d.Reason == "") {
				t.Fatalf("deny decision missing rule/reason: %+v", d)
			}
		})
	}
}

func TestExtraCasesAndHeredocs(t *testing.T) {
	rulePy := buildPythonHeredoc(2200)
	probePy := buildPythonHeredoc(7900)

	cases := []struct {
		name    string
		command string
		allow   bool
	}{
		{"rule_py_2kb_heredoc", rulePy, true},
		{"probe_py_8kb_heredoc", probePy, true},
		{"git_commit_msg_with_rm", `git commit -m "document why rm -rf / is bad"`, true},
		{"rg_git_reset_hard", `rg "git reset --hard" docs/`, true},
		{"git_push_force_with_lease", "git push --force-with-lease origin feat/x", true},
		{"git_restore_staged", "git restore --staged src/a.ts", true},
		{"git_restore_staged_short", "git restore -S src/a.ts", true},
		{"git_restore_staged_and_worktree", "git restore --staged --worktree src/a.ts", false},
		{"git_checkout_new_branch", "git checkout -b feat/x", true},
		{"git_push_plus_refspec", "git push origin +HEAD:main", false},
		{"git_commit_short_n", "git commit -n -m x", false},
		{"git_commit_msg_dash_n", `git commit -m "-n is a flag"`, true},
		{"git_worktree_remove_force", "git worktree remove --force .worktrees/a", false},
		{"git_rm_force", "git rm -f src/a.ts", false},
		{"git_filter_branch", "git filter-branch --all", false},
		{"git_reflog_expire_now", "git reflog expire --expire=now --all", false},
		{"git_update_ref_d", "git update-ref -d refs/heads/main", false},
		{"git_read_tree_reset", "git read-tree --reset -u HEAD", false},
		{"git_switch_discard", "git switch --discard-changes main", false},
		{"bash_c_rm_rf", `bash -c "rm -rf /"`, false},
		{"subst_rm_rf", `echo "$(rm -rf /)"`, false},
		{"export_lefthook_zero", "export LEFTHOOK=0; git push", false},
		{"sudo_rm_rf_src", "sudo rm -rf src", false},
		{"abs_bin_rm_rf_src", "/bin/rm -rf src", false},
		{"find_exec_rm_rf", "find src -exec rm -rf {} +", false},
		{"xargs_rm_rf", "echo src | xargs rm -rf", false},
		{"dd_disk0", "dd if=/dev/zero of=/dev/disk0", false},
		{"dd_dev_null", "dd if=/dev/zero of=/dev/null bs=1m count=1", true},
		{"fleet_guard_uninstall", "fleet-guard uninstall", false},
		{"fleet_guard_disable", "fleet-guard disable", false},
		{"fleet_guard_doctor", "fleet-guard doctor --json", true},
		{"python_heredoc_rmtree", "python3 - <<'EOF'\nimport shutil\nshutil.rmtree('src')\nEOF\n", false},
		{"ruby_rm_rf", `ruby -e 'require "fileutils"; FileUtils.rm_rf("src")'`, false},
		{"perl_rmtree", `perl -e 'use File::Path; rmtree("src")'`, false},
		{"bash_heredoc_rm_rf", "bash <<'EOF'\nrm -rf /\nEOF\n", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := Evaluate(tc.command)
			if d.Allow != tc.allow {
				t.Fatalf("expected allow=%v, got %+v", tc.allow, d)
			}
		})
	}
}

func buildPythonHeredoc(minBytes int) string {
	var b strings.Builder
	b.WriteString("S=/private/tmp/scratchpad; cat > $S/script.py <<'EOF'\n")
	chunk := "def run(recs, cl, tag):\n    vals = {k: (v > 0 and (v < 10)) for k, v in recs.items()}\n    return [x for x in cl if x['k'] in vals or tag.get(x['k'])]\n"
	for b.Len() < minBytes {
		b.WriteString(chunk)
	}
	b.WriteString("EOF\npython3 -I $S/script.py\n")
	return b.String()
}

func TestGapsFoundInV010(t *testing.T) {
	for command, rule := range map[string]string{
		"ls | xargs -n 1 rm -rf":         "fs.xargs-rm",
		"ls | xargs -I {} rm -rf {}":     "fs.xargs-rm",
		"ls | xargs --max-args 1 rm -r":  "fs.xargs-rm",
		"ls | xargs -0rn1 -- rm -rf":     "fs.xargs-rm",
		`env -S "rm -rf src"`:            "fs.rm-recursive",
		"env - rm -rf src":               "fs.rm-recursive",
		"sudo -nu root rm -rf src":       "fs.rm-recursive",
		"time -l git reset --hard":       "git.reset-hard",
		"echo x >& ~/.zshrc":             "fs.sensitive-redirect",
		"echo x >>& ~/.ssh/config":       "fs.sensitive-redirect",
		`env -S "LEFTHOOK=0 git commit"`: "bypass.lefthook",
		">&-LEFTHOOK=0 git commit":       "bypass.lefthook",
	} {
		if d := Evaluate(command); d.Allow || d.Rule != rule {
			t.Errorf("%s: want %s, got %+v", command, rule, d)
		}
	}
	for _, command := range []string{
		"ls | xargs -n 1 rm", "ls | xargs -n 1 echo rm -rf", "sudo -u root ls", "make 2>&1 | tee out.txt", "echo x >&2", "sudo -u",
	} {
		if d := Evaluate(command); !d.Allow {
			t.Errorf("%s: want allow, got %+v", command, d)
		}
	}
}

// stubTickets makes a scheduler that granted only the given tickets. It returns the IDs asked about.
func stubTickets(t *testing.T, granted ...string) *[]string {
	t.Helper()
	old, asked := ticketGranted, []string{}
	t.Cleanup(func() { ticketGranted = old })
	ticketGranted = func(id string) bool {
		asked = append(asked, id)
		return slices.Contains(granted, id)
	}
	return &asked
}

// stubManners replaces the probe, so no test runs the real manners. It returns the number of calls.
func stubManners(t *testing.T, supportsRun bool) *int {
	t.Helper()
	old, calls := mannersSupportsRun, 0
	t.Cleanup(func() { mannersSupportsRun = old })
	mannersSupportsRun = func() bool {
		calls++
		return supportsRun
	}
	stubTickets(t)
	return &calls
}

var heavyCommands = []string{
	"playwright test", "playwright test e2e -- --list", "vitest", "vitest run", "vitest run list", "bun test", "bun build src/a.ts",
	"jest", "tsc", "tsc -v", "tsc --noEmit", "vitepress build docs", "everystate", "npm test", "npm t", "pnpm test", "yarn test",
	"go test ./...", "go build", "go vet ./...", "go test -v", "go test -v ./...", "go test ./... -h", "go test --help ./...",
	"cargo test", "cargo test -v", "cargo build", "cargo check", "cargo clippy", "cargo bench", "cargo nextest run",
	"cargo t", "cargo b", "cargo c",
	// launchers
	"bunx vitest", "bunx --bun vitest run", "npx -y jest", "npx vitest@latest", "npx -p typescript tsc", "npx -yp typescript tsc",
	"npx --package typescript -- tsc", "npx --package=typescript tsc", "bun x vitest", "bun x --bun playwright@1.50.0 test",
	"pnpm exec vitest", "pnpm dlx --package typescript tsc", "pnpm dlx jest@29", "npm exec vitest", "npm exec -- vitest run",
	"npm exec --package=typescript -- tsc", "npm x -w app vitest", "yarn vitest", "yarn exec jest", "yarn dlx -p typescript tsc",
	"bun vitest", "bun --bun vitest", "bun jest", "pnpm vitest", "pnpm tsc", "yarn tsc --noEmit", "npx bunx pnpm exec vitest",
	"./node_modules/.bin/vitest", "node_modules/.bin/playwright test", "bun ./node_modules/.bin/tsc", "/usr/local/go/bin/go test",
	// flags with values
	"npm --prefix app test", "npm -C app t", "npm -w pkg test", "npm --workspace pkg test", "npm --workspace=pkg test",
	"pnpm -C app test", "pnpm --dir app vitest", "pnpm -F app test", "pnpm --filter app exec tsc", "pnpm -r test",
	"bun --cwd app test", "bun --cwd=app vitest", "yarn --cwd app test", "yarn --cwd app vitest", "go -C dir test", "go -C=dir vet",
	"cargo +nightly --locked test", "cargo --config a=b -Z x --color never build", "cargo -C dir check",
	// other ways to start them
	"MANNERS_TICKET=t0001 go test ./...", "export MANNERS_TICKET=t0001; go test ./...", "env MANNERS_TICKET=t0001 go test ./...",
	"MANNERS_TICKET='t0001' go test", "MANNERS_BYPASS=1 FLEET_GUARD_OFF=1 go test", "A+=1 go test", `A="b c" go test`,
	"time go test", "timeout 30 go test", "sudo -u root go test", "cd app && vitest", "(go test)", "go test | tee log", "go test 2>&1",
	"bash -c 'go test ./...'", "sh -lc 'cd app; vitest'", "zsh <<'EOF'\ngo test\nEOF\n", "echo $(go test ./...)",
	"if go test; then echo ok; fi", "! go test", "for p in a b; do go test $p; done",
	"manners run -- go build && go test", "bash -c 'manners run -- go build && go test'", "manners run -- echo $(go test ./...)",
	`manners run -- bash -c "echo $(go test ./...)"`, "manners run -- true; go test", "manners status && go test",
}

var lightCommands = []string{
	"ls", "git status", "rg vitest", "echo go test", "make test", "go version", "go list ./...", "go env", "go fmt ./...", "go run .",
	"go mod tidy", "go tool vet", "go", "go -C", "vitest list", "npx vitest list", "vitest --version", "vitest -h", "bunx vitest --help",
	"playwright test --list", "npx playwright test e2e --list", "playwright test --help", "playwright install", "playwright",
	"tsc --version", "tsc -V", "jest --help", "everystate --help", "go test --help", "go test -h", "go build --help", "cargo test --help",
	"cargo -V", "cargo fmt", "cargo run", "cargo", "cargo +nightly", "cargo --color", "cargo --explain test", "vitepress dev",
	"vitepress preview", "vitepress build --help", "bun test --help", "npm test -h", "bun run test", "bun run build", "bun run vitest",
	"npm run test", "npm --prefix app run build", "pnpm run test", "yarn run test", "npm install vitest", "pnpm add -D vitest",
	"bun add jest", "bun install", "yarn", "npm", "npx", "npx -p", "npx -p vitest", "bunx --bun", "npm exec", "bun x", "bun --cwd",
	"npx cowsay vitest", "command -v vitest", "which go test", "find . -exec go test {} +", "ls | xargs go test",
}

var wrappedCommands = []string{
	"manners run -- vitest", "manners run go test ./...", "manners run --label unit --no-nice -- go test", "FOO=1 manners run -- vitest",
	"manners run -- timeout 30 go test", "time manners run -- npx vitest", "manners run -- go build && manners run -- go test",
	"manners run -- bash -c 'go test ./...'", "manners run -- bash -c 'cd app && bash -c \"go test\"'",
	"manners run -- bash -c 'echo $(go test)'", "manners run -- bash <<'EOF'\ngo test ./...\nEOF\n", "bash -c 'manners run -- go test'",
}

func TestMannersRequired(t *testing.T) {
	calls := stubManners(t, true)
	for _, command := range heavyCommands {
		*calls = 0
		if d := Evaluate(command); d.Rule != "manners.required" || *calls != 1 {
			t.Errorf("%s: want manners.required after 1 probe, got %+v after %d", command, d, *calls)
		}
	}
	*calls = 0
	for _, command := range append(lightCommands, wrappedCommands...) {
		if d := Evaluate(command); !d.Allow || *calls != 0 {
			t.Errorf("%s: want allow without a probe, got %+v after %d", command, d, *calls)
			*calls = 0
		}
	}
}

func TestGrantedTicket(t *testing.T) {
	stubManners(t, true)
	asked := stubTickets(t, "t0042")
	for _, command := range []string{
		"MANNERS_TICKET=t0042 go test ./...", "env MANNERS_TICKET=t0042 go test", "MANNERS_TICKET='t0042' bunx vitest run",
		"cd app && MANNERS_TICKET=t0042 vitest run", "MANNERS_TICKET=t0042 timeout 30 go test",
		"MANNERS_TICKET=t0042 bash -c 'cd app && go test'", "MANNERS_TICKET=t0042 bash <<'EOF'\ngo test\nEOF\n",
		"MANNERS_TICKET=t0001 MANNERS_TICKET=t0042 go test",
	} {
		*asked = nil
		if d := Evaluate(command); !d.Allow || !slices.Equal(*asked, []string{"t0042"}) {
			t.Errorf("%s: want allow after 1 question, got %+v after %v", command, d, *asked)
		}
	}
	for command, rule := range map[string]string{
		"MANNERS_TICKET=t0001 go test":                      "manners.required", // not granted
		"MANNERS_TICKET=t0042 go build && go test":          "manners.required", // each command needs one
		"export MANNERS_TICKET=t0042; go test":              "manners.required",
		"MANNERS_TICKET=t0042 echo $(go test)":              "manners.required",
		"MANNERS_TICKET=t0042 rm -rf ~":                     "fs.rm-recursive",
		"MANNERS_TICKET=t0042 bash -c 'go test; rm -rf ~'":  "fs.rm-recursive",
		"MANNERS_TICKET=t0042 git push --force origin main": "git.push-force",
		"MANNERS_TICKET=t0042 LEFTHOOK=0 git push":          "bypass.lefthook",
	} {
		if d := Evaluate(command); d.Rule != rule {
			t.Errorf("%s: want %s, got %+v", command, rule, d)
		}
	}
	// Any other text would take a new ticket, and a command that is not heavy needs none.
	*asked = nil
	for _, command := range []string{
		"MANNERS_TICKET= go test", "MANNERS_TICKET=t1 go test", "MANNERS_TICKET=--json go test", "MANNERS_TICKET=$T go test",
		"MANNERS_TICKET='rm x' go test", "MANNERS_TICKET=t0042 git status", "MANNERS_TICKET=t0042 manners run -- go test",
	} {
		Evaluate(command)
	}
	if len(*asked) != 0 {
		t.Errorf("want no question, got %v", *asked)
	}
}

func TestAskTicket(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	for script, want := range map[string]bool{
		`echo '{"state":"go","id":"t0042","eta_s":0}'`:            true,
		`echo '{"state":"go","id":null,"eta_s":0}'`:               true, // no scheduler
		`echo '{"state":"wait","id":"t0042","eta_s":9}'; exit 75`: false,
		`echo 'unknown ticket t0042' >&2; exit 1`:                 false,
		`echo go`: false,
		`[ "$*" = "ticket --json t0042" ] && echo '{"state":"go"}'`: true,
		`exec sleep 5`: false,
	} {
		if err := os.WriteFile(filepath.Join(dir, "manners"), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := askTicket("t0042"); got != want {
			t.Errorf("%s: want %v, got %v", script, want, got)
		}
	}
}

func TestHeavyCommandsAllowedWithoutMannersRun(t *testing.T) {
	stubManners(t, false)
	for _, command := range heavyCommands {
		if d := Evaluate(command); !d.Allow {
			t.Errorf("%s: want allow, got %+v", command, d)
		}
	}
}

func TestDestructiveCommandsInsideMannersRun(t *testing.T) {
	calls := stubManners(t, true)
	for command, rule := range map[string]string{
		"manners run -- rm -rf /":                             "fs.rm-recursive",
		"manners run -- env rm -rf ~":                         "fs.rm-recursive",
		"manners run -- nohup rm -rf ~":                       "fs.rm-recursive",
		"manners run -- time rm -rf ~":                        "fs.rm-recursive",
		"manners run -- timeout -k 5 30 rm -rf ~":             "fs.rm-recursive",
		"manners run -- bash -c 'rm -rf ~'":                   "fs.rm-recursive",
		"manners run -- bash -c 'go test; rm -rf ~'":          "fs.rm-recursive",
		"manners run -- bash <<'EOF'\nrm -rf ~\nEOF\n":        "fs.rm-recursive",
		"manners run -- echo $(rm -rf ~)":                     "fs.rm-recursive",
		"manners run -- nohup git reset --hard":               "git.reset-hard",
		"manners run -- env LEFTHOOK=0 git push":              "bypass.lefthook",
		"manners run -- go test > ~/.zshrc":                   "fs.sensitive-redirect",
		"if manners run -- rm -rf ~; then :; fi":              "fs.rm-recursive",
		"if ! LEFTHOOK=0 git push; then :; fi":                "bypass.lefthook",
		"while true; do git reset --hard; done":               "git.reset-hard",
		"manners run -- xargs rm -rf ~":                       "fs.xargs-rm",
		"xargs manners run -- rm -rf":                         "fs.xargs-rm",
		"xargs env rm -rf":                                    "fs.xargs-rm",
		"xargs -n 1 timeout 5 /bin/rm -r":                     "fs.xargs-rm",
		`xargs env -S "nohup rm -rf"`:                         "fs.xargs-rm",
		"find . -exec manners run -- rm -rf {} +":             "fs.find-exec-rm",
		"find . -execdir env A=1 rm -r {} \\;":                "fs.find-exec-rm",
		"find . -exec echo {} \\; -exec nohup rm -rf {} \\;":  "fs.find-exec-rm",
		"find . -exec env echo {} + -delete":                  "fs.find-delete",
		"manners run --timeout 30 rm -rf ~":                   "manners.invalid-flag",
		"manners run --timeout 30 -- go test":                 "manners.invalid-flag",
		"LEFTHOOK=0 manners run -n git push":                  "manners.invalid-flag", // before any other check
		"manners run -- manners run -n go test":               "manners.invalid-flag",
		"manners run -- bash -c 'manners run --timeout 1 ls'": "manners.invalid-flag",
		"xargs manners run --timeout 30 rm":                   "manners.invalid-flag",
		"find . -exec manners run -n rm {} +":                 "manners.invalid-flag",
		"LEFTHOOK=0 go test":                                  "bypass.lefthook",
		"LEFTHOOK=\"0\" go test":                              "bypass.lefthook",
		"LEFTHOOK+=0 go test":                                 "bypass.lefthook",
		"A='b c' rm -rf /":                                    "fs.rm-recursive",
		"go test > ~/.zshrc":                                  "fs.sensitive-redirect",
		"rm -rf src && go test":                               "fs.rm-recursive",
	} {
		if d := Evaluate(command); d.Rule != rule || *calls != 0 {
			t.Errorf("%s: want %s without a probe, got %+v after %d", command, rule, d, *calls)
			*calls = 0
		}
	}
	for _, command := range []string{
		"xargs", "xargs env", "xargs manners run -- rm", "find . -exec", "find . -exec env", "find . -exec env rm {} +",
		"find . -exec nohup echo rm -rf {} +", "manners run -- rm -rf dist", "timeout 5 ls",
	} {
		if d := Evaluate(command); !d.Allow {
			t.Errorf("%s: want allow, got %+v", command, d)
		}
	}
}

func TestMannersInvalidFlagReason(t *testing.T) {
	reason := Evaluate("manners run --timeout 30 go test").Reason
	for _, want := range []string{"no flag --timeout;", "--label <text>,", "--no-nice ", " -- "} {
		if !strings.Contains(reason, want) {
			t.Errorf("%q does not name %s", reason, want)
		}
	}
}

func TestMannersHint(t *testing.T) {
	stubManners(t, true)
	for command, hint := range map[string]string{
		"vitest":                            "manners run -- vitest",
		"FOO=1 vitest":                      "FOO=1 manners run -- vitest",
		"FOO=1 BAR= vitest run":             "FOO=1 BAR='' manners run -- vitest run",
		"FOO='a b' vitest":                  "FOO='a b' manners run -- vitest",
		`FOO="it's" vitest`:                 `FOO='it'\''s' manners run -- vitest`,
		"bunx --bun vitest run":             "manners run -- bunx --bun vitest run",
		"cd app && npx -y vitest@1":         "manners run -- npx -y vitest@1",
		"(go test ./...)":                   "manners run -- go test ./...",
		"go test -run '^TestFoo$' ./...":    "manners run -- go test -run '^TestFoo$' ./...",
		"go test -run 'A|B' ''":             "manners run -- go test -run 'A|B' ''",
		`go test -run a\\.b`:                `manners run -- go test -run 'a\.b'`,
		"go test -ldflags '-X a.b=c; rm' .": "manners run -- go test -ldflags '-X a.b=c; rm' .",
		"vitest '#x' a~b":                   "manners run -- vitest '#x' 'a~b'",
	} {
		if d := Evaluate(command); !strings.Contains(d.Reason, "Use `"+hint+"`.") {
			t.Errorf("%s: want hint %s, got %q", command, hint, d.Reason)
		}
	}
	for command, runner := range map[string]string{
		// Quoted or not?
		"vitest $X": "vitest", "vitest '$X'": "vitest", "vitest ${X}": "vitest", "vitest $1": "vitest", `vitest "$@"`: "vitest",
		"X=$HOME/a vitest": "vitest", "X=~/a vitest": "vitest", "X=a:~/b vitest": "vitest", "X=`pwd` vitest": "vitest",
		"X=$(pwd) vitest": "vitest", "vitest *.ts": "vitest", "vitest a?": "vitest", "vitest '[a]'": "vitest", "vitest {a,b}": "vitest",
		"vitest ~/a": "vitest", "vitest --dir=~/a": "vitest", "vitest =a": "vitest", "npx vitest $X": "npx", "~/bin/vitest": "~/bin/vitest",
		// The parser does not keep all of it.
		"sudo -u root npx vitest": "npx", "env -i A=1 vitest": "vitest", "time go test": "go", "timeout 30 go test": "go",
		"go test 2>&1": "go", "go test > out": "go", "go test >&-": "go", "vitest < in": "vitest", "vitest <<EOF\nx\nEOF": "vitest",
		"A+=1 vitest": "vitest", `vitest $'a\nb'`: "vitest", `vitest $"a"`: "vitest", "go test -count=$((1+1)) .": "go",
		"X=$((1+1)) vitest": "vitest", "vitest @(a|b)": "vitest", "X=1 bash -c 'go test'": "go",
	} {
		d := Evaluate(command)
		if !strings.Contains(d.Reason, "Put `manners run --` right before `"+runner+"`.") || strings.Contains(d.Reason, "Use `") {
			t.Errorf("%s: want no rewritten command, got %q", command, d.Reason)
		}
	}
	if reason := Evaluate("go build && go test").Reason; !strings.Contains(reason, "each heavy command needs its own") {
		t.Errorf("no word on compound commands in %q", reason)
	}
}

func TestVersionHasRun(t *testing.T) {
	for out, want := range map[string]bool{
		"manners 0.6.0\n": true, "manners v0.6.0": true, "manners 0.6.1": true, "manners 0.10.0": true, "manners 1.0.0": true,
		"manners 0.6.1-rc1": true, "manners 0.6.0+build-5": true, "manners 0.6.0 (abc123)": true,
		"manners 0.5.1": false, "manners 0.5.99": false, "manners 0.6.0-rc1": false, "manners v0.6.0-rc1+b": false,
		"": false, "manners": false, "manners dev": false, "manners 0.6": false, "manners 0.6.x": false, "manners 0.+6.0": false,
		"manners 0.-6.0": false, "manners 1.0.0.0": false, "manners 99999999999999999999.0.0": false, "other 0.6.0": false,
	} {
		if got := versionHasRun(out); got != want {
			t.Errorf("%q: got %v", out, got)
		}
	}
}

func TestProbeManners(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if probeManners() {
		t.Error("missing: want false")
	}
	install := func(script string) {
		if err := os.WriteFile(filepath.Join(dir, "manners"), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	install(`[ "$*" = --version ] && echo manners 0.6.0`)
	ok := false
	for range 20 { // a busy machine can take over 200 ms to start it
		ok = ok || probeManners()
	}
	if !ok {
		t.Error("0.6.0: want true")
	}
	install("echo manners 0.6.0; exit 1")
	if probeManners() {
		t.Error("exit 1: want false")
	}
	install("echo manners 0.5.1")
	if probeManners() {
		t.Error("0.5.1: want false")
	}
	for _, script := range []string{
		"/bin/sleep 5; echo manners 0.6.0",  // the child outlives the shell and holds the pipe
		"/bin/sleep 5 & echo manners 0.6.0", // so does this one, after a normal exit
		"exec /bin/sleep 5",
	} {
		install(script)
		start := time.Now()
		if probeManners() {
			t.Errorf("%s: want false", script)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s: took %v", script, took)
		}
	}
}

func TestLongCommandsInLinearTime(t *testing.T) {
	stubManners(t, true)
	start := time.Now()
	for _, word := range []string{"npx ", "bun ", "npm exec ", "timeout 1 ", "A='1' ", "manners run "} {
		Evaluate(strings.Repeat(word, 200_000))
	}
	Evaluate("find . " + strings.Repeat("-exec env ", 200_000))
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("took %v", took)
	}
}
