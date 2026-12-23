package policy

import (
	"strings"
	"testing"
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
