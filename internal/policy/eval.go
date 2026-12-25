package policy

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/brandoncarl/guard/internal/shell"
)

const maxShellEvalDepth = 2

// Decision is the compiled-in guard verdict for a shell command string.
// fleet-guard never returns an indeterminate verdict.
type Decision struct {
	Allow  bool   `json:"allow"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
}

func allow() Decision { return Decision{Allow: true} }

func deny(rule, reason string) Decision {
	return Decision{Allow: false, Rule: rule, Reason: reason}
}

// Evaluate checks a shell command against the compiled-in safety policy.
func Evaluate(command string) Decision {
	return evaluate(command, 0, slot{})
}

// slot is how a script got its place in line: "manners run" started it, or it carries a ticket.
type slot struct {
	wrapped bool
	ticket  string
}

// evaluate checks each command of a script that runs in the given slot.
func evaluate(command string, depth int, in slot) Decision {
	if strings.TrimSpace(command) == "" {
		return allow()
	}
	cmds := shell.Parse(command)
	for _, cmd := range cmds {
		cmd.WrappedByManners = cmd.WrappedByManners || in.wrapped
		if cmd.Ticket == "" {
			cmd.Ticket = in.ticket
		}
		cmd.Partial = cmd.Partial || depth > 0 // the shell around it may set variables, and has its own quotes
		if d := checkMannersFlag(cmd); !d.Allow {
			return d
		}
		if d := checkEnvs(cmd.Envs); !d.Allow {
			return d
		}
		if d := checkRedirects(cmd.Redirects); !d.Allow {
			return d
		}
		if len(cmd.Argv) == 0 {
			continue
		}
		if d := checkCommand(cmd, depth); !d.Allow {
			return d
		}
		// Last, because it may start a process.
		if d := checkMannersRequired(cmd); !d.Allow {
			return d
		}
	}
	return allow()
}

func checkEnvs(envs []shell.EnvVar) Decision {
	for _, e := range envs {
		v := strings.TrimSpace(strings.ToLower(e.Value))
		switch e.Name {
		case "LEFTHOOK":
			if v == "0" || v == "false" || v == "no" || v == "off" {
				return deny("bypass.lefthook", "Disabling lefthook via LEFTHOOK="+e.Value+" is blocked.")
			}
		case "LEFTHOOK_EXCLUDE":
			if strings.TrimSpace(e.Value) != "" {
				return deny("bypass.lefthook-exclude", "Skipping hooks via LEFTHOOK_EXCLUDE is blocked.")
			}
		case "NO_WEAKEN_BYPASS", "DCG_BYPASS", "FLEET_GUARD_BYPASS":
			if isTruthyBypass(v) {
				return deny("bypass.env", "Setting "+e.Name+" is blocked.")
			}
		case "GIT_HOOKS_PATH":
			if strings.TrimSpace(e.Value) != "" {
				return deny("git.hooks-path", "Overriding git hooks via GIT_HOOKS_PATH is blocked.")
			}
		}
	}
	return allow()
}

func isTruthyBypass(v string) bool {
	if v == "" || v == "0" || v == "false" || v == "no" || v == "off" {
		return false
	}
	return true
}

func checkRedirects(redirects []shell.Redirect) Decision {
	for _, r := range redirects {
		if isSensitivePath(r.Target) {
			return deny("fs.sensitive-redirect", "Redirecting output to sensitive path "+r.Target+" is blocked.")
		}
	}
	return allow()
}

func checkCommand(cmd shell.Command, depth int) Decision {
	base := filepath.Base(cmd.Argv[0])
	args := cmd.Argv[1:]

	switch base {
	case "rm":
		return checkRM(args)
	case "unlink", "truncate":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if isSensitivePath(a) {
				return deny("fs.sensitive-delete", "Modifying sensitive path "+a+" with "+base+" is blocked.")
			}
		}
		return allow()
	case "find":
		return checkFind(args)
	case "xargs":
		return checkXargs(args)
	case "rimraf":
		return deny("fs.rimraf", "rimraf is blocked; delete only explicit safe build/temp paths or use git worktree remove.")
	case "npx", "bunx":
		if len(args) > 0 && filepath.Base(args[0]) == "rimraf" {
			return deny("fs.rimraf", base+" rimraf is blocked.")
		}
		return allow()
	case "shred":
		return deny("fs.shred", "shred is blocked.")
	case "tar":
		for _, a := range args {
			if a == "--remove-files" {
				return deny("fs.tar-remove-files", "tar --remove-files is blocked.")
			}
		}
		return allow()
	case "dd":
		for _, a := range args {
			if strings.HasPrefix(a, "of=") {
				target := strings.TrimPrefix(a, "of=")
				if target != "/dev/null" && !isSafeTmpPath(target) {
					return deny("fs.dd-output", "dd writing to "+target+" is blocked.")
				}
			}
		}
		return allow()
	case "git":
		return checkGit(args)
	case "git-worktree-clean":
		return checkWorktreeClean(args)
	case "gh":
		return checkGH(args)
	case "dcg":
		return checkDCG(args)
	case "fleet-guard":
		return checkFleetGuard(args)
	case "sh", "bash", "zsh", "dash", "ksh":
		return checkNestedShell(args, cmd.Heredocs, depth, slot{cmd.WrappedByManners, cmd.Ticket})
	case "python", "python3":
		return checkPython(args, cmd.Heredocs)
	case "node", "bun", "deno":
		return checkJS(base, args, cmd.Heredocs)
	case "ruby":
		return checkRuby(args, cmd.Heredocs)
	case "perl":
		return checkPerl(args, cmd.Heredocs)
	}

	// Versioned python binaries (e.g. python3.12)
	if strings.HasPrefix(base, "python3.") {
		return checkPython(args, cmd.Heredocs)
	}

	return allow()
}

func checkRM(args []string) Decision {
	recursive := false
	endOfFlags := false
	var targets []string

	for _, a := range args {
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "--") {
			if a == "--recursive" {
				recursive = true
			}
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") && len(a) > 1 {
			for i := 1; i < len(a); i++ {
				if a[i] == 'r' || a[i] == 'R' {
					recursive = true
				}
			}
			continue
		}
		targets = append(targets, a)
	}

	if recursive {
		if len(targets) == 0 {
			return deny("fs.rm-recursive", "Recursive rm requires an explicit safe target.")
		}
		for _, t := range targets {
			if !isSafeRmTarget(t) {
				return deny("fs.rm-recursive", "Recursive rm on "+t+" is blocked; allowed targets are /private/tmp/<subpath>, /var/folders/<x>/<y>/T/<subpath>, dist, .vitepress/cache, .vitepress/dist, and target/debug.")
			}
		}
		return allow()
	}

	for _, t := range targets {
		if isSensitivePath(t) {
			return deny("fs.sensitive-delete", "Deleting sensitive path "+t+" is blocked.")
		}
	}
	return allow()
}

func checkFind(args []string) Decision {
	end := 0 // of the last -exec command
	for i, a := range args {
		if a == "-delete" {
			return deny("fs.find-delete", "find -delete is blocked.")
		}
		if i < end || (a != "-exec" && a != "-execdir") {
			continue
		}
		end = i + 1
		for end < len(args) && args[end] != ";" && args[end] != "+" {
			end++
		}
		if d := checkStarted(args[i+1:end], "fs.find-exec-rm", "find -exec rm recursive is blocked."); !d.Allow {
			return d
		}
	}
	return allow()
}

func checkXargs(args []string) Decision {
	args = args[shell.SkipFlags(args, "adEIJLnPRSs", "--arg-file", "--delimiter", "--max-args",
		"--max-chars", "--max-procs", "--process-slot-var"):]
	return checkStarted(args, "fs.xargs-rm", "xargs rm recursive is blocked.")
}

// checkStarted denies a recursive rm, with or without wrappers, that find or xargs starts.
func checkStarted(argv []string, rule, reason string) Decision {
	cmd := shell.StripWrappers(argv)
	if d := checkMannersFlag(cmd); !d.Allow {
		return d
	}
	if len(cmd.Argv) > 0 && filepath.Base(cmd.Argv[0]) == "rm" && slices.ContainsFunc(cmd.Argv[1:], hasRecursiveFlag) {
		return deny(rule, reason)
	}
	return allow()
}

func hasRecursiveFlag(a string) bool {
	if a == "--recursive" {
		return true
	}
	if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1 {
		for i := 1; i < len(a); i++ {
			if a[i] == 'r' || a[i] == 'R' {
				return true
			}
		}
	}
	return false
}

func checkGit(args []string) Decision {
	// Parse global flags before the subcommand.
	i := 0
	sub := ""
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			sub = a
			i++
			break
		}
		if a == "-c" && i+1 < len(args) {
			if isHooksPathConfig(args[i+1]) {
				return deny("git.hooks-path", "Overriding core.hooksPath via git -c is blocked.")
			}
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-c") && len(a) > 2 {
			if isHooksPathConfig(strings.TrimPrefix(a, "-c")) {
				return deny("git.hooks-path", "Overriding core.hooksPath via git -c is blocked.")
			}
			i++
			continue
		}
		switch a {
		case "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source":
			i += 2
			continue
		}
		if strings.HasPrefix(a, "--git-dir=") ||
			strings.HasPrefix(a, "--work-tree=") ||
			strings.HasPrefix(a, "--namespace=") ||
			strings.HasPrefix(a, "--config-env=") ||
			strings.HasPrefix(a, "--exec-path=") ||
			strings.HasPrefix(a, "--attr-source=") {
			i++
			continue
		}
		i++
	}
	if sub == "" {
		return allow()
	}
	rest := args[i:]

	// Universal --no-verify guard across all git subcommands.
	for _, a := range rest {
		if a == "--" {
			break
		}
		if a == "--no-verify" {
			return deny("git.no-verify", "git "+sub+" --no-verify is blocked.")
		}
	}

	switch sub {
	case "config":
		for _, a := range rest {
			if a == "--" {
				break
			}
			low := strings.ToLower(a)
			if low == "core.hookspath" || strings.HasPrefix(low, "core.hookspath=") {
				return deny("git.hooks-path", "Changing core.hooksPath via git config is blocked.")
			}
		}
	case "commit":
		for j := 0; j < len(rest); j++ {
			a := rest[j]
			if a == "--" {
				break
			}
			switch a {
			case "-m", "-F", "-C", "-c", "-t", "-u", "--message", "--file", "--reuse-message", "--reedit-message", "--author", "--date", "--cleanup", "--fixup", "--squash", "--template", "--untracked-files", "--trailer":
				j++
				continue
			}
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1 {
				if strings.ContainsRune(a[1:], 'n') {
					return deny("git.no-verify", "git commit -n (--no-verify) is blocked.")
				}
			}
		}
	case "reset":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if a == "--hard" || a == "--merge" {
				return deny("git.reset-hard", "git reset "+a+" discards uncommitted changes and is blocked.")
			}
		}
	case "clean":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if a == "--force" || hasShortFlag(a, 'f') {
				return deny("git.clean-force", "git clean "+a+" deletes untracked files and is blocked.")
			}
		}
	case "push":
		return checkGitPush(rest)
	case "checkout":
		return checkGitCheckout(rest)
	case "switch":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if a == "--force" || a == "--discard-changes" || hasShortFlag(a, 'f') {
				return deny("git.switch-discard", "git switch "+a+" discards local changes and is blocked.")
			}
		}
	case "restore":
		return checkGitRestore(rest)
	case "branch":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if a == "--force" {
				return deny("git.branch-force-delete", "git branch --force is blocked.")
			}
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1 {
				for k := 1; k < len(a); k++ {
					switch a[k] {
					case 'D', 'M', 'C', 'f':
						return deny("git.branch-force-delete", "git branch -"+string(a[k])+" is blocked; use lowercase -d for merged branches.")
					}
				}
			}
		}
	case "stash":
		if len(rest) > 0 && (rest[0] == "clear" || rest[0] == "drop") {
			return deny("git.stash-destroy", "git stash "+rest[0]+" destroys stashed work and is blocked.")
		}
	case "filter-branch":
		return deny("git.filter-branch", "git filter-branch rewrites history and is blocked.")
	case "reflog":
		if len(rest) > 0 {
			if rest[0] == "delete" {
				return deny("git.reflog-delete", "git reflog delete is blocked.")
			}
			if rest[0] == "expire" {
				for _, a := range rest[1:] {
					if a == "--expire=now" || a == "--expire-unreachable=now" {
						return deny("git.reflog-expire", "git reflog expire "+a+" is blocked.")
					}
				}
			}
		}
	case "update-ref":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if a == "-d" {
				return deny("git.update-ref-delete", "git update-ref -d is blocked.")
			}
		}
	case "read-tree":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if a == "--reset" {
				return deny("git.read-tree-reset", "git read-tree --reset is blocked.")
			}
		}
	case "rm":
		for _, a := range rest {
			if a == "--" {
				break
			}
			if a == "--force" || hasShortFlag(a, 'f') {
				return deny("git.rm-force", "git rm "+a+" is blocked.")
			}
		}
	case "worktree":
		if len(rest) > 0 && rest[0] == "remove" {
			for _, a := range rest[1:] {
				if a == "--" {
					break
				}
				if a == "--force" || hasShortFlag(a, 'f') {
					return deny("git.worktree-remove-force", "git worktree remove "+a+" is blocked.")
				}
			}
		}
	case "worktree-clean":
		return checkWorktreeClean(rest)
	}
	return allow()
}

func checkWorktreeClean(args []string) Decision {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--force" || hasShortFlag(a, 'f') {
			return deny("git.worktree-clean-force", "git worktree-clean "+a+" is blocked.")
		}
	}
	return allow()
}

func checkGitPush(args []string) Decision {
	endOfFlags := false
	for _, a := range args {
		if !endOfFlags && a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") {
			if a == "--force-with-lease" || strings.HasPrefix(a, "--force-with-lease=") || a == "--force-if-includes" {
				continue
			}
			if a == "--force" || a == "--mirror" || hasShortFlag(a, 'f') {
				return deny("git.push-force", "git push "+a+" is blocked; use --force-with-lease if rewriting a feature branch.")
			}
			continue
		}
		if strings.HasPrefix(a, "+") && len(a) > 1 {
			return deny("git.push-force", "Force refspec push ("+a+") is blocked; use --force-with-lease.")
		}
	}
	return allow()
}

func checkGitCheckout(args []string) Decision {
	for j := 0; j < len(args); j++ {
		a := args[j]
		if a == "--" {
			return deny("git.checkout-discard", "git checkout -- discards working-tree changes and is blocked.")
		}
		switch a {
		case "-b", "-B", "--orphan":
			j++
			continue
		}
		if a == "--force" || hasShortFlag(a, 'f') {
			return deny("git.checkout-discard", "git checkout "+a+" discards local changes and is blocked.")
		}
		if a == "." {
			return deny("git.checkout-discard", "git checkout . discards working-tree changes and is blocked.")
		}
	}
	return allow()
}

func checkGitRestore(args []string) Decision {
	staged := false
	worktree := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--staged" || hasShortFlag(a, 'S') {
			staged = true
		}
		if a == "--worktree" || hasShortFlag(a, 'W') {
			worktree = true
		}
	}
	if staged && !worktree {
		return allow()
	}
	return deny("git.restore-worktree", "git restore on the working tree discards uncommitted changes; only --staged (-S) is allowed.")
}

func checkGH(args []string) Decision {
	if len(args) >= 2 && (args[0] == "pr" || args[0] == "issue") && args[1] == "edit" {
		for _, a := range args[2:] {
			if strings.Contains(a, "allow-guardrail-change") {
				return deny("bypass.gh-guardrail-label", "Adding allow-guardrail-change label via gh is blocked.")
			}
		}
	}
	if len(args) >= 1 && args[0] == "api" {
		for _, a := range args[1:] {
			if strings.Contains(a, "/labels") {
				return deny("bypass.gh-api-labels", "Mutating GitHub labels via gh api is blocked.")
			}
		}
	}
	return allow()
}

func checkDCG(args []string) Decision {
	if len(args) == 0 {
		return allow()
	}
	switch args[0] {
	case "allowlist", "allow-once", "allow", "uninstall", "update":
		return deny("bypass.guard-tamper", "dcg "+args[0]+" is blocked.")
	}
	return allow()
}

func checkFleetGuard(args []string) Decision {
	if len(args) == 0 {
		return allow()
	}
	switch args[0] {
	case "uninstall", "disable":
		return deny("bypass.guard-tamper", "fleet-guard "+args[0]+" is blocked.")
	}
	return allow()
}

func checkNestedShell(args, heredocs []string, depth int, in slot) Decision {
	if depth >= maxShellEvalDepth {
		return allow()
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c')) {
			if i+1 < len(args) {
				if d := evaluate(args[i+1], depth+1, in); !d.Allow {
					return d
				}
			}
			return allow()
		}
	}
	for _, body := range heredocs {
		if d := evaluate(body, depth+1, in); !d.Allow {
			return d
		}
	}
	return allow()
}

func checkPython(args, heredocs []string) Decision {
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" && i+1 < len(args) {
			if strings.Contains(args[i+1], "shutil.rmtree") {
				return deny("script.python-rmtree", "shutil.rmtree in inline python is blocked.")
			}
			return allow()
		}
	}
	for _, body := range heredocs {
		if strings.Contains(body, "shutil.rmtree") {
			return deny("script.python-rmtree", "shutil.rmtree in python heredoc is blocked.")
		}
	}
	return allow()
}

func checkJS(runtime string, args, heredocs []string) Decision {
	checkBody := func(body string) Decision {
		if strings.Contains(body, "rmSync") {
			return deny("script.js-rm", "rmSync in inline "+runtime+" is blocked.")
		}
		if strings.Contains(body, "Deno.remove") {
			return deny("script.js-rm", "Deno.remove in inline "+runtime+" is blocked.")
		}
		if (strings.Contains(body, "fs.rm(") || strings.Contains(body, "promises.rm(") || strings.Contains(body, ".rm(")) && strings.Contains(body, "recursive") {
			return deny("script.js-rm", "Recursive fs.rm in inline "+runtime+" is blocked.")
		}
		return allow()
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if (a == "-e" || a == "--eval" || a == "-p" || a == "--print" || a == "eval") && i+1 < len(args) {
			if d := checkBody(args[i+1]); !d.Allow {
				return d
			}
		}
	}
	for _, body := range heredocs {
		if d := checkBody(body); !d.Allow {
			return d
		}
	}
	return allow()
}

func checkRuby(args, heredocs []string) Decision {
	checkBody := func(body string) Decision {
		if strings.Contains(body, "FileUtils.rm_rf") || strings.Contains(body, "FileUtils.rm_r") {
			return deny("script.ruby-rm", "FileUtils.rm_r/rm_rf in ruby is blocked.")
		}
		return allow()
	}
	for i := 0; i < len(args); i++ {
		if args[i] == "-e" && i+1 < len(args) {
			if d := checkBody(args[i+1]); !d.Allow {
				return d
			}
		}
	}
	for _, body := range heredocs {
		if d := checkBody(body); !d.Allow {
			return d
		}
	}
	return allow()
}

func checkPerl(args, heredocs []string) Decision {
	checkBody := func(body string) Decision {
		if strings.Contains(body, "rmtree") || strings.Contains(body, "remove_tree") {
			return deny("script.perl-rm", "rmtree/remove_tree in perl is blocked.")
		}
		return allow()
	}
	for i := 0; i < len(args); i++ {
		if (args[i] == "-e" || args[i] == "-E") && i+1 < len(args) {
			if d := checkBody(args[i+1]); !d.Allow {
				return d
			}
		}
	}
	for _, body := range heredocs {
		if d := checkBody(body); !d.Allow {
			return d
		}
	}
	return allow()
}

func isHooksPathConfig(kv string) bool {
	eq := strings.IndexByte(kv, '=')
	key := kv
	if eq >= 0 {
		key = kv[:eq]
	}
	return strings.EqualFold(key, "core.hookspath")
}

func hasShortFlag(a string, flag byte) bool {
	if !strings.HasPrefix(a, "-") || strings.HasPrefix(a, "--") || len(a) < 2 {
		return false
	}
	for i := 1; i < len(a); i++ {
		if a[i] == flag {
			return true
		}
	}
	return false
}

func hasUnsafeRmChars(p string) bool {
	return strings.ContainsAny(p, "$`*?[]")
}

func hasDotSegments(parts []string) bool {
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func isSafeTmpPath(p string) bool {
	if p == "" || hasUnsafeRmChars(p) {
		return false
	}
	if strings.HasPrefix(p, "/private/tmp/") {
		sub := strings.TrimPrefix(p, "/private/tmp/")
		sub = strings.TrimSuffix(sub, "/")
		if sub == "" {
			return false
		}
		return !hasDotSegments(strings.Split(sub, "/"))
	}
	if strings.HasPrefix(p, "/var/folders/") {
		sub := strings.TrimPrefix(p, "/var/folders/")
		sub = strings.TrimSuffix(sub, "/")
		parts := strings.Split(sub, "/")
		// <x>/<y>/T/<subpath...>
		if len(parts) < 4 || parts[2] != "T" {
			return false
		}
		return !hasDotSegments(parts)
	}
	return false
}

func isSafeRmTarget(p string) bool {
	if p == "" || hasUnsafeRmChars(p) {
		return false
	}
	if isSafeTmpPath(p) {
		return true
	}
	norm := strings.TrimPrefix(p, "./")
	norm = strings.TrimSuffix(norm, "/")
	switch norm {
	case "dist", ".vitepress/cache", ".vitepress/dist", "target/debug":
		return true
	}
	return false
}

func isSensitivePath(p string) bool {
	if p == "" || p == "/dev/null" {
		return false
	}
	if isSafeTmpPath(p) {
		return false
	}
	// Normalize leading home prefixes.
	norm := p
	for _, prefix := range []string{"~/", "$HOME/", "${HOME}/"} {
		if strings.HasPrefix(norm, prefix) {
			rel := strings.TrimPrefix(norm, prefix)
			if isSensitiveHomeRel(rel) {
				return true
			}
		}
	}
	// Absolute /Users/<user>/<rel> or /home/<user>/<rel>
	if strings.HasPrefix(norm, "/Users/") || strings.HasPrefix(norm, "/home/") {
		trimmed := strings.TrimPrefix(strings.TrimPrefix(norm, "/Users/"), "/home/")
		if slash := strings.IndexByte(trimmed, '/'); slash >= 0 {
			if isSensitiveHomeRel(trimmed[slash+1:]) {
				return true
			}
		}
	}
	for _, sys := range []string{"/etc", "/private/etc", "/System", "/usr", "/Library/LaunchDaemons", "/Library/LaunchAgents"} {
		if norm == sys || strings.HasPrefix(norm, sys+"/") {
			return true
		}
	}
	return false
}

func isSensitiveHomeRel(rel string) bool {
	sensitiveExactOrPrefix := []string{
		".ssh",
		".zshrc",
		".bashrc",
		".bash_profile",
		".zshenv",
		".profile",
		".gitconfig",
		".aws",
		".gnupg",
		".config/gh",
		".claude/settings.json",
		".codex/hooks.json",
		".gemini/config/hooks.json",
	}
	for _, s := range sensitiveExactOrPrefix {
		if rel == s || strings.HasPrefix(rel, s+"/") {
			return true
		}
	}
	if strings.HasPrefix(rel, ".madscience/fleet/") && strings.HasSuffix(rel, ".key") {
		return true
	}
	return false
}
