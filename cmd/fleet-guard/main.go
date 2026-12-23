package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/brandoncarl/guard/internal/hooks"
	"github.com/brandoncarl/guard/internal/policy"
)

var version = "0.1.0-dev"

const maxStdinBytes = 16 << 20

type hookInput struct {
	ToolName           string         `json:"tool_name"`
	ToolInput          map[string]any `json:"tool_input"`
	ExplicitVerdict    bool           `json:"explicit_verdict"`
	DCGExplicitVerdict bool           `json:"dcg_explicit_verdict"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return runHook(stdin, stdout, stderr)
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "test":
		return runTest(args[1:], stdin, stdout, stderr)
	case "install":
		return runInstall(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "fleet-guard: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: fleet-guard [command]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "With no command, runs in PreToolUse hook mode reading JSON from stdin.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  test [--format json] [--stdin] <command>   Evaluate a command")
	fmt.Fprintln(w, "  install [--all|--claude|--codex|--antigravity|--opencode|--pi] [--bin path] [--home dir] [--replace-dcg]")
	fmt.Fprintln(w, "  doctor [--home dir] [--json]               Verify all 5 harness hooks")
	fmt.Fprintln(w, "  version                                    Print version")
}

func runHook(stdin io.Reader, stdout, stderr io.Writer) int {
	data, err := io.ReadAll(io.LimitReader(stdin, maxStdinBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "fleet-guard: read stdin: %v\n", err)
		return 0
	}
	if len(data) > maxStdinBytes {
		return denyHook(stdout, stderr, "protocol.size", "the hook payload is too large to check.")
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return 0
	}
	var in hookInput
	if err := json.Unmarshal(data, &in); err != nil {
		// Valid JSON that Go won't read can hold a command nobody checked.
		if strings.Contains(err.Error(), "exceeded max depth") {
			return denyHook(stdout, stderr, "protocol.nesting", "the hook payload is nested too deeply to check.")
		}
		// Never break a harness on malformed input.
		fmt.Fprintf(stderr, "fleet-guard: invalid hook JSON: %v\n", err)
		return 0
	}

	explicit := in.ExplicitVerdict || in.DCGExplicitVerdict
	if !isShellTool(in.ToolName) {
		if explicit {
			fmt.Fprintln(stdout, `{"verdict":"allow","dcg_verdict":"allow"}`)
		}
		return 0
	}

	cmd := extractCommand(in.ToolInput)
	d := policy.Evaluate(cmd)
	if d.Allow {
		if explicit {
			fmt.Fprintln(stdout, `{"verdict":"allow","dcg_verdict":"allow"}`)
		}
		return 0
	}

	return denyHook(stdout, stderr, d.Rule, d.Reason)
}

// denyHook tells the harness, and whoever reads stderr, why the call is blocked.
func denyHook(stdout, stderr io.Writer, rule, why string) int {
	reason := fmt.Sprintf("Blocked by fleet-guard [%s]: %s", rule, why)
	payload := map[string]any{
		"hookSpecificOutput": map[string]string{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "deny",
			"permissionDecisionReason": reason,
		},
	}
	_ = json.NewEncoder(stdout).Encode(payload)
	fmt.Fprintln(stderr, reason)
	return 0
}

func isShellTool(name string) bool {
	switch name {
	case "", "Bash", "PowerShell", "Monitor", "run_command", "bash", "shell":
		return true
	default:
		return false
	}
}

func extractCommand(toolInput map[string]any) string {
	for _, key := range []string{"command", "CommandLine", "command_line", "cmd"} {
		if v, ok := toolInput[key].(string); ok {
			return v
		}
	}
	return ""
}

func runTest(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text or json")
	useStdin := fs.Bool("stdin", false, "read command from stdin")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var cmd string
	if *useStdin {
		data, err := io.ReadAll(io.LimitReader(stdin, maxStdinBytes))
		if err != nil {
			fmt.Fprintf(stderr, "fleet-guard: read stdin: %v\n", err)
			return 2
		}
		cmd = string(data)
	} else {
		rest := fs.Args()
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "fleet-guard test: command argument or --stdin required")
			return 2
		}
		cmd = strings.Join(rest, " ")
	}

	d := policy.Evaluate(cmd)
	if *format == "json" {
		if d.Allow {
			fmt.Fprintln(stdout, `{"decision":"allow"}`)
		} else {
			_ = json.NewEncoder(stdout).Encode(map[string]string{
				"decision": "deny",
				"rule":     d.Rule,
				"reason":   d.Reason,
			})
		}
	} else {
		if d.Allow {
			fmt.Fprintln(stdout, "allow")
		} else {
			fmt.Fprintf(stdout, "deny [%s]: %s\n", d.Rule, d.Reason)
		}
	}
	if d.Allow {
		return 0
	}
	return 1
}

func runInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	all := fs.Bool("all", false, "install for all 5 harnesses")
	claude := fs.Bool("claude", false, "install for Claude Code")
	codex := fs.Bool("codex", false, "install for Codex")
	ag := fs.Bool("antigravity", false, "install for Antigravity")
	oc := fs.Bool("opencode", false, "install for OpenCode")
	pi := fs.Bool("pi", false, "install for Pi")
	bin := fs.String("bin", "", "path to fleet-guard binary (defaults to current executable)")
	home := fs.String("home", "", "home directory (defaults to os.UserHomeDir)")
	replaceDCG := fs.Bool("replace-dcg", false, "remove old dcg entries and plugin files")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	targetHome := *home
	if targetHome == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(stderr, "fleet-guard install: %v\n", err)
			return 1
		}
		targetHome = h
	}
	binPath := *bin
	if binPath == "" {
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(stderr, "fleet-guard install: %v\n", err)
			return 1
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		binPath = exe
	}

	var targets []hooks.Harness
	if *all {
		targets = hooks.AllHarnesses
	} else {
		if *claude {
			targets = append(targets, hooks.Claude)
		}
		if *codex {
			targets = append(targets, hooks.Codex)
		}
		if *ag {
			targets = append(targets, hooks.Antigravity)
		}
		if *oc {
			targets = append(targets, hooks.OpenCode)
		}
		if *pi {
			targets = append(targets, hooks.Pi)
		}
		if len(targets) == 0 {
			targets = hooks.AllHarnesses
		}
	}

	results, err := hooks.Install(hooks.InstallOptions{
		Home:       targetHome,
		BinPath:    binPath,
		Harnesses:  targets,
		ReplaceDCG: *replaceDCG,
	})
	for _, r := range results {
		status := "ok"
		if r.Changed {
			status = "updated"
		}
		fmt.Fprintf(stdout, "%-12s %s  %s\n", r.Harness, status, r.Path)
		for _, rem := range r.Removed {
			fmt.Fprintf(stdout, "%-12s removed  %s\n", r.Harness, rem)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "fleet-guard install: %v\n", err)
		return 1
	}
	return 0
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	home := fs.String("home", "", "home directory (defaults to os.UserHomeDir)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	targetHome := *home
	if targetHome == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(stderr, "fleet-guard doctor: %v\n", err)
			return 1
		}
		targetHome = h
	}

	rep := hooks.Doctor(targetHome)
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		for _, h := range rep.Harnesses {
			if h.Status == "ok" {
				fmt.Fprintf(stdout, "%-12s ok     %s\n", h.Harness, h.Configured)
			} else {
				fmt.Fprintf(stdout, "%-12s error  %s (%s)\n", h.Harness, h.Detail, h.Path)
			}
		}
	}
	if rep.Ok {
		return 0
	}
	return 1
}
