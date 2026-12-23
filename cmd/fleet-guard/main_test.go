package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHookModeAllowAndDeny(t *testing.T) {
	// Claude allow (silent)
	var out, errBuf bytes.Buffer
	code := run(nil, strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"rg foo src"}}`), &out, &errBuf)
	if code != 0 || out.Len() != 0 {
		t.Fatalf("expected silent allow, code=%d out=%q", code, out.String())
	}

	// OpenCode/Pi explicit verdict allow
	out.Reset()
	errBuf.Reset()
	code = run(nil, strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"rg foo src"},"explicit_verdict":true}`), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"verdict":"allow"`) || !strings.Contains(out.String(), `"dcg_verdict":"allow"`) {
		t.Fatalf("expected explicit allow verdict, code=%d out=%q", code, out.String())
	}

	// Antigravity CommandLine deny
	out.Reset()
	errBuf.Reset()
	code = run(nil, strings.NewReader(`{"tool_name":"run_command","tool_input":{"CommandLine":"git reset --hard"}}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on hook deny, got %d", code)
	}
	var payload struct {
		HookSpecificOutput struct {
			PermissionDecision       string `json:"permissionDecision"`
			PermissionDecisionReason string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid deny JSON %q: %v", out.String(), err)
	}
	if payload.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("expected deny, got %+v", payload)
	}

	// Non-shell tool allow with explicit verdict
	out.Reset()
	errBuf.Reset()
	code = run(nil, strings.NewReader(`{"tool_name":"Read","tool_input":{"file_path":"foo"},"explicit_verdict":true}`), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"verdict":"allow"`) {
		t.Fatalf("expected non-shell allow, code=%d out=%q", code, out.String())
	}
}

func TestSubcommandTestJSON(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"test", "--format", "json", "rg foo src"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected 0, got %d", code)
	}
	if strings.TrimSpace(out.String()) != `{"decision":"allow"}` {
		t.Fatalf("unexpected allow json: %q", out.String())
	}

	out.Reset()
	if code := run([]string{"test", "--format", "json", "git push --force"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected 1 on deny, got %d", code)
	}
	if !strings.Contains(out.String(), `"decision":"deny"`) || !strings.Contains(out.String(), `"git.push-force"`) {
		t.Fatalf("unexpected deny json: %q", out.String())
	}
}

func TestHookDeniesPayloadsItCannotRead(t *testing.T) {
	deep := strings.Repeat("[", 10_001) + strings.Repeat("]", 10_001)
	for rule, payload := range map[string]string{
		"protocol.nesting": `{"tool_input":{"command":"git stash drop","x":` + deep + `}}`,
		"protocol.size":    `{"tool_input":{"command":"git stash drop #` + strings.Repeat("x", maxStdinBytes) + `"}}`,
	} {
		var out, errBuf bytes.Buffer
		if code := run(nil, strings.NewReader(payload), &out, &errBuf); code != 0 {
			t.Errorf("%s: expected exit 0, got %d", rule, code)
		}
		if !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), rule) {
			t.Errorf("%s: expected a denial, got %q", rule, out.String())
		}
	}
	var out, errBuf bytes.Buffer
	if run(nil, strings.NewReader(`{"tool_input":`), &out, &errBuf); out.Len() != 0 {
		t.Errorf("malformed input must stay allowed, got %q", out.String())
	}
}

func TestInstallReportsWhatChangedBeforeAnError(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "hooks.json"), []byte("{bad"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"install", "--claude", "--codex", "--home", home, "--bin", "/x/fleet-guard"}, strings.NewReader(""), &out, &errBuf)
	if code != 1 || !strings.Contains(out.String(), "claude") || !strings.Contains(errBuf.String(), "invalid JSON") {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
