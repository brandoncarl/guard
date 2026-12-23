package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallReplaceDCGAndDoctor(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "bin", "fleet-guard")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Seed realistic existing configs with unrelated hooks and old dcg entries.
	writeFixture(t, filepath.Join(home, ".claude", "settings.json"), `{
  "model": "opus",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor",
        "hooks": [{"type": "command", "command": "/old/dcg"}]
      },
      {
        "matcher": "AskUserQuestion",
        "hooks": [{"type": "command", "command": "/old/fleet hook guard", "timeout": 15}]
      }
    ],
    "Stop": [{"hooks": [{"type": "command", "command": "/old/fleet hook stop"}]}]
  }
}`)
	writeFixture(t, filepath.Join(home, ".codex", "hooks.json"), `{
  "hooks": {
    "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/old/dcg"}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "/old/plannotator"}]}]
  }
}`)
	writeFixture(t, filepath.Join(home, ".gemini", "config", "hooks.json"), `{
  "dcg": {"PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": "/old/dcg"}]}]},
  "other": {"PreToolUse": []}
}`)
	writeFixture(t, filepath.Join(home, ".config", "opencode", "plugins", "dcg-guard.js"), "// old")
	writeFixture(t, filepath.Join(home, ".pi", "agent", "extensions", "dcg-guard.ts"), "// old")
	writeFixture(t, filepath.Join(home, ".omp", "agent", "extensions", "dcg-guard.ts"), "// old")

	// First install with ReplaceDCG.
	res, err := Install(InstallOptions{Home: home, BinPath: bin, ReplaceDCG: true})
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if len(res) != 5 {
		t.Fatalf("expected 5 results, got %d", len(res))
	}
	for _, r := range res {
		if !r.Changed {
			t.Fatalf("expected harness %s to report changed on first install", r.Harness)
		}
	}

	// Verify unrelated keys/hooks preserved and dcg removed.
	claudeData, _ := os.ReadFile(claudePath(home))
	if !strings.Contains(string(claudeData), `"model": "opus"`) || !strings.Contains(string(claudeData), "AskUserQuestion") || strings.Contains(string(claudeData), "/old/dcg") {
		t.Fatalf("unexpected claude settings:\n%s", claudeData)
	}
	codexData, _ := os.ReadFile(codexPath(home))
	if !strings.Contains(string(codexData), "plannotator") || strings.Contains(string(codexData), "/old/dcg") {
		t.Fatalf("unexpected codex hooks:\n%s", codexData)
	}
	agData, _ := os.ReadFile(antigravityPath(home))
	var ag map[string]any
	if err := json.Unmarshal(agData, &ag); err != nil {
		t.Fatal(err)
	}
	if _, hasDCG := ag["dcg"]; hasDCG {
		t.Fatalf("expected dcg key removed from antigravity hooks")
	}
	if _, hasOther := ag["other"]; !hasOther {
		t.Fatalf("expected other key preserved in antigravity hooks")
	}
	for _, old := range []string{
		filepath.Join(home, ".config", "opencode", "plugins", "dcg-guard.js"),
		filepath.Join(home, ".pi", "agent", "extensions", "dcg-guard.ts"),
		filepath.Join(home, ".omp", "agent", "extensions", "dcg-guard.ts"),
	} {
		if _, err := os.Stat(old); !os.IsNotExist(err) {
			t.Fatalf("expected old file removed: %s", old)
		}
	}

	// Verify idempotence on second install.
	res2, err := Install(InstallOptions{Home: home, BinPath: bin, ReplaceDCG: true})
	if err != nil {
		t.Fatalf("second install failed: %v", err)
	}
	for _, r := range res2 {
		if r.Changed {
			t.Fatalf("expected idempotent no-op for %s, got changed=true", r.Harness)
		}
	}

	// Verify doctor reports ok across all 5 harnesses.
	rep := Doctor(home)
	if !rep.Ok {
		t.Fatalf("expected doctor ok, got %+v", rep)
	}
}

func TestInstallClaudeWrapDCGPreserved(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "bin", "fleet-guard")
	writeFixture(t, bin, "#!/bin/sh\n")
	_ = os.Chmod(bin, 0o755)
	writeFixture(t, claudePath(home), `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Monitor",
        "hooks": [{"type": "command", "command": "/Users/B/.local/bin/fleet hook confirm --wrap-dcg /old/dcg"}]
      }
    ]
  }
}`)
	if _, err := Install(InstallOptions{Home: home, BinPath: bin, Harnesses: []Harness{Claude}, ReplaceDCG: true}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(claudePath(home))
	want := "--wrap-dcg " + bin
	if !strings.Contains(string(data), want) {
		t.Fatalf("expected wrapped path updated to %q, got:\n%s", want, data)
	}
	st := doctorClaude(home)
	if st.Status != "ok" {
		t.Fatalf("expected doctorClaude ok, got %+v", st)
	}
}

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInstallKeepsSymlinkAndValues(t *testing.T) {
	home := t.TempDir()
	path := claudePath(home)
	target := filepath.Join(home, "dotfiles", "settings.json")
	for _, dir := range []string{filepath.Dir(path), filepath.Dir(target)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(target, []byte(`{"id": 12345678901234567890, "run": "a && b"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(InstallOptions{Home: home, BinPath: "/x/fleet-guard", Harnesses: []Harness{Claude}}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the symlink was replaced: %v %v", info, err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"12345678901234567890", "a && b", "/x/fleet-guard"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("%q is missing from %s", want, data)
		}
	}
}
