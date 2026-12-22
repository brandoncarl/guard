package shell

import (
	"strings"
	"testing"
)

func TestParseBasicAndWrappers(t *testing.T) {
	cmds := Parse(`sudo env LEFTHOOK=0 git -C "/tmp/my repo" push --force`)
	if len(cmds) != 1 {
		t.Fatalf("expected 1 cmd, got %d: %+v", len(cmds), cmds)
	}
	c := cmds[0]
	if len(c.Envs) != 1 || c.Envs[0].Name != "LEFTHOOK" || c.Envs[0].Value != "0" {
		t.Fatalf("unexpected envs: %+v", c.Envs)
	}
	if len(c.Argv) != 5 || c.Argv[0] != "git" || c.Argv[2] != "/tmp/my repo" {
		t.Fatalf("unexpected argv: %+v", c.Argv)
	}
}

func TestParseHeredocSkipsShellSyntax(t *testing.T) {
	script := strings.Join([]string{
		"cat > /private/tmp/ticket.md <<'EOF'",
		"## Goal",
		"- Update (`src/apps/cli/join.go`) and table:",
		"| <name>: `foo` |",
		"rm -rf /",
		"EOF",
		`fleet task save --title "Test" --description "$(cat /private/tmp/ticket.md)"`,
	}, "\n")
	cmds := Parse(script)
	// Expect: cat, fleet task save, and inner $(cat ...)
	if len(cmds) != 3 {
		t.Fatalf("expected 3 cmds, got %d: %+v", len(cmds), cmds)
	}
	if cmds[0].Argv[0] != "cat" {
		t.Fatalf("expected cat first, got %+v", cmds[0])
	}
	if len(cmds[0].Heredocs) != 1 || !strings.Contains(cmds[0].Heredocs[0], "rm -rf /") {
		t.Fatalf("expected heredoc body captured, got %+v", cmds[0].Heredocs)
	}
	if len(cmds[0].Redirects) != 1 || cmds[0].Redirects[0].Target != "/private/tmp/ticket.md" {
		t.Fatalf("expected redirect captured, got %+v", cmds[0].Redirects)
	}
	if cmds[1].Argv[0] != "fleet" {
		t.Fatalf("expected fleet second, got %+v", cmds[1])
	}
	if cmds[2].Argv[0] != "cat" {
		t.Fatalf("expected inner subst cat third, got %+v", cmds[2])
	}
}

func TestParseHeredocStripTabsAndHereString(t *testing.T) {
	script := "cat <<-EOF\n\thello\n\tEOF\ncat <<< 'rm -rf /'\n"
	cmds := Parse(script)
	if len(cmds) != 2 {
		t.Fatalf("expected 2 cmds, got %d: %+v", len(cmds), cmds)
	}
	if cmds[0].Heredocs[0] != "\thello\n" {
		t.Fatalf("unexpected <<- body: %q", cmds[0].Heredocs[0])
	}
	if len(cmds[1].Redirects) != 0 {
		t.Fatalf("expected here-string ignored in Redirects, got %+v", cmds[1].Redirects)
	}
}

func TestParseRedirectsIgnoreFDDups(t *testing.T) {
	cmds := Parse(`cmd 2>&1 > out.txt >> log.txt`)
	if len(cmds) != 1 {
		t.Fatalf("expected 1 cmd, got %d", len(cmds))
	}
	if len(cmds[0].Redirects) != 2 {
		t.Fatalf("expected 2 redirects, got %+v", cmds[0].Redirects)
	}
	if cmds[0].Redirects[0].Op != ">" || cmds[0].Redirects[0].Append {
		t.Fatalf("expected truncate redirect, got %+v", cmds[0].Redirects[0])
	}
	if cmds[0].Redirects[1].Op != ">>" || !cmds[0].Redirects[1].Append {
		t.Fatalf("expected append redirect, got %+v", cmds[0].Redirects[1])
	}
}

func TestParseCommandSubstitutions(t *testing.T) {
	cmds := Parse(`echo "$(rm -rf /)" && echo '$(rm -rf /)'`)
	foundRM := 0
	for _, c := range cmds {
		if len(c.Argv) > 0 && c.Argv[0] == "rm" {
			foundRM++
		}
	}
	if foundRM != 1 {
		t.Fatalf("expected exactly 1 rm command from double-quoted subst, got %d: %+v", foundRM, cmds)
	}
}

func TestParseLargeHeredoc(t *testing.T) {
	var b strings.Builder
	b.WriteString("python3 - <<'EOF'\n")
	for i := 0; i < 400; i++ {
		b.WriteString("x = {'a': 1, 'b': (2 > 1)} # comment\n")
	}
	b.WriteString("EOF\n")
	cmds := Parse(b.String())
	if len(cmds) != 1 || cmds[0].Argv[0] != "python3" || len(cmds[0].Heredocs) != 1 {
		t.Fatalf("unexpected parse result: len=%d", len(cmds))
	}
}
