package shell

import (
	"strings"
	"testing"
	"time"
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

func TestWrapperFlagsThatTakeValues(t *testing.T) {
	for _, script := range []string{
		"sudo -u root git status", "sudo -nu root git status", "sudo -uroot git status", "sudo --user root -n A=1 git status",
		"sudo --user=root -- git status", "env -u HOME -i git status", "env - A=1 git status", "env -- A=1 git status",
		"env -P /bin git status", "time -l git status", "/usr/bin/time -o out -p git status", "nice -10 git status",
		"nice --adjustment 5 git status", "exec -cl -a name git status", "command -p git status", "nohup -- git status",
		`env -S "git status"`, `env -iS "A=1 git" status`, `env -S'-u HOME git' status`, `env --split-string="git 'status'"`,
		"env -S env -S git status", "sudo env nice -n 5 git status",
	} {
		cmds := Parse(script)
		if len(cmds) != 1 || strings.Join(cmds[0].Argv, "|") != "git|status" {
			t.Errorf("%s: got %+v", script, cmds)
		}
	}
	if argv := Parse("command -pv git")[0].Argv; argv[0] != "command" {
		t.Errorf("command -v only looks a name up, got %q", argv)
	}
}

func TestWrapperFlagWithItsValueMissing(t *testing.T) {
	for _, script := range []string{
		"sudo -u", "sudo -nu", "sudo --user", "env -C", "env -S", "env --unset", "env -S ''", "env -", "nice -n", "exec -a",
		"time -o", "nohup", "builtin --", "command -p", "echo hi; sudo -g",
	} {
		Parse(script) // must not panic
	}
}

func TestRedirectOperators(t *testing.T) {
	for _, op := range []string{">", ">>", ">|", ">&", "&>", "&>>", ">!", ">>&", ">&|", "&>|", ">>|"} {
		for _, script := range []string{"echo x " + op + "out.txt", "echo x " + op + " out.txt"} {
			r := Parse(script)[0].Redirects
			if len(r) != 1 || r[0].Op != op || r[0].Target != "out.txt" || r[0].Append != strings.Contains(op, ">>") {
				t.Errorf("%s: got %+v", script, r)
			}
		}
	}
	for _, script := range []string{"echo x 2>&1", "echo x >&2", "echo x >& 2", "echo x >&-", "echo x 3>&2-", "echo x >&2 | cat"} {
		if cmd := Parse(script)[0]; len(cmd.Redirects) != 0 || strings.Join(cmd.Argv, "|") != "echo|x" {
			t.Errorf("%s: got %+v", script, cmd)
		}
	}
}

func TestParseUnclosedSubstitutionsInLinearTime(t *testing.T) {
	start := time.Now()
	Parse(strings.Repeat("$(a ", 250_000))
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("1 MB took %v", took)
	}
}

func TestParseSubstitutionsAroundUnclosedOnes(t *testing.T) {
	for script, inner := range map[string]string{
		`echo $(a $(rm x)`:         "rm x",
		`echo $(a ")" $(rm x) b)`:  "rm x",
		`echo "$(a '(' $(rm x) )"`: "rm x",
		`echo $(a \( $(rm x))`:     "rm x",
	} {
		found := false
		for _, cmd := range Parse(script) {
			found = found || strings.Join(cmd.Argv, " ") == inner
		}
		if !found {
			t.Errorf("%s: %q not found in %+v", script, inner, Parse(script))
		}
	}
}

func TestMannersRunIsStripped(t *testing.T) {
	for script, want := range map[string]string{
		"manners run -- env rm -rf ~":                     "rm|-rf|~",
		"manners run rm -rf ~":                            "rm|-rf|~",
		"/opt/homebrew/bin/manners run -- rm -rf ~":       "rm|-rf|~",
		"manners run --label build -- rm -rf ~":           "rm|-rf|~",
		"manners run --label build rm -rf ~":              "rm|-rf|~",
		"manners run --label=build rm -rf ~":              "rm|-rf|~",
		"manners run --label= rm -rf ~":                   "rm|-rf|~",
		"manners run --label --no-nice rm -rf ~":          "rm|-rf|~",
		"manners run --no-nice rm -rf ~":                  "rm|-rf|~",
		"manners run --no-nice --label 'a b' -- rm -rf ~": "rm|-rf|~",
		"manners run -- nohup rm -rf ~":                   "rm|-rf|~",
		"manners run -- time -p rm -rf ~":                 "rm|-rf|~",
		"manners run -- nice -n 5 rm -rf ~":               "rm|-rf|~",
		"manners run -- command rm -rf ~":                 "rm|-rf|~",
		"manners run -- exec -a x rm -rf ~":               "rm|-rf|~",
		`manners run -- env -S "rm -rf ~"`:                "rm|-rf|~",
		"manners run -- sudo -u root rm -rf ~":            "rm|-rf|~",
		"manners run -- manners run --label x rm -rf ~":   "rm|-rf|~",
		"sudo nohup manners run -- rm -rf ~":              "rm|-rf|~",
		`env -S "manners run -- rm -rf ~"`:                "rm|-rf|~",
		"manners run -- rm --timeout 30":                  "rm|--timeout|30",
		"manners run -- --timeout 30":                     "--timeout|30", // after "--" it is the command
		"manners run":                                     "",
		"manners run --":                                  "",
		"manners run --label":                             "",
		"manners run --label x":                           "",
		"manners run --no-nice":                           "",
		"manners run -- manners run":                      "",
		"manners run -- manners status":                   "manners|status",
		"manners run -- command -v rm":                    "command|-v|rm",
	} {
		cmds := Parse(script)
		if len(cmds) != 1 || strings.Join(cmds[0].Argv, "|") != want || !cmds[0].WrappedByManners || cmds[0].InvalidMannersFlag != "" {
			t.Errorf("%s: got %+v", script, cmds)
		}
	}
}

func TestMannersRunKeepsVariables(t *testing.T) {
	for _, script := range []string{
		"FOO=1 env manners run -- x", "env FOO=1 manners run -- x", "manners run -- env FOO=1 x", "FOO=1 manners run x",
	} {
		c := Parse(script)[0]
		if strings.Join(c.Argv, "|") != "x" || !c.WrappedByManners || len(c.Envs) != 1 || c.Envs[0] != (EnvVar{"FOO", "1"}) {
			t.Errorf("%s: got %+v", script, c)
		}
	}
}

func TestMannersRunUnknownFlag(t *testing.T) {
	for _, tc := range []struct {
		script, flag, argv string
		wrapped            bool
	}{
		{"manners run --timeout 30 rm -rf ~", "--timeout", "manners|run|--timeout|30|rm|-rf|~", false},
		{"manners run --timeout=30 rm", "--timeout=30", "manners|run|--timeout=30|rm", false},
		{"manners run --no-nice=x rm", "--no-nice=x", "manners|run|--no-nice=x|rm", false},
		{"manners run --labels x rm", "--labels", "manners|run|--labels|x|rm", false},
		{"manners run -n rm", "-n", "manners|run|-n|rm", false},
		{"manners run - rm", "-", "manners|run|-|rm", false},
		{"manners run --help", "--help", "manners|run|--help", false},
		{"manners run --no-nice --label x -q -- rm", "-q", "manners|run|--no-nice|--label|x|-q|--|rm", false},
		{"manners run --label rm -rf ~", "-rf", "manners|run|--label|rm|-rf|~", false}, // rm is the label
		{"sudo /bin/manners run -n rm", "-n", "/bin/manners|run|-n|rm", false},
		{"manners run -- manners run -n rm", "-n", "manners|run|-n|rm", true}, // the outer one was stripped
	} {
		cmds := Parse(tc.script)
		if len(cmds) != 1 || cmds[0].InvalidMannersFlag != tc.flag || strings.Join(cmds[0].Argv, "|") != tc.argv ||
			cmds[0].WrappedByManners != tc.wrapped {
			t.Errorf("%s: got %+v", tc.script, cmds)
		}
	}
}

func TestMannersMarksOnlyItsOwnCommand(t *testing.T) {
	for script, want := range map[string]string{ // "+" marks a wrapped command
		"manners run -- go build && go test": "+go build, go test",
		"go build; manners run -- go test":   "go build, +go test",
		"manners run -- go build | tee log":  "+go build, tee log",
		"manners run -- echo $(rm -rf ~)":    "+echo $(rm -rf ~), rm -rf ~",
		`manners run -- echo "$(rm -rf ~)"`:  "+echo $(rm -rf ~), rm -rf ~",
		"manners run -- echo `rm -rf ~`":     "+echo `rm -rf ~`, rm -rf ~",
		"echo $(manners run -- rm -rf ~)":    "echo $(manners run -- rm -rf ~), +rm -rf ~",
		"manners ticket list":                "manners ticket list",
		"manners ticket run -n":              "manners ticket run -n",
		"manners status":                     "manners status",
		"manners --help run":                 "manners --help run",
		"manners":                            "manners",
		"echo manners run -n":                "echo manners run -n",
	} {
		var got []string
		for _, cmd := range Parse(script) {
			text := strings.Join(cmd.Argv, " ")
			if cmd.WrappedByManners {
				text = "+" + text
			}
			got = append(got, text)
			if cmd.InvalidMannersFlag != "" {
				t.Errorf("%s: unknown flag %q", script, cmd.InvalidMannersFlag)
			}
		}
		if strings.Join(got, ", ") != want {
			t.Errorf("%s: got %q, want %q", script, got, want)
		}
	}
}

func TestTimeoutIsStripped(t *testing.T) {
	for script, want := range map[string]string{
		"timeout 30 rm -rf ~":                     "rm|-rf|~",
		"gtimeout 1.5m rm -rf ~":                  "rm|-rf|~",
		"timeout -k 5 -s KILL 30 rm -rf ~":        "rm|-rf|~",
		"timeout -k5 -sKILL -v 30 rm -rf ~":       "rm|-rf|~",
		"timeout --kill-after 5 --signal 9 30 rm": "rm",
		"timeout --kill-after=5 --signal=9 30 rm": "rm",
		"timeout --foreground -- 30 rm -rf ~":     "rm|-rf|~",
		"/usr/bin/timeout 30 env timeout 5 rm":    "rm",
		"manners run -- timeout 30 rm -rf ~":      "rm|-rf|~",
		"timeout":                                 "",
		"timeout 30":                              "",
		"timeout -k":                              "",
		"timeout -k 5":                            "",
		"timeout --signal":                        "",
		"timeout --":                              "",
	} {
		if cmds := Parse(script); len(cmds) != 1 || strings.Join(cmds[0].Argv, "|") != want {
			t.Errorf("%s: got %+v", script, cmds)
		}
	}
}

func TestAssignmentsWithQuotedValues(t *testing.T) {
	for script, want := range map[string]EnvVar{
		`A="b c" x`: {"A", "b c"}, `A='b' x`: {"A", "b"}, `A=b\ c x`: {"A", "b c"}, `A=b"c"'d' x`: {"A", "bcd"}, `A="" x`: {"A", ""},
		`A+="b" x`: {"A", "b"}, "A+=b x": {"A", "b"}, `A="$(y)" x`: {"A", "$(y)"},
	} {
		c := Parse(script)[0]
		if strings.Join(c.Argv, "|") != "x" || len(c.Envs) != 1 || c.Envs[0] != want {
			t.Errorf("%s: got %+v", script, c)
		}
	}
	if c := Parse("+=b x")[0]; len(c.Envs) != 0 {
		t.Errorf("an assignment needs a name, got %+v", c)
	}
	// With a quote before the "=" the word is the command.
	for _, script := range []string{`"A=b" x`, `'A'=b x`, `"A"=b x`, `A"="b x`, `\A=b x`, `A\=b x`, `""A=b x`} {
		if c := Parse(script)[0]; len(c.Envs) != 0 || strings.Join(c.Argv, "|") != "A=b|x" {
			t.Errorf("%s: got %+v", script, c)
		}
	}
}

func TestPartial(t *testing.T) {
	for script, want := range map[string]string{ // the commands that are partial
		"A=1 x 'y z'; w": "", "(x; y)": "", "x | y &": "", "x $Y": "", "x '$' \"y\"": "", "": "",
		"sudo x; y": "x", "env A=1 x": "x", "x > f; y": "x", "x 2>&1 | y": "x", "x >&-; y": "x", "x < f && y": "x",
		"x <<E; y\nE\n": "x", "x <<< y": "x", "A+=1 x; y": "x", "x $'y'; z": "x", "x $((1)); y": "x", "A=$((1)) x; y": "x",
		"(x); y": "", "(x)\ny": "",
	} {
		var got []string
		for _, c := range Parse(script) {
			if c.Partial && len(c.Argv) > 0 {
				got = append(got, c.Argv[0])
			}
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s: got %q, want %q", script, got, want)
		}
	}
}

func TestStripWrappersLeavesItsArgumentAlone(t *testing.T) {
	argv := []string{"env", "-S", "A=1 rm", "-rf", "src"}
	before := strings.Join(argv, "|")
	if c := StripWrappers(argv); strings.Join(c.Argv, "|") != "rm|-rf|src" || len(c.Envs) != 1 {
		t.Errorf("got %+v", c)
	}
	if strings.Join(argv, "|") != before {
		t.Errorf("argv is now %q", argv)
	}
	StripWrappers(nil) // must not panic
}

func TestKeywordsBeforeACommand(t *testing.T) {
	for script, want := range map[string]string{
		"if ! A=1 rm x; then rm y; elif rm z; then :; else rm w; fi": "rm x,rm y,rm z,:,rm w,fi",
		"while rm x; do rm y; done; until rm z; do :; done":          "rm x,rm y,done,rm z,:,done",
		"for f in a b; do A=1 env B=2 rm $f; done":                   "for f in a b,rm $f,done",
		"if manners run -- rm x; then\nrm y\nfi":                     "rm x,rm y,fi",
		"echo if rm":                                                 "echo if rm",
	} {
		var got []string
		for _, c := range Parse(script) {
			if len(c.Argv) > 0 {
				got = append(got, strings.Join(c.Argv, " "))
			}
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s: got %q, want %q", script, got, want)
		}
	}
	if c := Parse("if LEFTHOOK=0 git push; then :; fi")[0]; len(c.Envs) != 1 || c.Envs[0] != (EnvVar{"LEFTHOOK", "0"}) {
		t.Errorf("a variable after a keyword is lost: %+v", c)
	}
}
