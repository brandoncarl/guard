package shell

import (
	"path/filepath"
	"slices"
	"strings"
)

const maxSubstDepth = 4

// EnvVar is a shell environment variable assignment attached to a command.
type EnvVar struct {
	Name  string
	Value string
}

// Redirect is a shell output redirection operator and its target token.
type Redirect struct {
	Op     string // ">", ">|", ">>", ">&", "&>", "&>>", etc. (without fd prefix)
	Target string
	Append bool
}

// Command is a single parsed simple command with transparent wrappers stripped.
type Command struct {
	Envs      []EnvVar
	Argv      []string
	Redirects []Redirect
	Heredocs  []string

	// WrappedByManners is set when a "manners run" prefix was stripped from Argv.
	WrappedByManners bool
	// Ticket is the value of the last MANNERS_TICKET set on this command, or "".
	Ticket string
	// InvalidMannersFlag is the first unknown flag given to "manners run". Where its command starts is
	// then unclear, so Argv still starts at "manners".
	InvalidMannersFlag string
	// Partial is set when Envs and Argv leave out something the source had, such as sudo, a redirect or
	// "+=", so joining them again would give a different command.
	Partial bool
}

type pendingHeredoc struct {
	delim     string
	stripTabs bool
	cmdIdx    int
}

// Parse lexes a POSIX shell script into simple commands in O(n) time.
// Heredoc bodies are captured verbatim and never parsed as shell syntax.
// Command substitutions $(...) and `...` (outside single quotes and heredocs)
// are recursively parsed up to a bounded depth and appended to the result.
func Parse(src string) []Command {
	return parse(src, 0)
}

func parse(src string, depth int) []Command {
	var cmds []Command
	var cur Command
	var hasWord bool
	var word strings.Builder
	var wordQuoted bool
	var nameQuoted bool // the word's first quote came before any NAME=, so it is not an assignment
	var hasCmd bool
	var substs []string
	var pending []pendingHeredoc
	groups := parens{src: src}
	expectRedirTarget := ""
	expectRedirAppend := false
	expectHeredocDelim := false
	heredocStripTabs := false

	flushWord := func() {
		if !hasWord {
			return
		}
		tok := word.String()
		word.Reset()
		hasWord = false
		isAssign := !nameQuoted
		wordQuoted, nameQuoted = false, false

		if expectHeredocDelim {
			expectHeredocDelim = false
			if tok != "" {
				hasCmd = true
				pending = append(pending, pendingHeredoc{
					delim:     tok,
					stripTabs: heredocStripTabs,
					cmdIdx:    len(cmds),
				})
			}
			return
		}
		if expectRedirTarget != "" {
			hasCmd = true
			cur.Redirects = append(cur.Redirects, Redirect{
				Op:     expectRedirTarget,
				Target: tok,
				Append: expectRedirAppend,
			})
			expectRedirTarget = ""
			expectRedirAppend = false
			return
		}

		hasCmd = true
		if len(cur.Argv) == 0 && isAssign {
			if name, val, ok := splitEnvAssign(tok); ok {
				cur.Envs = append(cur.Envs, EnvVar{Name: name, Value: val})
				cur.Partial = cur.Partial || tok[len(name)] == '+'
				return
			}
		}
		cur.Argv = append(cur.Argv, tok)
	}

	startQuote := func() {
		if !wordQuoted {
			_, _, ok := splitEnvAssign(word.String())
			nameQuoted = !ok
		}
		hasWord = true
		wordQuoted = true
	}

	flushCmd := func() {
		flushWord()
		expectRedirTarget = ""
		expectRedirAppend = false
		expectHeredocDelim = false
		if hasCmd || len(cur.Argv) > 0 || len(cur.Envs) > 0 || len(cur.Redirects) > 0 || len(cur.Heredocs) > 0 {
			cmds = append(cmds, cur)
			hasCmd = false
		}
		cur = Command{}
	}

	n := len(src)
	i := 0

	// readRedirect reads an output operator that began at start and whose first '>' is at i: >, >>,
	// >&, &>, >| and zsh's >!, or a mix such as >>&.
	readRedirect := func(start int) {
		cur.Partial = true
		i++
		expectRedirAppend = i < n && src[i] == '>'
		if expectRedirAppend {
			i++
		}
		for i < n && (src[i] == '&' || src[i] == '|' || src[i] == '!') {
			i++
		}
		expectRedirTarget = src[start:i]
		if expectRedirTarget == ">&" {
			// ">&-" closes the descriptor and is complete: what follows it is a new word.
			rest := strings.TrimLeft(src[i:], " \t")
			if strings.HasPrefix(rest, "-") {
				i = n - len(rest) + 1
				expectRedirTarget = ""
			}
		}
	}

	for i < n {
		c := src[i]

		// Inside single quotes
		if c == '\'' {
			startQuote()
			i++
			for i < n && src[i] != '\'' {
				word.WriteByte(src[i])
				i++
			}
			if i < n {
				i++ // closing quote
			}
			continue
		}

		// Inside double quotes
		if c == '"' {
			startQuote()
			i++
			for i < n && src[i] != '"' {
				ch := src[i]
				if ch == '\\' && i+1 < n {
					next := src[i+1]
					switch next {
					case '"', '\\', '$', '`':
						word.WriteByte(next)
						i += 2
						continue
					case '\n':
						i += 2
						continue
					}
				}
				if ch == '$' && i+1 < n && src[i+1] == '(' && depth < maxSubstDepth {
					inner, end := groups.scanDollarParen(i)
					if end > i {
						substs = append(substs, inner)
						word.WriteString(src[i:end])
						i = end
						continue
					}
				}
				if ch == '`' && depth < maxSubstDepth {
					inner, end := scanBacktick(src, i)
					if end > i {
						substs = append(substs, inner)
						word.WriteString(src[i:end])
						i = end
						continue
					}
				}
				word.WriteByte(ch)
				i++
			}
			if i < n {
				i++ // closing quote
			}
			continue
		}

		// Backslash escape
		if c == '\\' {
			if i+1 < n {
				if src[i+1] == '\n' {
					i += 2
					continue
				}
				startQuote()
				word.WriteByte(src[i+1])
				i += 2
				continue
			}
			i++
			continue
		}

		// Whitespace (space, tab, CR)
		if c == ' ' || c == '\t' || c == '\r' {
			flushWord()
			i++
			continue
		}

		// Newline (ends command AND triggers any queued heredocs)
		if c == '\n' {
			flushCmd()
			i++
			if len(pending) > 0 {
				for _, hd := range pending {
					body, nextIdx := readHeredoc(src, i, hd.delim, hd.stripTabs)
					i = nextIdx
					if hd.cmdIdx >= 0 && hd.cmdIdx < len(cmds) {
						cmds[hd.cmdIdx].Heredocs = append(cmds[hd.cmdIdx].Heredocs, body)
					}
				}
				pending = pending[:0]
			}
			continue
		}

		// Comments (only at start of a word)
		if c == '#' && !hasWord {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// Command substitution $(...)
		if c == '$' && i+1 < n && src[i+1] == '(' {
			if depth < maxSubstDepth {
				inner, end := groups.scanDollarParen(i)
				if end > i {
					hasWord = true
					substs = append(substs, inner)
					word.WriteString(src[i:end])
					i = end
					continue
				}
			}
		}

		// Backtick substitution `...`
		if c == '`' {
			if depth < maxSubstDepth {
				inner, end := scanBacktick(src, i)
				if end > i {
					hasWord = true
					substs = append(substs, inner)
					word.WriteString(src[i:end])
					i = end
					continue
				}
			}
		}

		// Redirections & heredocs
		if c == '<' {
			flushWord()
			cur.Partial = true
			if i+2 < n && src[i+1] == '<' && src[i+2] == '<' {
				// Here-string <<< : skip operator; next word is data, not a command.
				i += 3
				expectRedirTarget = "<<<"
				expectRedirAppend = false
				continue
			}
			if i+1 < n && src[i+1] == '<' {
				i += 2
				strip := false
				if i < n && src[i] == '-' {
					strip = true
					i++
				}
				expectHeredocDelim = true
				heredocStripTabs = strip
				continue
			}
			// Input redirection (<, <&, <>)
			if i+1 < n && (src[i+1] == '&' || src[i+1] == '>') {
				i += 2
				expectRedirTarget = "<"
				expectRedirAppend = false
				continue
			}
			i++
			expectRedirTarget = "<"
			expectRedirAppend = false
			continue
		}

		if c == '>' {
			// Check if current word is pure digits (fd prefix like 1>, 2>, 2>&1)
			if hasWord && !wordQuoted && isAllDigits(word.String()) {
				word.Reset()
				hasWord = false
			} else {
				flushWord()
			}
			readRedirect(i)
			continue
		}

		// &>, &>>, &&, &
		if c == '&' {
			flushWord()
			if i+1 < n && src[i+1] == '>' {
				i++
				readRedirect(i - 1)
				continue
			}
			flushCmd()
			if i+1 < n && src[i+1] == '&' {
				i += 2
				continue
			}
			i++
			continue
		}

		// Command separators: ; | || |& ( ) { }
		if c == ';' || c == '|' || c == '(' || c == ')' {
			flushWord()
			if c == '(' && len(cur.Argv) > 0 {
				cur.Partial = true // the "(" of $((1+1)) or @(a|b) cuts a command in two
			}
			flushCmd()
			cur.Partial = c == ')'
			if c == '|' && i+1 < n && (src[i+1] == '|' || src[i+1] == '&') {
				i += 2
				continue
			}
			i++
			continue
		}
		if (c == '{' || c == '}') && !hasWord && len(cur.Argv) == 0 {
			next := byte(' ')
			if i+1 < n {
				next = src[i+1]
			}
			if next == ' ' || next == '\t' || next == '\n' || next == ';' {
				flushCmd()
				i++
				continue
			}
		}

		// Ordinary character
		if c == '$' && i+1 < n && (src[i+1] == '\'' || src[i+1] == '"') {
			cur.Partial = true // $'\n' is not the same word as '$\n'
		}
		hasWord = true
		word.WriteByte(c)
		i++
	}
	flushCmd()

	// Filter out input redirects and fd copies such as 2>&1 so callers only see files written to.
	for idx := range cmds {
		cmds[idx] = normalizeCommand(cmds[idx])
	}

	// Recursively parse command substitutions collected outside heredocs/single quotes.
	for _, s := range substs {
		cmds = append(cmds, parse(s, depth+1)...)
	}

	return cmds
}

func normalizeCommand(cmd Command) Command {
	cmd = stripWrappers(cmd)
	if len(cmd.Argv) > 0 && cmd.Argv[0] != "export" { // export sets it for later commands, not this one
		for _, e := range cmd.Envs {
			if e.Name == "MANNERS_TICKET" {
				cmd.Ticket = e.Value
			}
		}
	}
	return cmd
}

func stripWrappers(cmd Command) Command {
	cmd.Redirects = slices.DeleteFunc(cmd.Redirects, func(r Redirect) bool {
		return r.Op == "<" || r.Op == "<<<" || (r.Op == ">&" && isFD(r.Target))
	})

	// Strip transparent wrapper prefixes (command, builtin, nohup, time, timeout, nice, exec, sudo, env,
	// manners run) and the keywords that a command can follow.
	for len(cmd.Argv) > 0 {
		args := cmd.Argv[1:]
		switch filepath.Base(cmd.Argv[0]) {
		case "if", "then", "elif", "else", "while", "until", "do", "!":
			args = cmd.takeVars(args, "")
		case "builtin", "nohup":
			args = args[SkipFlags(args, ""):]
		case "time":
			args = args[SkipFlags(args, "fo", "--format", "--output"):]
		case "timeout", "gtimeout":
			args = args[SkipFlags(args, "ks", "--kill-after", "--signal"):]
			args = args[min(1, len(args)):] // the duration
		case "nice":
			args = args[SkipFlags(args, "n", "--adjustment"):]
		case "exec":
			args = args[SkipFlags(args, "a"):]
		case "command":
			flags := args[:SkipFlags(args, "")]
			if slices.ContainsFunc(flags, func(f string) bool { return strings.ContainsAny(f, "vV") }) {
				return cmd // command -v only looks the name up
			}
			args = args[len(flags):]
		case "sudo":
			args = cmd.takeVars(args, "aCcDghpRrTtUu", "--auth-type", "--chdir", "--chroot", "--close-from",
				"--command-timeout", "--group", "--host", "--login-class", "--other-user", "--prompt", "--role",
				"--type", "--user")
		case "env":
			args = cmd.takeVars(args, "aCPSu", "--argv0", "--chdir", "--split-string", "--unset")
		case "manners":
			if len(args) == 0 || args[0] != "run" {
				return cmd // only "run" takes a command
			}
			n, unknown := skipMannersFlags(args[1:])
			if unknown != "" {
				cmd.InvalidMannersFlag = unknown
				return cmd
			}
			cmd.WrappedByManners = true
			args = args[1+n:]
		case "export":
			for _, a := range args {
				if name, val, ok := splitEnvAssign(a); ok {
					cmd.Envs = append(cmd.Envs, EnvVar{Name: name, Value: val})
				}
			}
			return cmd
		default:
			return cmd
		}
		cmd.Argv = args
		cmd.Partial = true
	}
	return cmd
}

// StripWrappers returns the command that argv runs once wrappers such as env and manners run are
// stripped. It leaves argv itself unchanged.
func StripWrappers(argv []string) Command {
	return normalizeCommand(Command{Argv: slices.Clone(argv)}) // takeVars can write into its words
}

// takeVars strips the flags and NAME=value words that sudo and env accept before a command. It adds
// the variables to cmd.Envs, and splits the string given to env -S into words.
func (cmd *Command) takeVars(args []string, short string, long ...string) []string {
	for len(args) > 0 {
		if name, val, ok := splitEnvAssign(args[0]); ok {
			cmd.Envs = append(cmd.Envs, EnvVar{Name: name, Value: val})
			args = args[1:]
			continue
		}
		if args[0] == "-" || args[0] == "--" { // "env -" means "env -i"
			args = args[1:]
			continue
		}
		if args[0] == "" || args[0][0] != '-' {
			break
		}
		name, value, n := readFlag(args, short, long)
		if name != "-S" && name != "--split-string" {
			args = args[n:]
			continue
		}
		words := splitWords(value)
		if len(words) > n {
			args = append(words, args[n:]...)
			continue
		}
		args = args[n-len(words):] // the words fit where the flag was
		copy(args, words)
	}
	return args
}

// skipMannersFlags returns how many of args, the words after "manners run", come before the wrapped
// command. Unlike SkipFlags it stops at a flag it does not know and returns that flag.
func skipMannersFlags(args []string) (n int, unknown string) {
	for n < len(args) && strings.HasPrefix(args[n], "-") {
		switch {
		case args[n] == "--":
			return n + 1, ""
		case args[n] == "--label":
			n = min(n+2, len(args)) // the value may be missing
		case args[n] == "--no-nice", strings.HasPrefix(args[n], "--label="):
			n++
		default:
			return n, args[n]
		}
	}
	return n, ""
}

// SkipFlags returns how many of args come before the first operand: flags, their values and "--".
// short holds the one-letter flags that take a value, long the word ones.
func SkipFlags(args []string, short string, long ...string) int {
	i := 0
	for i < len(args) && len(args[i]) > 1 && args[i][0] == '-' {
		if args[i] == "--" {
			return i + 1
		}
		_, _, n := readFlag(args[i:], short, long)
		i += n
	}
	return i
}

// readFlag reads the flag at args[0] and returns how many of args it takes up. For a flag that takes
// a value it also returns the flag's name, and the value if there is one.
func readFlag(args []string, short string, long []string) (name, value string, n int) {
	name, value, joined := strings.Cut(args[0], "=")
	if strings.HasPrefix(name, "--") {
		if joined || !slices.Contains(long, name) {
			return name, value, 1
		}
	} else {
		// One-letter flags can share a word: in -nuroot, u takes "root".
		at := strings.IndexAny(args[0], short)
		if at < 0 {
			return "", "", 1
		}
		name, value = "-"+args[0][at:at+1], args[0][at+1:]
		if value != "" {
			return name, value, 1
		}
	}
	if len(args) == 1 {
		return name, "", 1
	}
	return name, args[1], 2
}

// splitWords splits s on white space as env -S does, honoring quotes and backslashes.
func splitWords(s string) []string {
	var words []string
	var word strings.Builder
	inWord := false
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i++
			word.WriteByte(s[i])
			inWord = true
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
			inWord = true
		case quote == 0 && strings.IndexByte(" \t\n\v\f\r", c) >= 0:
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words
}

func readHeredoc(src string, start int, delim string, stripTabs bool) (string, int) {
	var body strings.Builder
	n := len(src)
	i := start
	for i < n {
		lineEnd := strings.IndexByte(src[i:], '\n')
		var line string
		var next int
		if lineEnd < 0 {
			line = src[i:]
			next = n
		} else {
			line = src[i : i+lineEnd]
			next = i + lineEnd + 1
		}
		cmp := strings.TrimSuffix(line, "\r")
		if stripTabs {
			cmp = strings.TrimLeft(cmp, "\t")
		}
		if cmp == delim {
			return body.String(), next
		}
		body.WriteString(line)
		if lineEnd >= 0 {
			body.WriteByte('\n')
		}
		i = next
	}
	return body.String(), n
}

// parens finds where each "(" closes. It remembers every group it passes, so a script full of
// unclosed "$(" is still read in linear time.
type parens struct {
	src    string
	closed map[int]int // index of "(" to index of its ")", or -1 if it never closes
}

func (p *parens) scanDollarParen(start int) (string, int) {
	// Skip arithmetic expansion $(( ... ))
	if start+2 < len(p.src) && p.src[start+2] == '(' {
		return "", start
	}
	end := p.find(start + 1)
	if end < 0 {
		return "", start
	}
	return p.src[start+2 : end], end + 1
}

// find returns the index of the ")" that closes the "(" at open, or -1.
func (p *parens) find(open int) int {
	if end, ok := p.closed[open]; ok {
		return end
	}
	if p.closed == nil {
		p.closed = map[int]int{}
	}
	src, n := p.src, len(p.src)
	stack := []int{open}
	i := open + 1
scan:
	for i < n {
		switch src[i] {
		case '\'':
			i++
			for i < n && src[i] != '\'' {
				i++
			}
		case '"':
			i++
			for i < n && src[i] != '"' {
				if src[i] == '\\' {
					i++
				}
				i++
			}
		case '\\':
			i++
		case '(':
			end, known := p.closed[i]
			if known && end < 0 {
				break scan // it never closes, so nothing around it does
			}
			if known {
				i = end
			} else {
				stack = append(stack, i)
			}
		case ')':
			last := len(stack) - 1
			p.closed[stack[last]] = i
			stack = stack[:last]
			if last == 0 {
				return i
			}
		}
		i++
	}
	for _, at := range stack {
		p.closed[at] = -1
	}
	return -1
}

func scanBacktick(src string, start int) (string, int) {
	n := len(src)
	var inner strings.Builder
	i := start + 1
	for i < n {
		ch := src[i]
		if ch == '\\' && i+1 < n {
			next := src[i+1]
			if next == '`' || next == '\\' || next == '$' {
				inner.WriteByte(next)
				i += 2
				continue
			}
		}
		if ch == '`' {
			return inner.String(), i + 1
		}
		inner.WriteByte(ch)
		i++
	}
	return "", start
}

// splitEnvAssign splits NAME=value or NAME+=value.
func splitEnvAssign(tok string) (string, string, bool) {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return "", "", false
	}
	name := strings.TrimSuffix(tok[:eq], "+")
	if name == "" {
		return "", "", false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return "", "", false
		}
		if !isLetter && !isDigit {
			return "", "", false
		}
	}
	return name, tok[eq+1:], true
}

// isFD reports whether the target of >& is a file descriptor to copy (2) or move (2-).
func isFD(target string) bool {
	return isAllDigits(strings.TrimSuffix(target, "-"))
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
