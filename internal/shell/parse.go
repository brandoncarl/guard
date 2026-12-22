package shell

import (
	"path/filepath"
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
	Op     string // ">", ">|", ">>", "&>", "&>>", etc. (normalized without fd prefix)
	Target string
	Append bool
}

// Command is a single parsed simple command with transparent wrappers stripped.
type Command struct {
	Envs      []EnvVar
	Argv      []string
	Redirects []Redirect
	Heredocs  []string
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
	var hasCmd bool
	var substs []string
	var pending []pendingHeredoc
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
		quoted := wordQuoted
		wordQuoted = false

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
		if len(cur.Argv) == 0 && !quoted {
			if name, val, ok := splitEnvAssign(tok); ok {
				cur.Envs = append(cur.Envs, EnvVar{Name: name, Value: val})
				return
			}
		}
		cur.Argv = append(cur.Argv, tok)
	}

	flushCmd := func() {
		flushWord()
		expectRedirTarget = ""
		expectRedirAppend = false
		expectHeredocDelim = false
		if hasCmd || len(cur.Argv) > 0 || len(cur.Envs) > 0 || len(cur.Redirects) > 0 || len(cur.Heredocs) > 0 {
			cmds = append(cmds, cur)
			cur = Command{}
			hasCmd = false
		}
	}

	n := len(src)
	i := 0
	for i < n {
		c := src[i]

		// Inside single quotes
		if c == '\'' {
			hasWord = true
			wordQuoted = true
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
			hasWord = true
			wordQuoted = true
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
					inner, end := scanDollarParen(src, i)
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
				hasWord = true
				wordQuoted = true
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
				inner, end := scanDollarParen(src, i)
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
			if i+1 < n && src[i+1] == '&' {
				// FD duplication like 2>&1, >&2, >&-: ignore as output truncation.
				i += 2
				// Consume following digits or '-'
				for i < n && (src[i] == '-' || (src[i] >= '0' && src[i] <= '9')) {
					i++
				}
				continue
			}
			if i+1 < n && src[i+1] == '>' {
				i += 2
				expectRedirTarget = ">>"
				expectRedirAppend = true
				continue
			}
			if i+1 < n && src[i+1] == '|' {
				i += 2
				expectRedirTarget = ">|"
				expectRedirAppend = false
				continue
			}
			i++
			expectRedirTarget = ">"
			expectRedirAppend = false
			continue
		}

		// &>, &>>, &&, &
		if c == '&' {
			flushWord()
			if i+1 < n && src[i+1] == '>' {
				if i+2 < n && src[i+2] == '>' {
					i += 3
					expectRedirTarget = "&>>"
					expectRedirAppend = true
					continue
				}
				i += 2
				expectRedirTarget = "&>"
				expectRedirAppend = false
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
			flushCmd()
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
		hasWord = true
		word.WriteByte(c)
		i++
	}
	flushCmd()

	// Filter out input-only redirects ("<" and "<<<") so callers only see output redirects.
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
	if len(cmd.Redirects) > 0 {
		out := cmd.Redirects[:0]
		for _, r := range cmd.Redirects {
			if r.Op == "<" || r.Op == "<<<" {
				continue
			}
			out = append(out, r)
		}
		cmd.Redirects = out
	}

	// Strip transparent wrapper prefixes (command, builtin, nohup, time, nice, exec, sudo, env).
	for len(cmd.Argv) > 0 {
		base := filepath.Base(cmd.Argv[0])
		switch base {
		case "builtin", "nohup":
			cmd.Argv = cmd.Argv[1:]
		case "time":
			idx := 1
			for idx < len(cmd.Argv) && (cmd.Argv[idx] == "-p" || cmd.Argv[idx] == "--") {
				stop := cmd.Argv[idx] == "--"
				idx++
				if stop {
					break
				}
			}
			cmd.Argv = cmd.Argv[idx:]
		case "command":
			idx := 1
			queryOnly := false
			for idx < len(cmd.Argv) {
				a := cmd.Argv[idx]
				if a == "--" {
					idx++
					break
				}
				if a == "-v" || a == "-V" {
					queryOnly = true
					break
				}
				if a == "-p" {
					idx++
					continue
				}
				break
			}
			if queryOnly {
				return cmd
			}
			cmd.Argv = cmd.Argv[idx:]
		case "nice":
			idx := 1
			for idx < len(cmd.Argv) {
				a := cmd.Argv[idx]
				if a == "--" {
					idx++
					break
				}
				if a == "-n" && idx+1 < len(cmd.Argv) {
					idx += 2
					continue
				}
				if strings.HasPrefix(a, "-n") || strings.HasPrefix(a, "--adjustment=") {
					idx++
					continue
				}
				break
			}
			cmd.Argv = cmd.Argv[idx:]
		case "exec":
			idx := 1
			for idx < len(cmd.Argv) {
				a := cmd.Argv[idx]
				if a == "--" {
					idx++
					break
				}
				if a == "-c" || a == "-l" {
					idx++
					continue
				}
				if a == "-a" && idx+1 < len(cmd.Argv) {
					idx += 2
					continue
				}
				break
			}
			cmd.Argv = cmd.Argv[idx:]
		case "sudo":
			idx := 1
			for idx < len(cmd.Argv) {
				a := cmd.Argv[idx]
				if a == "--" {
					idx++
					break
				}
				if name, val, ok := splitEnvAssign(a); ok {
					cmd.Envs = append(cmd.Envs, EnvVar{Name: name, Value: val})
					idx++
					continue
				}
				if strings.HasPrefix(a, "-") && len(a) > 1 {
					switch a {
					case "-u", "-g", "-C", "-D", "-R", "-T", "-p", "-h", "-U", "--user", "--group", "--prompt", "--chdir", "--chroot":
						idx += 2
						continue
					}
					idx++
					continue
				}
				break
			}
			cmd.Argv = cmd.Argv[idx:]
		case "env":
			idx := 1
			for idx < len(cmd.Argv) {
				a := cmd.Argv[idx]
				if a == "--" {
					idx++
					break
				}
				if name, val, ok := splitEnvAssign(a); ok {
					cmd.Envs = append(cmd.Envs, EnvVar{Name: name, Value: val})
					idx++
					continue
				}
				if strings.HasPrefix(a, "-") && len(a) > 1 {
					switch a {
					case "-u", "-C", "-S", "--unset", "--chdir", "--split-string":
						idx += 2
						continue
					}
					idx++
					continue
				}
				break
			}
			cmd.Argv = cmd.Argv[idx:]
		default:
			if base == "export" {
				for _, a := range cmd.Argv[1:] {
					if strings.HasPrefix(a, "-") {
						continue
					}
					if name, val, ok := splitEnvAssign(a); ok {
						cmd.Envs = append(cmd.Envs, EnvVar{Name: name, Value: val})
					}
				}
			}
			return cmd
		}
	}
	return cmd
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

func scanDollarParen(src string, start int) (string, int) {
	// Skip arithmetic expansion $(( ... ))
	if start+2 < len(src) && src[start+2] == '(' {
		return "", start
	}
	n := len(src)
	depth := 1
	i := start + 2
	for i < n && depth > 0 {
		ch := src[i]
		if ch == '\'' {
			i++
			for i < n && src[i] != '\'' {
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		if ch == '"' {
			i++
			for i < n && src[i] != '"' {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		if ch == '\\' && i+1 < n {
			i += 2
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth == 0 {
				return src[start+2 : i], i + 1
			}
		}
		i++
	}
	return "", start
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

func splitEnvAssign(tok string) (string, string, bool) {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return "", "", false
	}
	name := tok[:eq]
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
