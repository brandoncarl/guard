package policy

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brandoncarl/guard/internal/shell"
)

// mannersSupportsRun reports whether the installed manners has "manners run". It starts a process, so
// only call it for a command that is about to be denied. Tests replace it.
var mannersSupportsRun = sync.OnceValue(probeManners)

func probeManners() bool {
	path, err := exec.LookPath("manners")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.WaitDelay = 50 * time.Millisecond // a child of manners may keep the pipe open
	out, err := cmd.Output()
	return err == nil && versionHasRun(string(out))
}

// versionHasRun reports whether the output of "manners --version" names 0.6.0 or later.
func versionHasRun(out string) bool {
	words := strings.Fields(out)
	if len(words) < 2 || words[0] != "manners" {
		return false
	}
	version, _, _ := strings.Cut(strings.TrimPrefix(words[1], "v"), "+") // drop build metadata
	version, _, preRelease := strings.Cut(version, "-")
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	var nums []uint64
	for _, part := range parts {
		num, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return false
		}
		nums = append(nums, num)
	}
	c := slices.Compare(nums, []uint64{0, 6, 0})
	return c > 0 || (c == 0 && !preRelease)
}

// ticketGranted reports whether the scheduler lets the holder of this ticket start now. Asking also
// keeps an unused ticket for 30 more seconds. With no scheduler, manners answers "go" to every ticket.
// It starts a process. Tests replace it.
var ticketGranted = askTicket

func askTicket(id string) bool {
	path, err := exec.LookPath("manners")
	if err != nil {
		return false
	}
	// A ticket that waits gets no answer until its turn is near, so the time limit means "not yet".
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "ticket", "--json", id)
	cmd.WaitDelay = 50 * time.Millisecond
	out, err := cmd.Output()
	var answer struct {
		State string `json:"state"`
	}
	return err == nil && json.Unmarshal(out, &answer) == nil && answer.State == "go"
}

// isTicketID reports whether id looks like t0042. "manners ticket" takes a new ticket for any other text.
func isTicketID(id string) bool {
	if len(id) != 5 || id[0] != 't' {
		return false
	}
	for i := 1; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	return true
}

// checkMannersFlag denies "manners run" with a flag it does not have: which command that would run is
// unclear, so no other check can be trusted.
func checkMannersFlag(cmd shell.Command) Decision {
	if cmd.InvalidMannersFlag == "" {
		return allow()
	}
	return deny("manners.invalid-flag", "manners run has no flag "+cmd.InvalidMannersFlag+
		"; it accepts only --label <text>, --no-nice and -- before the command.")
}

// checkMannersRequired denies a heavy test or build command that has no place in line: it neither goes
// through "manners run" nor carries a ticket that the scheduler granted.
func checkMannersRequired(cmd shell.Command) Decision {
	if cmd.WrappedByManners || !isHeavyCommand(cmd.Argv) || !mannersSupportsRun() {
		return allow()
	}
	if cmd.Ticket != "" {
		if isTicketID(cmd.Ticket) && ticketGranted(cmd.Ticket) {
			return allow()
		}
		return deny("manners.required", "The scheduler has not granted ticket "+cmd.Ticket+". Run `manners ticket <command>`, "+
			"and when it prints `go <id>`, run `MANNERS_TICKET=<id> <command>` within 30 seconds. "+
			"If it prints `wait <id>`, check again with `manners ticket <id>`.")
	}
	fix := "Put `manners run --` right before `" + cmd.Argv[0] + "`."
	if hint := mannersHint(cmd); hint != "" {
		fix = "Use `" + hint + "`."
	}
	return deny("manners.required", "Heavy test and build commands must go through manners run. "+fix+
		" It applies to one simple command, so in a compound command each heavy command needs its own.")
}

// mannersHint returns cmd with "manners run --" added, or "" if that might not do the same as the
// original.
func mannersHint(cmd shell.Command) string {
	if cmd.Partial {
		return ""
	}
	var words []string
	for _, e := range cmd.Envs {
		if mayExpand(e.Value) {
			return ""
		}
		words = append(words, e.Name+"="+quoteWord(e.Value))
	}
	words = append(words, "manners", "run", "--")
	for _, a := range cmd.Argv {
		if mayExpand(a) {
			return ""
		}
		words = append(words, quoteWord(a))
	}
	return strings.Join(words, " ")
}

// mayExpand reports whether the shell would change word if it was not quoted. The parser has removed
// the quotes, so we cannot tell if it was.
func mayExpand(word string) bool {
	if strings.ContainsAny(word, "`*?[]{}") || strings.HasPrefix(word, "=") { // zsh expands =name
		return true
	}
	for i := range len(word) {
		switch word[i] {
		case '~':
			if i == 0 || word[i-1] == '=' || word[i-1] == ':' {
				return true
			}
		case '$':
			if i+1 < len(word) && (isWordByte(word[i+1]) || strings.IndexByte("(@#$!-", word[i+1]) >= 0) {
				return true
			}
		}
	}
	return false
}

func quoteWord(word string) string {
	plain := word != ""
	for i := range len(word) {
		plain = plain && (isWordByte(word[i]) || strings.IndexByte("%+,-./:=@", word[i]) >= 0)
	}
	if plain {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

func isWordByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// isHeavyCommand reports whether argv runs a test or build tool that loads the whole machine, directly
// or through launchers such as npx. Only asking such a tool for its help or version is not heavy.
func isHeavyCommand(argv []string) bool {
	// skip drops the flags before the first operand, and the values of the flags named.
	skip := func(args []string, short string, long ...string) []string {
		return args[shell.SkipFlags(args, short, long...):]
	}
	for len(argv) > 0 {
		name, _, _ := strings.Cut(filepath.Base(argv[0]), "@") // npx vitest@latest
		args := argv[1:]
		switch name {
		case "npx":
			argv = skip(args, "pCw", "--package", "--prefix", "--workspace")
			continue
		case "bunx":
			argv = skip(args, "p", "--package")
			continue
		case "npm":
			args = skip(args, "Cw", "--prefix", "--workspace")
		case "pnpm":
			args = skip(args, "CF", "--dir", "--filter")
		case "yarn":
			args = skip(args, "", "--cwd")
		case "bun":
			args = skip(args, "r", "--cwd", "--env-file", "--preload")
		case "go":
			args = skip(args, "C")
		case "cargo":
			if len(args) > 0 && strings.HasPrefix(args[0], "+") { // the toolchain
				args = args[1:]
			}
			args = skip(args, "CZ", "--color", "--config", "--explain")
		case "vitest":
			return !(len(args) > 0 && args[0] == "list") && !isMetadata(args)
		case "jest", "tsc", "everystate":
			return !isMetadata(args)
		case "playwright", "vitepress":
		default:
			return false
		}

		// The rest take a subcommand.
		if len(args) == 0 {
			return false
		}
		sub, rest := args[0], args[1:]
		heavy := false
		switch name {
		case "npm":
			if sub == "exec" || sub == "x" {
				argv = skip(rest, "pCw", "--package", "--prefix", "--workspace")
				continue
			}
			heavy = sub == "test" || sub == "t" || sub == "tst"
		case "pnpm":
			if sub == "exec" || sub == "dlx" {
				argv = skip(rest, "pCF", "--package", "--dir", "--filter")
				continue
			}
			heavy = sub == "test" || sub == "t" || sub == "tst"
		case "yarn":
			if sub == "exec" || sub == "dlx" {
				argv = skip(rest, "p", "--package")
				continue
			}
			heavy = sub == "test"
		case "bun":
			if sub == "x" {
				argv = skip(rest, "p", "--package")
				continue
			}
			heavy = sub == "test" || sub == "build"
		case "go":
			heavy = sub == "test" || sub == "build" || sub == "vet"
		case "cargo":
			heavy = slices.Contains([]string{"test", "t", "build", "b", "check", "c", "clippy", "bench", "nextest"}, sub)
		case "playwright":
			flags := rest
			if end := slices.Index(rest, "--"); end >= 0 {
				flags = rest[:end]
			}
			heavy = sub == "test" && !slices.Contains(flags, "--list")
		case "vitepress":
			heavy = sub == "build"
		}
		if !heavy && (name == "pnpm" || name == "yarn" || name == "bun") {
			argv = args // "pnpm vitest" starts a tool too
			continue
		}
		return heavy && !isMetadata(rest)
	}
	return false
}

// isMetadata reports whether args only ask for a tool's help or version. -v does not: it is "verbose"
// for most of them.
func isMetadata(args []string) bool {
	return len(args) == 1 && slices.Contains([]string{"--version", "-V", "--help", "-h"}, args[0])
}
