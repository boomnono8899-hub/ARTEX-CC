package api

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/google/uuid"
	"golang.org/x/net/publicsuffix"
)

// Workspace is where a Bash command runs: relative paths resolve against
// Cwd, and the gate reads scripts only below Root. The zero value resolves
// against the server's own directory and reads no scripts. With Drop, the
// gate opens files only as the conversation's executor, UID and GID, and
// opens none when it has no executor ids.
type Workspace struct {
	Root     string
	Cwd      string
	Drop     bool
	UID, GID int
}

// commandWorkspace is conversation id's workspace, with cwd, the directory
// the hook reports the command runs in, when it is inside it.
func (r *Runner) commandWorkspace(id, cwd string) Workspace {
	ws := Workspace{Drop: r.shell.Drop}
	if u, err := uuid.Parse(id); err != nil || u.String() != id {
		return ws
	}
	if ws.Drop {
		ws.UID, ws.GID = r.execIDsOf(id)
	}
	root, err := filepath.EvalSymlinks(filepath.Join(r.dataDir, chatWorkspacesDir, id))
	if err != nil {
		return ws
	}
	ws.Root, ws.Cwd = root, root
	if cwd != "" {
		if c, err := filepath.EvalSymlinks(cwd); err == nil && within(c, root) {
			ws.Cwd = c
		}
	}
	return ws
}

func (ws Workspace) path(p string) string {
	if filepath.IsAbs(p) || ws.Cwd == "" {
		return p
	}
	return filepath.Join(ws.Cwd, p)
}

func within(p, root string) bool {
	return p == root || strings.HasPrefix(p, root+string(filepath.Separator))
}

// segment is a simple command: its words, with brace lists and sequences
// expanded; feed, the index of the segment a pipe feeds it the output of,
// -1 for none or pipeGroup for a group's, such as (a; b) | c; subst, set
// when one of its words held a command or process substitution, whose text
// the words leave out; and limited, set when the brace expansions of its
// command line went past maxBraceWords or maxBraceText, or a word with one
// held a quoted brace or comma, which the gate does not tell apart; and
// raw, the text of each of its words as written, quotes and expansions
// included, one per word before brace expansion and one for each word that
// is only a substitution, which words leave out.
type segment struct {
	words   []string
	feed    int
	subst   bool
	limited bool
	raw     []string
}

const pipeGroup = -2

// shellSegments is the words of the simple commands of shellPipeline(cmd).
func shellSegments(cmd string) [][]string {
	var out [][]string
	for _, seg := range shellPipeline(cmd) {
		out = append(out, seg.words)
	}
	return out
}

// shellPipeline splits cmd into its simple commands. It understands quotes,
// $'...' escapes, backslashes, comments, unquoted brace expansion and the
// separators ; & | ( ) and newlines, which is enough to find each command's name and
// arguments and what a pipe feeds it; it expands nothing else. A $( or `
// command substitution, or a <( or >( process substitution, is a segment
// of its own, and the command it sits in goes on after it.
func shellPipeline(cmd string) []segment {
	var segs []segment
	var words, raws []string
	i, start := 0, -1
	cur := &strings.Builder{}
	inWord, brace, litBrace := false, false, false
	// subOnly marks a word that so far is only substitutions, which expand
	// to words the reader does not know rather than to an empty one.
	subOnly := false
	litVars := 0
	feed, subst, limited := -1, false, false
	braced := 0
	// open holds the double quotes, substitutions and subshells in a
	// substitution still open, innermost last: " for a quote, $ for $(, `
	// for a backtick and ( for a subshell. outer holds the command each
	// open substitution sits in.
	var open []byte
	type frame struct {
		words, raws             []string
		start                   int
		cur                     *strings.Builder
		inWord, brace, litBrace bool
		subOnly                 bool
		litVars                 int
		feed                    int
		subst                   bool
		limited                 bool
	}
	var outer []frame
	inner := func() byte {
		if len(open) == 0 {
			return 0
		}
		return open[len(open)-1]
	}
	// lit notes a quoted brace or comma in the last len(t) bytes of the
	// word, past those of a ${...} parameter, which braceSplit skips too.
	lit := func(t string) {
		w := cur.String()
		for k := len(w) - len(t); k < len(w); k++ {
			switch {
			case w[k] == '{' && k > 0 && w[k-1] == '$':
				litVars++
			case w[k] == '}' && litVars > 0:
				litVars--
			case w[k] == '{' || w[k] == '}' || w[k] == ',' && litVars == 0:
				litBrace = true
			}
		}
	}
	// begin notes where the word at cmd[i] starts, if none has.
	begin := func() {
		if start < 0 {
			start = i
		}
	}
	endWord := func() {
		if start >= 0 {
			raws = append(raws, cmd[start:i])
			start = -1
		}
		if !inWord {
			return
		}
		switch {
		case subOnly && cur.Len() == 0:
		case brace:
			ws, ok := braceExpand(cur.String(), maxBraceWords-braced)
			braced += len(ws)
			words = append(words, ws...)
			limited = limited || !ok || litBrace
		default:
			words = append(words, cur.String())
		}
		cur.Reset()
		inWord, brace, litBrace, subOnly, litVars = false, false, false, false, 0
	}
	endSeg := func() {
		endWord()
		if len(words) > 0 {
			segs = append(segs, segment{words: words, feed: feed, subst: subst, limited: limited, raw: raws})
			words, feed, subst, limited = nil, -1, false, false
		}
		raws = nil
	}
	openSub := func(c byte) {
		outer = append(outer, frame{words, raws, start, cur, inWord, brace, litBrace, subOnly, litVars, feed, subst, limited})
		words, raws, start, inWord, brace, litBrace, subOnly, litVars = nil, nil, -1, false, false, false, false, 0
		feed, subst, limited = -1, false, false
		cur = &strings.Builder{}
		open = append(open, c)
	}
	closeSub := func() {
		endSeg()
		f := outer[len(outer)-1]
		outer = outer[:len(outer)-1]
		open = open[:len(open)-1]
		// The substitution is part of the word it sits in, or starts one.
		words, raws, start, inWord, brace, litBrace, litVars = f.words, f.raws, f.start, true, f.brace, f.litBrace, f.litVars
		subOnly = f.subOnly || !f.inWord
		feed, subst, limited = f.feed, true, f.limited
		cur = f.cur
	}
	for ; i < len(cmd); i++ {
		c := cmd[i]
		if inner() == '"' {
			switch {
			case c == '"':
				open = open[:len(open)-1]
				inWord = true
			case c == '\\' && i+1 < len(cmd) && strings.IndexByte("$`\"\\\n", cmd[i+1]) >= 0:
				i++
				if cmd[i] != '\n' {
					cur.WriteByte(cmd[i])
					inWord = true
				}
			case c == '$' && i+1 < len(cmd) && cmd[i+1] == '(':
				openSub('$')
				i++
			case c == '`':
				openSub('`')
			default:
				cur.WriteByte(c)
				lit(cmd[i : i+1])
				inWord = true
			}
			continue
		}
		switch {
		case c == '\'':
			begin()
			inWord = true
			j := strings.IndexByte(cmd[i+1:], '\'')
			if j < 0 {
				j = len(cmd) - i - 1
			}
			cur.WriteString(cmd[i+1 : i+1+j])
			lit(cmd[i+1 : i+1+j])
			i += j + 1
		case c == '$' && i+1 < len(cmd) && cmd[i+1] == '\'':
			begin()
			inWord = true
			n := cur.Len()
			i = ansiCString(cmd, i+2, cur)
			lit(cur.String()[n:])
		case c == '"', c == '$' && i+1 < len(cmd) && cmd[i+1] == '"':
			begin()
			inWord = true
			if c == '$' {
				i++
			}
			open = append(open, '"')
		case c == ')' && inner() == '$', c == '`' && inner() == '`':
			closeSub()
		case c == ')' && inner() == '(':
			endSeg()
			open = open[:len(open)-1]
		case c == '`':
			begin()
			openSub('`')
		case (c == '$' || c == '<' || c == '>') && i+1 < len(cmd) && cmd[i+1] == '(':
			begin()
			openSub('$')
			if c == '>' {
				feed = pipeGroup
			}
			i++
		case c == '(' && len(open) > 0:
			endSeg()
			open = append(open, '(')
		case c == '\\' && i+1 < len(cmd):
			if cmd[i+1] != '\n' {
				begin()
			}
			i++
			if cmd[i] != '\n' {
				cur.WriteByte(cmd[i])
				lit(cmd[i : i+1])
				inWord = true
			}
		case c == ' ' || c == '\t':
			endWord()
		case c == '&' && redirOp(cur.String()), c == '|' && redirOp(cur.String()) && strings.HasSuffix(cur.String(), ">"),
			c == '&' && i+1 < len(cmd) && cmd[i+1] == '>' && (i == 0 || cmd[i-1] != '&'):
			// >&, <&, >| and &> are redirections, not separators.
			if c == '&' && !redirOp(cur.String()) {
				endWord()
			}
			cur.WriteByte(c)
			inWord = true
		case c == '#' && !inWord:
			for i+1 < len(cmd) && cmd[i+1] != '\n' {
				i++
			}
		case c == '|':
			pending := inWord || len(words) > 0
			endSeg()
			switch {
			case i+1 < len(cmd) && cmd[i+1] == '|':
				i++
				feed = -1
			case pending:
				feed = len(segs) - 1
			default:
				feed = pipeGroup
			}
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				i++
			}
		case c == '(' || c == ')':
			endSeg()
		case strings.IndexByte(";&\n", c) >= 0:
			endSeg()
			feed = -1
		default:
			// An unquoted < or > starts a redirection, which ends the word
			// before it unless that word is the file descriptor it names or
			// the start of the same operator, such as <<<.
			if (c == '<' || c == '>') && inWord && (cur.Len() == 0 || strings.Trim(cur.String(), "0123456789<>&") != "") {
				endWord()
			}
			begin()
			brace = brace || c == '{' && (cur.Len() == 0 || !strings.HasSuffix(cur.String(), "$"))
			cur.WriteByte(c)
			inWord = true
		}
	}
	// A quote left open moves i past the end.
	i = len(cmd)
	for len(outer) > 0 {
		for inner() != '$' && inner() != '`' {
			open = open[:len(open)-1]
		}
		closeSub()
	}
	endSeg()
	return segs
}

// maxBraceWords bounds how many words the brace expansions in one command
// line make, and maxBraceText how much text one word's expansion builds.
const (
	maxBraceWords = 1024
	maxBraceText  = 1 << 20
)

// braceExpand expands the brace lists, as in a{b,c}d, and sequences, as in
// {1..3} or {a..e}, in w as bash does, into at most limit words; ok is false
// past that or past maxBraceText, with the words so far.
func braceExpand(w string, limit int) (words []string, ok bool) {
	text := 0
	var expand func(w string) bool
	expand = func(w string) bool {
		if text += len(w); text > maxBraceText {
			return false
		}
		pre, alts, post, found := braceSplit(w)
		if !found {
			if len(words) >= limit {
				return false
			}
			words = append(words, w)
			return true
		}
		if alts == nil {
			return false
		}
		for _, a := range alts {
			if !expand(pre + a + post) {
				return false
			}
		}
		return true
	}
	ok = expand(w)
	if len(words) == 0 {
		words = []string{w}
	}
	return words, ok
}

// braceSplit finds the first brace expression in w: the text before it, its
// alternatives, nil for a sequence longer than maxBraceWords, and the text
// after it.
func braceSplit(w string) (pre string, alts []string, post string, found bool) {
	type open struct {
		at     int
		commas []int
	}
	var stack []open
	first, last := open{at: -1}, 0
	for j := 0; j < len(w); j++ {
		switch w[j] {
		case '{':
			stack = append(stack, open{at: j})
		case ',':
			if len(stack) > 0 {
				stack[len(stack)-1].commas = append(stack[len(stack)-1].commas, j)
			}
		case '}':
			if len(stack) == 0 {
				continue
			}
			o := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if o.at > 0 && w[o.at-1] == '$' || first.at >= 0 && first.at < o.at {
				continue
			}
			if o.commas != nil {
				first, last = o, j
				continue
			}
			if j-o.at <= 64 {
				if _, ok := braceSequence(w[o.at+1 : j]); ok {
					first, last = o, j
				}
			}
		}
	}
	if first.at < 0 {
		return "", nil, "", false
	}
	if first.commas == nil {
		seq, _ := braceSequence(w[first.at+1 : last])
		return w[:first.at], seq, w[last+1:], true
	}
	start := first.at + 1
	for _, c := range first.commas {
		alts = append(alts, w[start:c])
		start = c + 1
	}
	return w[:first.at], append(alts, w[start:last]), w[last+1:], true
}

// braceSequence expands x..y or x..y..step, of integers or of single
// letters, and is false for anything else; the words are nil past
// maxBraceWords.
func braceSequence(s string) ([]string, bool) {
	parts := strings.Split(s, "..")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, false
	}
	step := 1
	if len(parts) == 3 {
		n, err := strconv.Atoi(parts[2])
		if err != nil {
			return nil, false
		}
		step = max(n, -n, 1)
	}
	from, err1 := strconv.Atoi(parts[0])
	to, err2 := strconv.Atoi(parts[1])
	letters := len(parts[0]) == 1 && len(parts[1]) == 1 && isAlpha(parts[0][0]) && isAlpha(parts[1][0])
	switch {
	case letters:
		from, to = int(parts[0][0]), int(parts[1][0])
	case err1 != nil || err2 != nil:
		return nil, false
	}
	if max(from, -from, to, -to) > 1<<30 || max(to-from, from-to)/step >= maxBraceWords {
		return nil, true
	}
	width := 0
	if !letters && (zeroPadded(parts[0]) || zeroPadded(parts[1])) {
		width = max(len(parts[0]), len(parts[1]))
	}
	dir := 1
	if to < from {
		dir = -1
	}
	var out []string
	for n := from; (n-to)*dir <= 0; n += dir * step {
		if letters {
			out = append(out, string(rune(n)))
		} else {
			out = append(out, fmt.Sprintf("%0*d", width, n))
		}
	}
	return out, true
}

func zeroPadded(n string) bool {
	n = strings.TrimPrefix(n, "-")
	return len(n) > 1 && n[0] == '0'
}

func isAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// globNames are the programs whose arguments the gate reads, which a
// program word that is a glob pattern, such as /usr/bin/nm?p, may run.
var globNames = func() []string {
	names := []string{"eval", "echo", "printf", "cat", "python", "python2", "python3", "pypy", "pypy3"}
	for _, w := range commandWrappers {
		if isAlpha(w[0]) && !slices.Contains([]string{"if", "elif", "then", "else", "while", "until", "do"}, w) {
			names = append(names, w)
		}
	}
	names = append(names, shells...)
	for n := range interpreters {
		names = append(names, n)
	}
	for n := range hostTools {
		names = append(names, n)
	}
	slices.Sort(names)
	return slices.Compact(names)
}()

// commandNames are the programs prog may run: its base name, or, when that
// is a glob pattern, each of globNames it matches, all of them when it has
// a bracket form path.Match reads otherwise than bash, such as [[:alpha:]]
// or []a].
func commandNames(prog string) []string {
	name := filepath.Base(prog)
	if !strings.ContainsAny(name, "*?[") {
		return []string{name}
	}
	name = strings.ReplaceAll(name, "[!", "[^")
	if strings.Contains(name, "[:") || strings.Contains(name, "[=") || strings.Contains(name, "[.") {
		return globNames
	}
	var out []string
	for _, n := range globNames {
		ok, err := path.Match(name, n)
		if err != nil {
			return globNames
		}
		if ok {
			out = append(out, n)
		}
	}
	return out
}

// wrapped is the command prog runs as a wrapper such as sudo, when prog is
// a glob pattern that names a wrapper as well as other programs, which is
// how simpleCommand reads it, so both readings get checked.
func wrapped(prog string, args []string) []string {
	if !hasName(prog, commandWrappers...) {
		return nil
	}
	return args
}

func hasName(prog string, names ...string) bool {
	return slices.ContainsFunc(commandNames(prog), func(n string) bool { return slices.Contains(names, n) })
}

// ansiCString writes the text of a $'...' string whose body starts at
// cmd[i] to b, with its backslash escapes decoded as bash does, and returns
// the index of its closing quote.
func ansiCString(cmd string, i int, b *strings.Builder) int {
	for ; i < len(cmd) && cmd[i] != '\''; i++ {
		if cmd[i] == '\\' && i+1 < len(cmd) {
			i = escape(cmd, i, false, b)
			continue
		}
		b.WriteByte(cmd[i])
	}
	return i
}

// unescape is s with its backslash escapes decoded as echo -e and printf's
// %b do; stop is set at a \c, where they write nothing more.
func unescape(s string) (text string, stop bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == 'c' {
				return b.String(), true
			}
			i = escape(s, i, true, &b)
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String(), false
}

// escape writes the text of the backslash escape at s[i] to b and returns
// the index of its last byte. An octal escape is \nnn, as in $'...' and
// printf's format, or with echo, \0nnn, as echo -e reads it.
func escape(s string, i int, echo bool, b *strings.Builder) int {
	i++
	c := s[i]
	if j := strings.IndexByte(`abefnrtvE`, c); j >= 0 {
		b.WriteByte("\a\b\x1b\f\n\r\t\v\x1b"[j])
		return i
	}
	base, digits, set := 16, 0, "0123456789abcdefABCDEF"
	switch c {
	case 'x':
		digits = 2
	case 'u':
		digits = 4
	case 'U':
		digits = 8
	case '0', '1', '2', '3', '4', '5', '6', '7':
		base, digits, set = 8, 3, "01234567"
		switch {
		case !echo:
			i--
		case c != '0':
			b.WriteByte('\\')
			b.WriteByte(c)
			return i
		}
	case 'c':
		if i+1 < len(s) {
			i++
			b.WriteByte(s[i] & 0x1f)
		}
		return i
	case '\\', '\'', '"', '?':
		b.WriteByte(c)
		return i
	default:
		b.WriteByte('\\')
		b.WriteByte(c)
		return i
	}
	j := i + 1
	for j < len(s) && j-i <= digits && strings.IndexByte(set, s[j]) >= 0 {
		j++
	}
	if j == i+1 {
		if echo && c == '0' {
			b.WriteByte(0)
			return i
		}
		b.WriteByte('\\')
		b.WriteByte(c)
		return i
	}
	v, _ := strconv.ParseUint(s[i+1:j], base, 32)
	if c == 'u' || c == 'U' {
		b.WriteRune(rune(v))
	} else {
		b.WriteByte(byte(v))
	}
	return j - 1
}

var (
	assignWord   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	redirectWord = regexp.MustCompile(`^([0-9]*(<>|>\||>&|<&|>>?|<<?<?)|&>>?)`)
)

// commandWrappers run the command after their own options, as do the shell
// reserved words that can start a segment; wrapperValues are those options
// that take a value, and xargsValues and envValues xargs's and env's, which
// combine getopt style.
var (
	commandWrappers = []string{"sudo", "env", "nohup", "exec", "time", "command", "nice", "timeout", "stdbuf", "proxychains", "proxychains4", "xargs", "if", "elif", "then", "else", "while", "until", "do", "{", "!"}
	wrapperValues   = []string{"-u", "-g", "-n", "-f", "-s", "-k", "-C", "-h", "-p", "-U", "-D"}
	envValues       = []string{"-u", "-C", "--unset", "--chdir"}
	xargsValues     = []string{"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars", "--process-slot-var"}
)

// simpleCommand is the program a segment runs, as written, and its
// arguments, past variable assignments, redirections, the function keyword
// and its name, and wrappers such as sudo, env and timeout.
func simpleCommand(words []string) (string, []string) {
	var ws []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if m := redirectWord.FindString(w); m != "" {
			if m == w {
				i++
			}
			continue
		}
		ws = append(ws, w)
	}
	for len(ws) > 0 {
		for len(ws) > 0 && assignWord.MatchString(ws[0]) {
			ws = ws[1:]
		}
		if len(ws) == 0 {
			return "", nil
		}
		if ws[0] == "function" {
			ws = ws[min(2, len(ws)):]
			continue
		}
		prog := ws[0]
		names := commandNames(prog)
		if len(names) == 0 || slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(commandWrappers, n) }) {
			return prog, ws[1:]
		}
		name := names[0]
		ws = ws[1:]
		values := wrapperValues
		switch name {
		case "xargs":
			values = xargsValues
		case "env":
			values = envValues
		}
	opts:
		for len(ws) > 0 {
			flag := ws[0]
			if (name == "xargs" || name == "env") && !strings.HasPrefix(flag, "--") {
				if f, _, attached := shortFlag(flag, values); !attached {
					flag = f
				}
			}
			switch {
			case slices.Contains(values, flag) && len(ws) > 1:
				ws = ws[2:]
			case strings.HasPrefix(ws[0], "-") || assignWord.MatchString(ws[0]):
				ws = ws[1:]
			default:
				break opts
			}
		}
		if name == "timeout" && len(ws) > 0 {
			ws = ws[1:]
		}
	}
	return "", nil
}

// shells take a command line as the argument to -c.
var shells = []string{"bash", "sh", "dash", "zsh", "ash", "ksh"}

// inlineCommand is the command line prog, run with args, takes as an
// argument and runs: a shell's -c string, or the words eval joins.
func inlineCommand(prog string, args []string) (string, bool) {
	if hasName(prog, "eval") {
		return strings.Join(args, " "), len(args) > 0
	}
	if !hasName(prog, shells...) {
		return "", false
	}
	inline := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--", a == "-":
			if inline && i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		case a == "--rcfile", a == "--init-file":
			i++
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			inline = inline || a[0] == '-' && strings.IndexByte(a, 'c') > 0
			// As in bash, each o or O in a bundle takes the next argument.
			i += strings.Count(a, "o") + strings.Count(a, "O")
		case inline:
			return a, true
		default:
			return "", false
		}
	}
	return "", false
}

// devStdin are the paths through which a shell given one as its script
// reads standard input.
var devStdin = []string{"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}

// readsStdin reports whether the command words run reads a script on
// standard input: a shell given no script file, -s or /dev/stdin, source
// /dev/stdin, or a shell's -c string or eval's words that run one without
// redirecting its input. A command xargs runs reads none, since xargs gives
// it no input.
func readsStdin(words []string, depth int) bool {
	prog, args := simpleCommand(words)
	if prog == "" {
		return false
	}
	if k := slices.Index(words, prog); k > 0 && slices.ContainsFunc(words[:k], func(w string) bool { return hasName(w, "xargs") }) {
		return false
	}
	if line, ok := inlineCommand(prog, args); ok {
		if depth == maxHostScanNesting {
			return false
		}
		for _, seg := range shellPipeline(line) {
			if seg.feed == -1 && len(stdinRedirects(seg.words)) == 0 && readsStdin(seg.words, depth+1) {
				return true
			}
		}
		return false
	}
	if hasName(prog, "source", ".") {
		return len(args) == 0 || slices.Contains(devStdin, args[0])
	}
	if !hasName(prog, shells...) {
		return false
	}
	stdin := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--", a == "-":
			return stdin || i+1 == len(args) || slices.Contains(devStdin, args[i+1])
		case a == "--rcfile", a == "--init-file":
			i++
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			stdin = stdin || a[0] == '-' && strings.IndexByte(a, 's') > 0
			i += strings.Count(a, "o") + strings.Count(a, "O")
		default:
			return stdin || slices.Contains(devStdin, a)
		}
	}
	return true
}

// stdinRedirects lists the redirections of standard input in words, each as
// its operator, such as < or <<<, and its target; an empty target was a
// substitution.
func stdinRedirects(words []string) [][2]string {
	var out [][2]string
	for k := 0; k < len(words); k++ {
		m := redirectWord.FindString(words[k])
		op := strings.TrimLeft(m, "0123456789")
		if op == "" || op[0] != '<' || len(op) < len(m) && m[:len(m)-len(op)] != "0" {
			continue
		}
		target := words[k][len(m):]
		if m == words[k] && k+1 < len(words) {
			k++
			target = words[k]
		}
		out = append(out, [2]string{op, target})
	}
	return out
}

// stdinScripts is what segs[i] reads as a script on standard input, when it
// reads one: command lines, from echo, printf or a here-string, and files,
// from cat or a < redirection, through any number of cats; a heredoc's
// lines are segments of the command line already. unread is set when it
// reads one from anything else, such as another program, a group, a
// substitution, a parameter or a redirection of another command, which the
// gate cannot see, when it is a coproc, or when it is a shell whose script
// is a device or /proc file, such as /dev/fd/3.
func stdinScripts(segs []segment, i int) (lines, files []string, unread bool) {
	if segs[i].words[0] == "coproc" {
		return nil, nil, true
	}
	if prog, args := simpleCommand(segs[i].words); hasName(prog, "source", ".") || hasName(prog, shells...) {
		for _, a := range scriptArgs(prog, args) {
			if !slices.Contains(devStdin, a) && (strings.HasPrefix(a, "/dev/") || strings.HasPrefix(a, "/proc/")) {
				return nil, nil, true
			}
		}
	}
	if !readsStdin(segs[i].words, 0) {
		return nil, nil, false
	}
	text := func(t string, ok bool) {
		switch {
		case !ok || strings.Contains(t, "$"):
			unread = true
		case !slices.Contains(lines, t):
			lines = append(lines, t)
		}
	}
	var input func(i int)
	output := func(j int) {
		prog, args := simpleCommand(segs[j].words)
		names := commandNames(prog)
		switch {
		case segs[j].subst || len(names) != 1:
			unread = true
		case names[0] == "echo":
			for len(args) > 0 && echoOptions.MatchString(args[0]) {
				args = args[1:]
			}
			t := strings.Join(args, " ")
			text(t, true)
			d, _ := unescape(t)
			text(d, true)
		case names[0] == "printf":
			if len(args) > 0 && args[0] == "--" {
				args = args[1:]
			}
			if len(args) > 0 && !strings.HasPrefix(args[0], "-v") {
				text(printfText(args[0], args[1:]))
			}
		case names[0] == "cat":
			operands := 0
			for _, a := range args {
				switch {
				case a == "-" || slices.Contains(devStdin, a):
					input(j)
				case strings.HasPrefix(a, "-"):
					continue
				case strings.Contains(a, "$"):
					unread = true
				default:
					files = append(files, a)
				}
				operands++
			}
			if operands == 0 {
				input(j)
			}
		default:
			unread = true
		}
	}
	input = func(i int) {
		seg := segs[i]
		if seg.subst {
			unread = true
			return
		}
		rs := stdinRedirects(seg.words)
		for _, r := range rs {
			switch {
			case r[1] == "" || strings.Contains(r[1], "$"):
				unread = true
			case r[0] == "<<<":
				text(r[1], true)
			case r[0] == "<" || r[0] == "<>":
				files = append(files, r[1])
			case r[0] == "<&" && r[1] != "-":
				unread = true
			}
		}
		switch {
		case len(rs) > 0:
		case seg.feed >= 0:
			output(seg.feed)
		case seg.feed == pipeGroup || slices.ContainsFunc(segs, func(s segment) bool { return s.feed != -1 || redirectsStdin(s) }):
			unread = true
		}
	}
	input(i)
	return lines, files, unread
}

// redirectsStdin reports whether seg redirects standard input from other
// than a heredoc, whose lines are segments of the command line, which also
// feeds a shell in a group, loop or function it runs, or after it with exec.
func redirectsStdin(seg segment) bool {
	return slices.ContainsFunc(stdinRedirects(seg.words), func(r [2]string) bool {
		return r[0] != "<<" && r[1] != "-"
	})
}

var echoOptions = regexp.MustCompile(`^-[neE]+$`)

// maxPrinted bounds the text printfText writes, and maxPrintedWidth the
// field widths and precisions it honors.
const (
	maxPrinted      = 1 << 20
	maxPrintedWidth = 1024
)

// printfText is what printf writes for format and args, with the arguments
// of %b decoded as echo -e does; ok is false past maxPrinted or
// maxPrintedWidth.
func printfText(format string, args []string) (string, bool) {
	var b strings.Builder
	next := func() string {
		if len(args) == 0 {
			return ""
		}
		a := args[0]
		args = args[1:]
		return a
	}
	for {
		left := len(args)
		for i := 0; i < len(format); i++ {
			c := format[i]
			switch {
			case c == '\\' && i+1 < len(format) && format[i+1] == 'c':
				b.WriteString(`\c`)
				i++
				continue
			case c == '\\' && i+1 < len(format):
				i = escape(format, i, false, &b)
				continue
			case c != '%':
				b.WriteByte(c)
				continue
			case i+1 < len(format) && format[i+1] == '%':
				b.WriteByte('%')
				i++
				continue
			}
			spec, width, prec, j := "%", 0, -1, i+1
			for ; j < len(format) && strings.IndexByte("-+ #0'", format[j]) >= 0; j++ {
				if format[j] != '\'' {
					spec += format[j : j+1]
				}
			}
			for ; j < len(format) && strings.IndexByte("0123456789*.", format[j]) >= 0; j++ {
				n := int(format[j] - '0')
				switch format[j] {
				case '.':
					prec = 0
					spec += "."
					continue
				case '*':
					n, _ = strconv.Atoi(next())
					n = max(n, -n)
				}
				if prec >= 0 {
					prec = prec*10 + n
				} else {
					width = width*10 + n
				}
				if width > maxPrintedWidth || prec > maxPrintedWidth {
					return "", false
				}
				spec += strconv.Itoa(n)
			}
			if j == len(format) {
				b.WriteString(format[i:])
				break
			}
			i = j
			a := next()
			switch conv := format[j]; conv {
			case 'd', 'i', 'u', 'o', 'x', 'X':
				v, err := strconv.ParseInt(a, 0, 64)
				if len(a) > 1 && (a[0] == '\'' || a[0] == '"') {
					v, err = int64(a[1]), nil
				}
				if conv == 'i' || conv == 'u' {
					conv = 'd'
				}
				if err == nil {
					a = fmt.Sprintf(spec+string(conv), v)
				}
			case 'e', 'E', 'f', 'F', 'g', 'G':
				if v, err := strconv.ParseFloat(a, 64); err == nil {
					a = fmt.Sprintf(spec+string(conv), v)
				}
			case 'c':
				a = a[:min(len(a), 1)]
			case 'b':
				var stop bool
				if a, stop = unescape(a); stop {
					if prec >= 0 && prec < len(a) {
						a = a[:prec]
					}
					b.WriteString(a)
					return b.String(), b.Len() <= maxPrinted
				}
				fallthrough
			default:
				if prec >= 0 && prec < len(a) {
					a = a[:prec]
				}
			}
			b.WriteString(a)
			if b.Len() > maxPrinted {
				return "", false
			}
		}
		if len(args) == 0 || len(args) == left {
			return b.String(), true
		}
	}
}

// hostTool describes a network tool whose arguments name hosts: hostFlags
// take a host, valueFlags take something else (a port, a file, a count) that
// must not be read as one, and shellFlags take a command line, such as
// rsync's remote shell, whose hosts are read. Without positional, only flags
// name hosts; with firstOnly, only the first positional argument does, as
// for ssh, where the rest is the remote command. With remotePaths,
// positional arguments are scp and rsync operands, which name a host only
// when remote, as host:path, unless firstOnly, as for sftp, whose bare
// destination is a host. With bundled, short options combine getopt style,
// as in -vp 22 or -p22. With sshOptions, -o takes an ssh_config option and
// -F an ssh_config file, whose hosts are read too. With sshConfig, the tool
// connects over ssh, which reads the default user and system config unless
// -F is given. programFlags take a local program the tool runs in place of
// ssh, which is read like a script.
type hostTool struct {
	hostFlags    []string
	valueFlags   []string
	shellFlags   []string
	programFlags []string
	positional   bool
	firstOnly    bool
	remotePaths  bool
	bundled      bool
	sshOptions   bool
	sshConfig    bool
}

var (
	pingTool  = hostTool{positional: true, bundled: true, valueFlags: []string{"-c", "-i", "-I", "-s", "-t", "-W", "-w", "-l", "-p", "-Q", "-M", "-m"}}
	traceTool = hostTool{positional: true, bundled: true, valueFlags: []string{"-f", "-m", "-p", "-q", "-w", "-s", "-i", "-z", "-N", "-t", "-g", "-c", "-l", "-P", "-o"}}
	mtrTool   = hostTool{positional: true, bundled: true, valueFlags: []string{"-F", "-I", "-a", "-f", "-m", "-U", "-P", "-L", "-s", "-B", "-i", "-G", "-Q", "-Z", "-M", "-c", "-o", "-y"}}
	ncTool    = hostTool{positional: true, bundled: true, hostFlags: []string{"-x", "--proxy"}, valueFlags: []string{"-p", "-s", "-w", "-i", "-q", "-X", "-e", "-c", "-o", "-O", "-T", "-V", "--sh-exec", "--lua-exec", "--exec", "--output", "--append-output", "--hex-dump", "--proxy-type", "--proxy-auth", "--source", "--source-port", "--wait", "--idle-timeout", "--max-conns", "--allow", "--allowfile", "--deny", "--denyfile"}}
	// scp's and sftp's options are OpenSSH 9.9's.
	scpTool  = hostTool{positional: true, remotePaths: true, bundled: true, sshOptions: true, sshConfig: true, hostFlags: []string{"-J"}, shellFlags: []string{"-D"}, programFlags: []string{"-S"}, valueFlags: []string{"-c", "-F", "-i", "-l", "-o", "-P", "-S", "-X"}}
	sftpTool = hostTool{positional: true, firstOnly: true, remotePaths: true, bundled: true, sshOptions: true, sshConfig: true, hostFlags: []string{"-J"}, shellFlags: []string{"-D"}, programFlags: []string{"-S"}, valueFlags: []string{"-B", "-b", "-c", "-F", "-i", "-l", "-o", "-P", "-R", "-S", "-s", "-X"}}
	// rsync's options are rsync 3.x's, with the aliases its manual lists.
	rsyncTool = hostTool{positional: true, remotePaths: true, bundled: true, sshConfig: true, shellFlags: []string{"-e", "--rsh"}, valueFlags: []string{
		"-B", "-f", "-T", "-M", "-@",
		"--info", "--debug", "--stderr", "--backup-dir", "--suffix", "--confine-root", "--chmod", "--checksum-choice", "--cc",
		"--block-size", "--rsync-path", "--max-delete", "--max-size", "--min-size", "--max-alloc", "--partial-dir",
		"--usermap", "--groupmap", "--chown", "--timeout", "--contimeout", "--modify-window", "--temp-dir",
		"--compare-dest", "--copy-dest", "--link-dest", "--compress-choice", "--zc", "--compress-level", "--zl",
		"--compress-threads", "--zt", "--skip-compress", "--filter", "--exclude", "--exclude-from", "--include",
		"--include-from", "--files-from", "--copy-as", "--address", "--port", "--sockopts", "--outbuf",
		"--remote-option", "--out-format", "--log-format", "--log-file", "--log-file-format", "--password-file",
		"--early-input", "--bwlimit", "--stop-after", "--time-limit", "--stop-at", "--write-batch",
		"--only-write-batch", "--read-batch", "--protocol", "--iconv", "--checksum-seed",
	}}
)

var hostTools = map[string]hostTool{
	"nmap": {positional: true, valueFlags: []string{
		"-p", "-oN", "-oX", "-oG", "-oA", "-oS", "-oM", "-iL", "-iR", "-e", "-g", "-D", "-S", "-sI",
		"--source-port", "--script", "--script-args", "--script-args-file", "--exclude", "--excludefile",
		"--top-ports", "--port-ratio", "--min-rate", "--max-rate", "--max-retries", "--host-timeout",
		"--scan-delay", "--max-scan-delay", "--min-hostgroup", "--max-hostgroup", "--min-parallelism",
		"--max-parallelism", "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout",
		"--data-length", "--data", "--data-string", "--ttl", "--datadir", "--stylesheet", "--resume",
		"--version-intensity", "--dns-servers", "--spoof-mac", "--mtu", "--proxies",
	}},
	"dig":        {positional: true, hostFlags: []string{"-q"}, valueFlags: []string{"-b", "-c", "-f", "-k", "-p", "-t", "-x", "-y"}},
	"host":       {positional: true, bundled: true, valueFlags: []string{"-c", "-N", "-R", "-t", "-W", "-m"}},
	"nslookup":   {positional: true},
	"nc":         ncTool,
	"ncat":       ncTool,
	"netcat":     ncTool,
	"ssh":        {positional: true, firstOnly: true, bundled: true, sshOptions: true, sshConfig: true, hostFlags: []string{"-J"}, valueFlags: []string{"-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-L", "-l", "-m", "-O", "-o", "-P", "-p", "-Q", "-R", "-S", "-W", "-w"}},
	"scp":        scpTool,
	"sftp":       sftpTool,
	"rsync":      rsyncTool,
	"ping":       pingTool,
	"ping6":      pingTool,
	"traceroute": traceTool,
	"tracepath":  traceTool,
	"mtr":        mtrTool,
	"whois":      {positional: true, bundled: true, hostFlags: []string{"-h"}, valueFlags: []string{"-p", "-s", "-T", "-i", "-g"}},
	"nuclei":     {hostFlags: []string{"-u", "-target", "--target"}},
	"ffuf":       {hostFlags: []string{"-u"}},
}

// labTLDs are names outside the public suffix list that labs and internal
// networks use for hosts.
var labTLDs = []string{"test", "example", "invalid", "localhost", "local", "localdomain", "internal", "intranet", "lan", "corp", "home", "private", "htb", "thm"}

var (
	hostName   = regexp.MustCompile(`(?i)^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])?$`)
	hostLabels = regexp.MustCompile(`(?i)^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?)*$`)
	sshToken   = regexp.MustCompile(`%.`)
)

// sshSystemConfig is the system-wide config ssh reads after the user's.
var sshSystemConfig = "/etc/ssh/ssh_config"

// maxSSHConfigFiles bounds how many ssh config files one command's check
// opens and how many Include patterns it expands, maxSSHIncludeDepth how
// deep Include lines are followed, maxHostScanNesting how deep it reads
// command lines inside command lines, such as a ProxyCommand in rsync -e,
// and maxCanonicalDomains how many distinct CanonicalDomains it takes, the
// most ssh accepts on one line.
const (
	maxSSHConfigFiles   = 8
	maxSSHIncludeDepth  = 4
	maxHostScanNesting  = 8
	maxCanonicalDomains = 32
)

// rshEnv are the variables whose value rsync runs as a command line to reach
// the remote host.
var rshEnv = []string{"RSYNC_RSH=", "RSYNC_CONNECT_PROG="}

// hostScan finds the bare host names the network tools in commands are
// given, calling add for each, and reads the ssh config files they load with
// read, which reads a file for the gate, at most maxSSHConfigFiles of them.
// A relative path is below ws.Cwd. limited is set when it leaves out config
// or a command line past one of its bounds. system is set while it reads
// the system config, defaults once it has read the default configs, and
// canonicalize, domains and dests collect what canonicalHosts needs.
type hostScan struct {
	ws           Workspace
	add          func(string)
	read         func(path string) ([]byte, bool)
	files        int
	includes     int
	nesting      int
	text         int
	seen         map[string]bool
	limited      bool
	system       bool
	defaults     bool
	canonicalize bool
	domains      []string
	dests        []string
}

// command calls add for the hosts the network tools in cmd name and the
// hosts of the /dev/tcp and /dev/udp paths bash connects to.
func (s *hostScan) command(cmd string) {
	if s.nesting == maxHostScanNesting {
		s.limited = true
		return
	}
	s.nesting++
	defer func() { s.nesting-- }()
	if s.nesting > 1 {
		if s.text += len(cmd); s.text > maxNestedText {
			s.limited = true
			return
		}
	}
	segs := shellPipeline(cmd)
	for i, seg := range segs {
		s.limited = s.limited || seg.limited
		for _, w := range seg.words {
			if v, ok := strings.CutPrefix(w, "SSH_CONFIG="); ok {
				s.cmdConfig(v)
			}
			for _, env := range rshEnv {
				if v, ok := strings.CutPrefix(w, env); ok {
					s.command(v)
				}
			}
			for _, dev := range []string{"/dev/tcp/", "/dev/udp/"} {
				if _, v, ok := strings.Cut(w, dev); ok {
					h, _, _ := strings.Cut(v, "/")
					hostWord(h, s.add)
				}
			}
		}
		lines, _, _ := stdinScripts(segs, i)
		for _, l := range lines {
			s.command(l)
		}
		for words := seg.words; len(words) > 0; {
			prog, args := simpleCommand(words)
			if inner, ok := inlineCommand(prog, args); ok {
				s.command(inner)
			}
			for _, name := range commandNames(prog) {
				if tool, ok := hostTools[name]; ok {
					s.toolArgs(tool, args)
				}
			}
			words = wrapped(prog, args)
		}
	}
}

// toolArgs calls add for the hosts a network tool's arguments name.
func (s *hostScan) toolArgs(tool hostTool, args []string) {
	defaults, connects := tool.sshConfig, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flag, val, hasVal := strings.Cut(a, "=")
			if tool.bundled && !strings.HasPrefix(a, "--") {
				flag, val, hasVal = shortFlag(a, tool.hostFlags, tool.valueFlags, tool.shellFlags)
			}
			ssh := tool.sshOptions && (flag == "-o" || flag == "-F")
			host := slices.Contains(tool.hostFlags, flag)
			shell := slices.Contains(tool.shellFlags, flag)
			if !ssh && !host && !shell && !slices.Contains(tool.valueFlags, flag) {
				continue
			}
			if ssh && flag == "-F" {
				defaults = false
			}
			if !hasVal {
				if i+1 == len(args) {
					continue
				}
				i++
				val = args[i]
			}
			switch {
			case ssh && flag == "-o":
				s.sshOption(val, 0)
			case ssh && val != "none":
				s.cmdConfig(val)
			case host && tool.sshConfig:
				for _, h := range strings.Split(val, ",") {
					s.dest(h)
				}
			case host:
				for _, h := range strings.Split(val, ",") {
					hostWord(h, s.add)
				}
			case shell:
				s.command(val)
			}
			continue
		}
		if !tool.positional || strings.HasPrefix(a, "+") {
			continue
		}
		if tool.remotePaths {
			if h, ok := remoteHost(a); ok {
				a = h
			} else if !tool.firstOnly {
				continue
			}
		}
		if tool.sshConfig {
			connects = true
			s.dest(strings.TrimPrefix(a, "@"))
		} else {
			hostWord(strings.TrimPrefix(a, "@"), s.add)
		}
		if tool.firstOnly {
			break
		}
	}
	if defaults && connects {
		s.defaultConfigs()
	}
}

// dest calls add for an ssh destination or HostName, which ssh
// canonicalizes too, as hostWord does, and keeps its
// name, minus a user@ prefix and a :port suffix, for canonicalHosts: up to
// one more than maxScopeTargets distinct names, since that many with a
// valid CanonicalDomains entry already name more targets than the gate
// checks.
func (s *hostScan) dest(w string) {
	hostWord(w, s.add)
	if strings.Contains(w, "://") || strings.Contains(w, "[") {
		return
	}
	if i := strings.LastIndexByte(w, '@'); i >= 0 {
		w = w[i+1:]
	}
	w, _, _ = strings.Cut(w, ":")
	w = strings.ToLower(w)
	if _, err := netip.ParseAddr(w); err == nil || !hostLabels.MatchString(w) || slices.Contains(s.dests, w) || len(s.dests) > maxScopeTargets {
		return
	}
	s.dests = append(s.dests, w)
}

// defaultConfigs reads, once per scan, the configs ssh loads when no -F is
// given: the user config, ~/.ssh/config, then the system config. ssh takes ~
// from the passwd entry, the workspace for an executor account, else the
// server user's home, while HOME is the directory the command starts in,
// so below Cwd and Root are both read. A default that does not exist does
// not count against the read caps, so it denies no ordinary command; each
// costs one lstat of a fixed path.
func (s *hostScan) defaultConfigs() {
	if s.defaults {
		return
	}
	s.defaults = true
	var homes []string
	if !s.ws.Drop {
		if h, err := os.UserHomeDir(); err == nil {
			homes = append(homes, h)
		}
	}
	for _, h := range append(homes, s.ws.Cwd, s.ws.Root) {
		if h == "" {
			continue
		}
		if p := filepath.Join(h, ".ssh", "config"); exists(p) {
			s.config(p, 0)
		}
	}
	if exists(sshSystemConfig) {
		s.system = true
		s.config(sshSystemConfig, 0)
		s.system = false
	}
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// canonicalHosts calls add for the names ssh canonicalizes a destination
// to, <host>.<domain> for each CanonicalDomains entry, when an option or
// config file the scan read sets CanonicalizeHostname yes or always.
func (s *hostScan) canonicalHosts() {
	if !s.canonicalize {
		return
	}
	for _, h := range s.dests {
		for _, d := range s.domains {
			hostWord(h+"."+d, s.add)
		}
	}
}

// cmdConfig reads the ssh config file a command names, as the shell expands
// its path: a relative path or a leading ~+/ is below Cwd, a leading ~/ is
// below the command's HOME, the directory it starts in, so both Cwd and
// Root are read, and ~user/ is below that account's home.
func (s *hostScan) cmdConfig(p string) {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		s.config(s.ws.path(rest), 0)
		if s.ws.Root != "" {
			s.config(filepath.Join(s.ws.Root, rest), 0)
		}
		return
	}
	if rest, ok := strings.CutPrefix(p, "~+/"); ok {
		p = rest
	}
	s.config(s.ws.path(userHome(p)), 0)
}

// userHome expands a leading ~user/ to that account's home directory, as
// the shell and ssh do.
func userHome(p string) string {
	if !strings.HasPrefix(p, "~") {
		return p
	}
	name, rest, _ := strings.Cut(p[1:], "/")
	if name == "" || name == "+" || name == "-" {
		return p
	}
	u, err := user.Lookup(name)
	if err != nil {
		return p
	}
	return filepath.Join(u.HomeDir, rest)
}

// sshOption calls add for the hosts an ssh_config option, given as
// "Key value" or "Key=value", connects to: HostName, each ProxyJump hop, and
// the host words of the commands ProxyCommand, LocalCommand,
// KnownHostsCommand and Match exec run, where the %h and %p tokens name no
// host. A token is read as a label, so %h.evil.com still names a host below
// evil.com. Include reads the files it names, at depth, the levels of
// Include that led to the option.
func (s *hostScan) sshOption(opt string, depth int) {
	opt = strings.TrimSpace(opt)
	i := strings.IndexAny(opt, "= \t")
	if i < 0 {
		return
	}
	raw := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(opt[i:]), "="))
	val := sshToken.ReplaceAllString(raw, "x")
	switch strings.ToLower(opt[:i]) {
	case "hostname":
		s.dest(strings.Trim(val, `"'`))
	case "proxyjump":
		for _, h := range strings.Split(strings.Trim(val, `"'`), ",") {
			s.dest(strings.TrimSpace(h))
		}
	case "canonicalizehostname":
		if v := strings.ToLower(strings.Trim(raw, `"'`)); v == "yes" || v == "always" {
			s.canonicalize = true
		}
	case "canonicaldomains":
		for _, d := range strings.Fields(strings.Trim(raw, `"'`)) {
			d = strings.ToLower(strings.Trim(d, "."))
			if slices.Contains(s.domains, d) {
				continue
			}
			if len(s.domains) == maxCanonicalDomains {
				s.limited = true
				return
			}
			s.domains = append(s.domains, d)
		}
	case "proxycommand", "localcommand", "knownhostscommand":
		s.command(val)
	case "match":
		for _, seg := range shellSegments(val) {
			for j := 0; j+1 < len(seg); j++ {
				if strings.EqualFold(strings.TrimPrefix(seg[j], "!"), "exec") {
					s.command(seg[j+1])
				}
			}
		}
	case "include":
		if depth >= maxSSHIncludeDepth {
			s.limited = true
			return
		}
		for _, seg := range shellSegments(raw) {
			for _, pattern := range seg {
				s.include(pattern, depth+1)
			}
		}
	}
}

// include reads the files an Include pattern matches, in lexical order. As
// ssh does in a user config, which -F and -o are, a relative pattern is
// below ~/.ssh, where ~ is the home directory ssh looks up: the workspace,
// the executor account's home, under Drop, else the server user's, and
// ~user/ is that account's home. In the system config and the files it
// includes, a relative pattern is beside it, and ssh refuses a ~ one. Only
// the last path element may hold a wildcard, so expanding one is a single
// directory read.
func (s *hostScan) include(pattern string, depth int) {
	if s.files >= maxSSHConfigFiles || s.includes >= maxSSHConfigFiles {
		s.limited = true
		return
	}
	s.includes++
	if s.system {
		if strings.HasPrefix(pattern, "~") {
			return
		}
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(filepath.Dir(sshSystemConfig), pattern)
		}
	}
	home := s.ws.Root
	if !s.ws.Drop {
		home, _ = os.UserHomeDir()
	}
	pattern = userHome(pattern)
	if !filepath.IsAbs(pattern) {
		if home == "" {
			return
		}
		if rest, ok := strings.CutPrefix(pattern, "~/"); ok {
			pattern = filepath.Join(home, rest)
		} else {
			pattern = filepath.Join(home, ".ssh", pattern)
		}
	}
	if strings.ContainsAny(filepath.Dir(pattern), `*?[\`) {
		s.limited = true
		return
	}
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return
	}
	for _, m := range matches {
		s.config(m, depth)
	}
}

// config reads an ssh config file, calling add for the targets its lines
// name, as on a command line, and for the hosts its options connect to.
func (s *hostScan) config(path string, depth int) {
	if s.seen[path] {
		return
	}
	if s.files >= maxSSHConfigFiles {
		s.limited = true
		return
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	s.seen[path] = true
	s.files++
	data, ok := s.read(path)
	if !ok {
		return
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		extractTargets(line, s.add)
		s.sshOption(line, depth)
	}
}

// remoteHost is the [user@]host part of an scp or rsync operand, such as
// user@host:path, [v6]:path or host::module, and false for a local path:
// as scp and rsync read it, an operand is remote when a colon comes before
// any slash.
func remoteHost(w string) (string, bool) {
	bracket := strings.HasPrefix(w, "[")
	for i := 0; i < len(w); i++ {
		switch {
		case w[i] == '@' && strings.HasPrefix(w[i+1:], "["):
			bracket = true
		case w[i] == ']' && bracket && strings.HasPrefix(w[i+1:], ":"):
			return w[:i+1], true
		case w[i] == ':' && !bracket:
			return w[:i], i > 0
		case w[i] == '/':
			return "", false
		}
	}
	return "", false
}

// shortFlag splits a bundle of short options, such as -vp or -p2222, at the
// first one in flags: that option, and the rest of the word as its value.
// Without one, it returns a whole and no value.
func shortFlag(a string, flags ...[]string) (string, string, bool) {
	for j := 1; j < len(a); j++ {
		f := a[:1] + a[j:j+1]
		for _, fs := range flags {
			if slices.Contains(fs, f) {
				return f, a[j+1:], j+1 < len(a)
			}
		}
	}
	return a, "", false
}

// hostWord adds w, minus a user@ prefix and a :port suffix, when it is an IP
// address or a name that ends in a public suffix or a lab TLD.
func hostWord(w string, add func(string)) {
	if strings.Contains(w, "://") {
		return
	}
	if i := strings.LastIndexByte(w, '@'); i >= 0 {
		w = w[i+1:]
	}
	if v6, _, ok := strings.Cut(w, "]"); ok && strings.HasPrefix(v6, "[") {
		w = v6[1:]
	}
	if a, err := netip.ParseAddr(strings.Trim(w, "[]")); err == nil {
		add(a.String())
		return
	}
	if ap, err := netip.ParseAddrPort(w); err == nil {
		add(ap.Addr().String())
		return
	}
	if h, _, ok := strings.Cut(w, ":"); ok {
		w = h
	}
	h := strings.ToLower(strings.TrimSuffix(w, "."))
	if !hostName.MatchString(h) {
		return
	}
	suffix, icann := publicsuffix.PublicSuffix(h)
	if !icann && !strings.Contains(suffix, ".") && !slices.Contains(labTLDs, h[strings.LastIndexByte(h, '.')+1:]) {
		return
	}
	add(h)
}

// readGateFile reads a regular file of at most maxConfigFileSize for the
// gate, which runs as the server's user: never a device, FIFO or symlink,
// with ws.Drop only one the executor could open itself, by a path free of
// symlinks, since a /proc/self link would let the server's thread past a
// directory the executor cannot search, and with confine, only a file below
// ws.Root, both checked again on the opened file so a path swapped after
// the check is not read.
func readGateFile(path string, ws Workspace, confine bool) ([]byte, bool) {
	root := ""
	if confine {
		if ws.Root == "" {
			return nil, false
		}
		root = ws.Root
	}
	if ws.Drop && (ws.UID <= 0 || ws.GID <= 0) {
		return nil, false
	}
	if root != "" || ws.Drop {
		real, err := filepath.EvalSymlinks(path)
		if err != nil || root != "" && !within(real, root) {
			return nil, false
		}
		path = real
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxConfigFileSize {
		return nil, false
	}
	var f *os.File
	if ws.Drop {
		f, err = openAsExecutor(path, ws.UID, ws.GID)
	} else {
		f, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // checked above, and again on the open file
	}
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !os.SameFile(fi, st) {
		return nil, false
	}
	if root != "" || ws.Drop {
		p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
		if err == nil && root != "" && !within(p, root) || ws.Drop && (err != nil || p != path) {
			return nil, false
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileSize+1))
	if err != nil || len(data) > maxConfigFileSize {
		return nil, false
	}
	return data, true
}

// readFile reads path with readGateFile, counting the attempt whatever its
// outcome; past maxGateReads it reads nothing and sets tooManyReads, which
// blocks the command.
func (c *shellCommand) readFile(path string, confine bool) ([]byte, bool) {
	if c.reads == maxGateReads {
		c.tooManyReads = true
		return nil, false
	}
	c.reads++
	return readGateFile(path, c.ws, confine)
}

// interpreter describes how a script interpreter takes its script: a short
// option with a letter in inline, or a long option in inlineLong, means the
// code is on the command line or a module runs, so no script file follows;
// valueFlags take a value that is not the script, attached, after = or as
// the next argument, and of those, preload take a file the interpreter runs
// before the script; attached letters take the rest of their word, if any,
// and never the next argument. Short options combine getopt style, so in
// -I/lib or -Wignore the value's letters are not options.
type interpreter struct {
	inline     string
	inlineLong []string
	valueFlags []string
	preload    []string
	attached   string
}

// shortOptions reads a bundle of short options, such as -lne or -I/lib: it
// reports whether one of them takes inline code, or else the one that takes
// a value, with the rest of the word as that value.
func (in interpreter) shortOptions(a string) (inline bool, flag, val string) {
	for j := 1; j < len(a); j++ {
		c := a[j]
		switch {
		case a[0] == '-' && strings.IndexByte(in.inline, c) >= 0:
			return true, "", ""
		case slices.Contains(in.valueFlags, a[:1]+string(c)):
			return false, a[:1] + string(c), a[j+1:]
		case strings.IndexByte(in.attached, c) >= 0:
			return false, "", ""
		}
	}
	return false, "", ""
}

var (
	shellInterpreter = interpreter{
		inline:     "c",
		valueFlags: []string{"-o", "-O", "+o", "+O", "--rcfile", "--init-file"},
		preload:    []string{"--rcfile", "--init-file"},
	}
	pythonInterpreter = interpreter{inline: "cm", valueFlags: []string{"-W", "-X", "-Q", "--check-hash-based-pycs"}}
	nodeInterpreter   = interpreter{
		inline:     "ep",
		inlineLong: []string{"--eval", "--print", "--run"},
		valueFlags: []string{
			"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions",
			"--allow-fs-read", "--allow-fs-write", "--build-snapshot-config", "--cpu-prof-dir",
			"--cpu-prof-interval", "--cpu-prof-name", "--diagnostic-dir", "--disable-proto", "--disable-warning",
			"--dns-result-order", "--env-file", "--env-file-if-exists", "--experimental-config-file",
			"--experimental-default-type", "--experimental-sea-config", "--experimental-test-isolation",
			"--heap-prof-dir", "--heap-prof-interval", "--heap-prof-name", "--heapsnapshot-near-heap-limit",
			"--heapsnapshot-signal", "--icu-data-dir", "--input-type", "--debug-port", "--inspect-port",
			"--inspect-publish-uid", "--localstorage-file", "--max-http-header-size",
			"--max-old-space-size-percentage", "--network-family-autoselection-attempt-timeout",
			"--openssl-config", "--redirect-warnings", "--report-directory", "--report-dir", "--report-filename",
			"--report-signal", "--secure-heap", "--secure-heap-min", "--snapshot-blob", "--test-concurrency",
			"--test-coverage-branches", "--test-coverage-exclude", "--test-coverage-functions",
			"--test-coverage-include", "--test-coverage-lines", "--test-name-pattern", "--test-reporter",
			"--test-reporter-destination", "--test-shard", "--test-skip-pattern", "--test-timeout", "--title",
			"--tls-cipher-list", "--tls-keylog", "--trace-event-categories", "--trace-event-file-pattern",
			"--trace-require-module", "--unhandled-rejections", "--use-largepages", "--v8-pool-size",
			"--watch-kill-signal", "--watch-path",
		},
		preload: []string{"-r", "--require", "--import", "--loader", "--experimental-loader"},
	}
	rubyInterpreter = interpreter{
		inline: "e",
		valueFlags: []string{
			"-I", "-r", "-C", "-E", "--encoding", "--external-encoding", "--internal-encoding", "--dump",
			"--enable", "--disable", "--parser", "--backtrace-limit", "--crash-report",
		},
		preload:  []string{"-r"},
		attached: "iFKWx",
	}
	pythonName = regexp.MustCompile(`^(python|pypy)[0-9.]*$`)
)

var interpreters = map[string]interpreter{
	"bash":   shellInterpreter,
	"sh":     shellInterpreter,
	"zsh":    shellInterpreter,
	"dash":   shellInterpreter,
	"ksh":    shellInterpreter,
	"ash":    shellInterpreter,
	"source": {},
	".":      {},
	"perl":   {inline: "eE", valueFlags: []string{"-I", "-M", "-m"}, attached: "iCdDFVx"},
	"ruby":   rubyInterpreter,
	"node":   nodeInterpreter,
	"nodejs": nodeInterpreter,
	"php":    {inline: "rR", valueFlags: []string{"-c", "-d", "-z"}},
}

// maxGateReads bounds how many files, scripts and config files alike, one
// command's check tries to read: at most 16 MiB, and with executor ids 16
// short-lived threads, per hook call, well above what a real command names.
const maxGateReads = 16

type gateScript struct {
	name string
	text string
}

// executedScripts reads the scripts cmd and the command lines nested in it
// run, by path (./x.sh, tools/scan), through an interpreter (bash x.sh,
// python3 x.py, source env.sh) or on a shell's standard input (sh < x.sh,
// cat x.sh | sh), and the files an interpreter preloads (node -r a.js),
// with comment lines left out. Only text files below the workspace's Root
// are read.
func (c *shellCommand) executedScripts() []gateScript {
	if c.ws.Root == "" {
		return nil
	}
	var out []gateScript
	seen := map[string]bool{}
	for _, line := range c.lines {
		segs := shellPipeline(line)
		for i, seg := range segs {
			_, fed, _ := stdinScripts(segs, i)
			for _, script := range append(scriptArgs(simpleCommand(seg.words)), fed...) {
				for _, path := range c.scriptPaths(script) {
					if seen[path] {
						continue
					}
					seen[path] = true
					data, ok := c.readFile(path, true)
					if !ok || slices.Contains(data, 0) {
						continue
					}
					out = append(out, gateScript{name: script, text: scriptText(data)})
				}
			}
		}
	}
	return out
}

// scriptPaths is the file script names, below Cwd when relative, and when
// its last path element is a glob pattern, the files the pattern matches
// in a directory below Root. A pattern before the last element sets
// hostsLimited.
func (c *shellCommand) scriptPaths(script string) []string {
	p := c.ws.path(script)
	if !strings.ContainsAny(p, "*?[") {
		return []string{p}
	}
	if strings.ContainsAny(filepath.Dir(p), "*?[") {
		c.hostsLimited = true
		return nil
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil || !within(dir, c.ws.Root) {
		return []string{p}
	}
	matches, _ := filepath.Glob(filepath.Join(dir, filepath.Base(p)))
	return append(matches, p)
}

// maxNestedText bounds the total length of the command lines nested in one
// command that the gate reads.
const maxNestedText = 8 << 20

// commandLines lists cmd and the command lines nested in it, such as a
// shell's -c string or the text echo pipes to a shell, at most
// maxHostScanNesting deep and maxNestedText long, as hostScan reads them;
// past that, or past a brace expansion's maxBraceWords, it sets
// hostsLimited. It sets stdinUnread when a shell reads a script on standard
// input that the gate cannot see.
func (c *shellCommand) commandLines() []string {
	lines := []string{c.cmd}
	next := lines
	size := 0
	for depth := 1; len(next) > 0; depth++ {
		var inner []string
		for _, line := range next {
			segs := shellPipeline(line)
			for i, seg := range segs {
				c.hostsLimited = c.hostsLimited || seg.limited
				for words := seg.words; len(words) > 0; {
					prog, args := simpleCommand(words)
					if l, ok := inlineCommand(prog, args); ok {
						inner = append(inner, l)
					}
					words = wrapped(prog, args)
				}
				fed, _, unread := stdinScripts(segs, i)
				inner = append(inner, fed...)
				c.stdinUnread = c.stdinUnread || unread
			}
		}
		for _, l := range inner {
			size += len(l)
		}
		if depth == maxHostScanNesting && len(inner) > 0 || size > maxNestedText {
			c.hostsLimited = true
			break
		}
		lines = append(lines, inner...)
		next = inner
	}
	return lines
}

// scriptArgs lists the files that prog, run with args, executes: the files
// its interpreter options preload, then the script.
func scriptArgs(prog string, args []string) []string {
	names := commandNames(prog)
	k := slices.IndexFunc(names, func(n string) bool {
		_, ok := interpreters[n]
		return ok || pythonName.MatchString(n)
	})
	if k < 0 {
		var files []string
		if strings.Contains(prog, "/") {
			files = append(files, prog)
		}
		for _, name := range names {
			if tool := hostTools[name]; tool.programFlags != nil {
				files = append(files, tool.programs(args)...)
			}
		}
		return files
	}
	in, ok := interpreters[names[k]]
	if !ok {
		in = pythonInterpreter
	}
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		flag, val, hasVal := strings.Cut(a, "=")
		switch {
		// A shell takes - as --; other interpreters then read stdin, and
		// the next argument is read too, to be safe.
		case a == "--", a == "-":
			if i+1 < len(args) {
				files = append(files, args[i+1])
			}
			return files
		case slices.Contains(in.inlineLong, flag):
			return files
		case slices.Contains(in.valueFlags, flag):
		case strings.HasPrefix(a, "--"):
			continue
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			var inline bool
			inline, flag, val = in.shortOptions(a)
			if inline {
				return files
			}
			if flag == "" {
				continue
			}
			hasVal = val != ""
		default:
			return append(files, a)
		}
		if !hasVal && i+1 < len(args) {
			i++
			val = args[i]
		}
		if slices.Contains(in.preload, flag) && val != "" {
			files = append(files, val)
		}
	}
	return files
}

// programs lists the local programs args give the tool's programFlags, such
// as scp -S prog, by path: a bare name is looked up in PATH, as for a
// command.
func (t hostTool) programs(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		flag, val, hasVal := shortFlag(a, t.hostFlags, t.valueFlags, t.shellFlags)
		if !slices.Contains(t.hostFlags, flag) && !slices.Contains(t.valueFlags, flag) && !slices.Contains(t.shellFlags, flag) {
			continue
		}
		if !hasVal && i+1 < len(args) {
			i++
			val = args[i]
		}
		if slices.Contains(t.programFlags, flag) && strings.Contains(val, "/") {
			out = append(out, val)
		}
	}
	return out
}

func scriptText(data []byte) string {
	var b strings.Builder
	for line := range strings.SplitSeq(string(data), "\n") {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// risk scores the command, with the command lines nested in it and those
// its config files run, with ShellRisk, and the workspace scripts it runs
// too, keeping the highest score and naming each script's reasons after
// it.
func (c shellCommand) risk() RiskReport {
	r := ShellRisk(append(slices.Clone(c.lines), c.cfgLines...)...)
	for _, s := range c.scripts {
		sr := ShellRisk(s.text)
		if sr.Score > r.Score {
			r.Score, r.Level = sr.Score, sr.Level
		}
		for _, reason := range sr.Reasons {
			r.Reasons = append(r.Reasons, s.name+": "+reason)
		}
		for _, sig := range sr.Signals {
			if !slices.Contains(r.Signals, sig) {
				r.Signals = append(r.Signals, sig)
			}
		}
	}
	return r
}

// redirOp reports whether word is a redirection operator so far, such as 2>
// or <, which a following & or | belongs to.
func redirOp(word string) bool {
	return word != "" && strings.IndexByte("<>", word[len(word)-1]) >= 0 && strings.Trim(word, "0123456789<>") == ""
}
