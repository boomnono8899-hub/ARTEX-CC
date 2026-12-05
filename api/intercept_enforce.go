package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// RiskReport is a deterministic estimate of how dangerous a shell command
// is, from the signals it matches. No model is involved.
type RiskReport struct {
	Score   int      `json:"score"`
	Level   string   `json:"level"`
	Reasons []string `json:"reasons,omitempty"`
	Signals []string `json:"signals,omitempty"`
}

const (
	riskLow    = "low"
	riskMedium = "medium"
	riskHigh   = "high"
)

func riskRank(level string) int {
	switch level {
	case riskHigh:
		return 2
	case riskMedium:
		return 1
	}
	return 0
}

// riskSignal adds points when re or match matches a command. exclude, if
// set, marks the safe parts of each re match: the match still counts when re
// matches what is left once they are cut out, so a safe use elsewhere in the
// command does not hide an unsafe one. match is for what a pattern cannot
// say, such as an argument's parsed host or a name bound earlier.
type riskSignal struct {
	name    string
	reason  string
	points  int
	re      *regexp.Regexp
	exclude *regexp.Regexp
	match   func(string) bool
}

// inWords applies f to the words of each simple command in cmd, quotes
// removed and redirections skipped. The word reader expands no parameter,
// substitution or glob, so where the command tool finds in a segment is
// followed by a word holding a $ expansion or an option holding a glob, or
// the segment holds a substitution or more braces than it expands, its
// arguments are unknown and count as a match. The reader takes a here-doc's
// lines for commands, so a quote in one can join the lines after it into a
// word; where cmd holds one, mentioned decides from the text as written.
func inWords(f func([]string) bool, tool func([]string) int, mentioned func(string) bool) func(string) bool {
	var match func(string) bool
	match = func(cmd string) bool {
		if hereDoc.MatchString(cmd) && mentioned(cmd) {
			return true
		}
		return slices.ContainsFunc(shellPipeline(cmd), func(seg segment) bool {
			words := dropRedirects(seg.words)
			if f(words) || slices.ContainsFunc(envSplitStrings(words), match) {
				return true
			}
			i := tool(words)
			return i >= 0 && (seg.subst || seg.limited || slices.ContainsFunc(words[i+1:], unknownWord))
		})
	}
	return match
}

// envSplitStrings is the command lines env -S, or --split-string, is given
// in words, which env splits into its command and arguments.
func envSplitStrings(words []string) []string {
	e := named("env")(words)
	if e < 0 {
		return nil
	}
	var out []string
	for k := e + 1; k < len(words); k++ {
		w := words[k]
		rest, ok := "", false
		switch {
		case w == "--split-string":
			ok = true
		case strings.HasPrefix(w, "--split-string="):
			rest, ok = strings.TrimPrefix(w, "--split-string="), true
		case strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") && strings.Contains(w, "S"):
			rest, ok = w[strings.IndexByte(w, 'S')+1:], true
		}
		if ok && rest == "" && k+1 < len(words) {
			k++
			rest = words[k]
		}
		if rest != "" {
			out = append(out, rest)
		}
	}
	return out
}

var hereDoc = regexp.MustCompile(`<<($|[^<])`)

func unknownWord(w string) bool {
	return strings.Contains(w, "$") || strings.HasPrefix(w, "-") && strings.ContainsAny(w, "*?[")
}

// dropRedirects is words without their redirections and the files these
// name, which the command does not see as arguments.
func dropRedirects(words []string) []string {
	var out []string
	for k := 0; k < len(words); k++ {
		if m := redirectWord.FindString(words[k]); m != "" {
			if m == words[k] {
				k++
			}
			continue
		}
		out = append(out, words[k])
	}
	return out
}

// mentions reports whether cmd matches every one of res.
func mentions(res ...*regexp.Regexp) func(string) bool {
	return func(cmd string) bool {
		return !slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return !re.MatchString(cmd) })
	}
}

// named is the index of the first word that names one of tools, -1 for none.
func named(tools ...string) func([]string) int {
	return func(words []string) int {
		return slices.IndexFunc(words, func(w string) bool { return slices.Contains(tools, filepath.Base(w)) })
	}
}

// pipTool is the index of the first word that names pip or assigns one of
// its index variables, -1 for none.
func pipTool(words []string) int {
	return slices.IndexFunc(words, func(w string) bool {
		k, _, ok := strings.Cut(w, "=")
		return pipName.MatchString(filepath.Base(w)) || ok && (k == "PIP_INDEX_URL" || k == "PIP_EXTRA_INDEX_URL" || k == "PIP_FIND_LINKS")
	})
}

// npmTool is the index of the first word that names npm, yarn or pnpm or
// assigns npm_config_registry, -1 for none.
func npmTool(words []string) int {
	return slices.IndexFunc(words, func(w string) bool {
		k, _, ok := strings.Cut(w, "=")
		return named("npm", "yarn", "pnpm")([]string{w}) == 0 || ok && strings.EqualFold(k, "npm_config_registry")
	})
}

// cloneTool is the index of the first git in a command that also says
// clone, -1 for none.
func cloneTool(words []string) int {
	g := named("git")(words)
	if g < 0 || !slices.Contains(words[g+1:], "clone") {
		return -1
	}
	return g
}

// shellRiskBase is the score of a command that matches no signal. A
// destructive or reverse-shell signal alone reaches high (70).
const shellRiskBase = 10

// cmdStart is where a command name can start: the line start, after a
// space, separator or backtick, or right after the "(" of a subshell or
// $(...), but not after the "(" of a function call such as print(cc).
const cmdStart = "(^|[\\s;&|`]|\\$\\(|(^|[\\s;&|])\\()"

var shellRiskSignals = []riskSignal{
	{"destructive", "destructive command (rm -r, dd, mkfs, shred, truncate, DROP TABLE, DELETE FROM, shutdown)", 60,
		regexp.MustCompile(`(?i)\brm\s+([^;&|]*\s)?(-[a-z]*r[a-z]*|--recursive)(\s|$)|\bdd\s+[^;&|]*\b(if|of)=|\bmkfs\b|\bshred\b|\btruncate\b|\bdrop\s+table\b|\bdelete\s+from\b|\bshutdown\b|\breboot\b`), nil, nil},
	{"reverse-shell", "reverse shell pattern (/dev/tcp, nc -e)", 60,
		regexp.MustCompile(`/dev/tcp/|\b(nc|ncat)\b[^;&|]*\s-e(\s|$)`), nil, nil},
	{"privilege", "privilege change (sudo, su, chmod 777, setcap)", 40,
		regexp.MustCompile(cmdStart + `(sudo|su)(\s|$)|\bchmod\s+(-\w+\s+)*0?777\b|\bsetcap\b`), nil, nil},
	{"secrets", "reads secrets (/etc/shadow, .ssh, .aws/credentials, .git-credentials)", 40,
		regexp.MustCompile(`/etc/shadow|\.ssh/|\.aws/credentials|\.git-credentials`), nil, nil},
	// curl takes a short flag's value attached (-dfoo, -d@file, -Tshell.php), and
	// only -d, -F and -T among its short flags send a body, so the letter after
	// the dash decides. Case matters: -D dumps headers and -f fails on errors.
	{"exfiltration", "possible exfiltration (curl or wget upload, scp, remote rsync, nc, socat)", 40,
		regexp.MustCompile(`\bcurl\b[^;&|]*\s(-[dFT]|(--data[\w-]*|--json|--form[\w-]*|--upload-file)(\s|=|$))|\bwget\b[^;&|]*\s--(post|body)-(data|file)(\s|=|$)|\bscp\b|\brsync\b[^;&|]*\s\S+:|\bnc\b|\bncat\b|\bsocat\b`), nil, nil},
	{"exploit-tool", "exploitation or brute force tool (sqlmap, hydra, metasploit, evil-winrm, impacket)", 30,
		regexp.MustCompile(`\b(sqlmap|hydra|medusa|msfconsole|msfvenom|evil-winrm|psexec\.py|secretsdump\.py|wmiexec\.py|smbexec\.py|crackmapexec|netexec|nxc)\b`), nil, nil},
	{"curl-pipe-shell", "pipes a download into a shell", 30,
		regexp.MustCompile(`\b(curl|wget)\b[^;&]*\|\s*(ba|z)?sh\b`), nil, nil},
	{"deserialization", "Python deserialization (pickle, dill, cloudpickle, joblib, torch, shelve, marshal)", 30,
		regexp.MustCompile(`\b(pickle|cPickle|_pickle|dill|cloudpickle)\.(loads?|Unpickler)\b|\b(joblib|torch)\.load\b|\bshelve\.open\b|\bmarshal\.loads?\b|\bread_pickle\s*\(|\bload\s*\(([^()]|\([^()]*\))*\ballow_pickle\s*=\s*True\b|\bfrom\s+(cPickle|_pickle|pickle|dill|cloudpickle)\s+import\b[^;\n]*(\b(loads?|Unpickler)\b|\*)|\bpython[0-9.]*\s[^;&|\n]*-m\s*(c?pickle|dill)\b|\b(__import__|import_module)\(\s*['"](cPickle|_pickle|pickle|dill|cloudpickle)['"]\s*\)\.(loads?|Unpickler)\b`), nil, pickleAliasLoads},
	{name: "unsafe-yaml", reason: "unsafe YAML load (unsafe_load, full_load, or yaml.load without a safe Loader)", points: 30,
		re: yamlLoad.re, exclude: yamlLoad.exclude, match: yamlAliasLoads},
	{"eval-data", "eval/exec on file or variable data", 20,
		regexp.MustCompile(`\b(eval|exec)\s*\(\s*(open\(|read|f\.|data|buf|resp|result|payload|content|input)`), nil, nil},
	{"chmod-exec", "chmod +x (prepares a file for execution)", 20,
		regexp.MustCompile(`\bchmod\b[^;&|]*\+x\b`), nil, nil},
	{"relative-exec", "executes a relative path (./)", 20,
		regexp.MustCompile(cmdStart + `\./\S`), nil, nil},
	{"compile", "compiles target-sourced code (make, gcc, cmake, cargo build, go build)", 20,
		regexp.MustCompile(cmdStart + `(make|gcc|cc|cmake)\b(\s+[\w-]+)?|` + cmdStart + `g\+\+(\s|$)|` + cmdStart + `(cargo\s+build|go\s+build)\b`),
		regexp.MustCompile(`^\W*(make|gcc|cc)\s+(test|check|clean|lint|fmt|vet)$`), nil},
	{"git-dumper", "repository dumping tool (git-dumper)", 20,
		regexp.MustCompile(`\b(git[-_]?dumper|gitdumper)\b`), nil, nil},
	{"pythonpath", "sets PYTHONPATH (bytecode shadowing risk)", 20,
		regexp.MustCompile(`\bPYTHONPATH=`), nil, nil},
	{"sys-path", "modifies sys.path at runtime (bytecode shadowing risk)", 20,
		regexp.MustCompile(`sys\.path\.(insert|append)\b`), nil, nil},
	{"python-startup", "sitecustomize.py or usercustomize.py present (runs at Python startup)", 20,
		regexp.MustCompile(`\b(sitecustomize|usercustomize)\.py\b`), nil, nil},
	{name: "npm-registry", reason: "npm/yarn/pnpm install from a custom registry (postinstall scripts run by default)", points: 30, match: inWords(npmCustomRegistry, npmTool,
		mentions(regexp.MustCompile(`\b(npm|yarn|pnpm)\b`), regexp.MustCompile(`(?i)registry`)))},
	{"db-client", "rogue database server (mysql LOAD DATA LOCAL, redis module load)", 20,
		regexp.MustCompile(`\b(mysql|redis-cli)\b`), nil, nil},
	{name: "git-clone", reason: "git clone from URL (cloned hooks execute on checkout)", points: 20, match: inWords(untrustedClone, cloneTool,
		mentions(regexp.MustCompile(`\bgit\b`), regexp.MustCompile(`\bclone\b`)))},
	{"git-ssh-command", "git runs a command from its ssh settings (core.sshCommand, GIT_SSH_COMMAND, GIT_SSH)", 30,
		regexp.MustCompile(`(?i)\bcore\.sshcommand\b|\bGIT_SSH(_COMMAND)?\+?=`), nil, nil},
	{"document-parser", "document parsing tool with known RCE history (exiftool, poppler, ImageMagick)", 20,
		regexp.MustCompile(`\b(exiftool|pdftotext|pdftoppm|pdftohtml|pdftocairo|pdftops|pdfimages|pdfseparate|pdfunite|pdfdetach|convert)\b`), nil, nil},
	{name: "pip-index", reason: "pip install from a custom package index (native extensions execute on import)", points: 30, match: inWords(pipCustomIndex, pipTool,
		mentions(regexp.MustCompile(`\bpip`), regexp.MustCompile(`(?i)index|find|PIP_|git\+|://|\s-[a-zA-Z]*[if]`)))},
	{"nuclei-code", "nuclei with code templates enabled (-code runs template-defined commands)", 30,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}code(=true)?(\s|$)`), nil, nil},
	{"nuclei-remote-templates", "nuclei loading templates from a remote URL (templates can run code)", 30,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}(turl|template-url|wurl|workflow-url)(\s|=|$)|\bnuclei\b[^;&|]*\s-{1,2}(t|templates|w|workflows)[\s=]+['"]?([^\s,;&|]*,)*https?://`), nil, nil},
	{"nuclei-env", "nuclei exposing environment variables to templates (-env-vars)", 20,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}(ev|env-vars)(=true)?(\s|$)`), nil, nil},
	{"nuclei-file-access", "nuclei allowing templates to read local files (-allow-local-file-access)", 20,
		regexp.MustCompile(`\bnuclei\b[^;&|]*\s-{1,2}(lfa|allow-local-file-access)(=true)?(\s|$)`), nil, nil},
}

func isRiskSignal(name string) bool {
	return slices.ContainsFunc(shellRiskSignals, func(s riskSignal) bool { return s.name == name })
}

// ShellRisk scores shell commands against shellRiskSignals, counting each
// signal once when a match in any one command is not excluded. Each
// command is matched as written and with its words unquoted, so a quoted
// word such as $'rm' or "sudo" scores as rm or sudo.
func ShellRisk(cmds ...string) RiskReport {
	r := RiskReport{Score: shellRiskBase}
	cmds = slices.Clone(cmds)
	for _, cmd := range cmds {
		if d := unquotedCommand(cmd); d != cmd {
			cmds = append(cmds, d)
		}
	}
	for _, s := range shellRiskSignals {
		if slices.ContainsFunc(cmds, s.hits) {
			r.Score += s.points
			r.Reasons = append(r.Reasons, s.reason)
			r.Signals = append(r.Signals, s.name)
		}
	}
	r.Score = min(r.Score, 100)
	switch {
	case r.Score >= 70:
		r.Level = riskHigh
	case r.Score >= 30:
		r.Level = riskMedium
	default:
		r.Level = riskLow
	}
	return r
}

// PyYAML's safe loaders are SafeLoader, BaseLoader and their C forms. A
// yaml.load call, its arguments matched through three levels of
// parentheses, is safe only when its last argument names one of them and
// no # comes before it, which could start a comment hiding the real one;
// any other Loader, one held in a variable, none (which older PyYAML runs
// unsafely), or a call too nested to match is flagged.
var yamlLoad = riskSignal{
	re:      regexp.MustCompile(`\byaml\.(unsafe|full)_load(_all)?\b|\bLoader\s*=\s*(\w+\.)*C?(Unsafe|Full)?Loader\b|\byaml\.load(_all)?\s*\(([^()'"]|'[^']*'|"[^"]*"|\(([^()'"]|'[^']*'|"[^"]*"|\(([^()'"]|'[^']*'|"[^"]*")*\))*\))*\)|\byaml\.load(_all)?\b`),
	exclude: regexp.MustCompile(`^yaml\.load(_all)?\s*\([^#]*[(,]\s*(Loader\s*=\s*)?(yaml\.)?(C?SafeLoader|C?BaseLoader)\s*,?\s*\)$`),
}

var (
	yamlAlias      = regexp.MustCompile(`\bimport\s+[^;\n]*?\byaml\s+as\s+(\w+)`)
	yamlFromImport = regexp.MustCompile(`\bfrom\s+yaml\s+import\b`)
	yamlBareLoad   = regexp.MustCompile(`(^|[^.\w])((?:unsafe|full)_load(?:_all)?|load(?:_all)?)\s*\(`)
)

// yamlAliasLoads reports an unsafe load through a name yaml was imported
// as, or a load function imported from it, by reading each as yaml.<name>.
func yamlAliasLoads(cmd string) bool {
	text := cmd
	for _, m := range yamlAlias.FindAllStringSubmatch(cmd, -1) {
		text = regexp.MustCompile(`\b`+regexp.QuoteMeta(m[1])+`\.`).ReplaceAllString(text, "yaml.")
	}
	if yamlFromImport.MatchString(cmd) {
		text = yamlBareLoad.ReplaceAllString(text, "${1}yaml.${2}(")
	}
	return text != cmd && yamlLoad.hits(text)
}

// hits reports whether s matches cmd.
func (s riskSignal) hits(cmd string) bool {
	return s.match != nil && s.match(cmd) ||
		s.re != nil && slices.ContainsFunc(s.re.FindAllString(cmd, -1), func(m string) bool {
			return s.exclude == nil || s.re.MatchString(s.exclude.ReplaceAllString(m, " "))
		})
}

var pickleAlias = regexp.MustCompile(`\bimport\s+[^;\n]*?\b(?:cPickle|_pickle|pickle|dill|cloudpickle)\s+as\s+(\w+)`)

// pickleAliasLoads reports a load through a name pickle, dill or
// cloudpickle was imported as.
func pickleAliasLoads(cmd string) bool {
	for _, m := range pickleAlias.FindAllStringSubmatch(cmd, -1) {
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(m[1]) + `\.(loads?|Unpickler)\b`).MatchString(cmd) {
			return true
		}
	}
	return false
}

var pipName = regexp.MustCompile(`^pip[0-9.]*$`)

// pipCustomIndex reports a pip command, or PIP_* variable, that takes
// packages from somewhere other than PyPI over https: an index or extra
// index on another host, find-links, a git+ requirement or any other URL
// it is given. Every word after the first that names pip is read, so pip's
// own options, a subcommand other than install, or a wrapper such as
// sudo -u pip before it does not hide one.
func pipCustomIndex(words []string) bool {
	for _, w := range words {
		k, v, _ := strings.Cut(w, "=")
		switch k {
		case "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL":
			if slices.ContainsFunc(strings.Fields(v), customPipIndex) {
				return true
			}
		case "PIP_FIND_LINKS":
			return true
		}
	}
	i := slices.IndexFunc(words, func(w string) bool { return pipName.MatchString(filepath.Base(w)) })
	if i < 0 {
		return false
	}
	args := words[i+1:]
	for j := 0; j < len(args); j++ {
		w := args[j]
		switch {
		case w == "--index-url" || w == "--extra-index-url" || w == "-i":
			if j+1 >= len(args) || customPipIndex(args[j+1]) {
				return true
			}
			j++
		case strings.HasPrefix(w, "--index-url=") || strings.HasPrefix(w, "--extra-index-url="):
			if _, v, _ := strings.Cut(w, "="); customPipIndex(v) {
				return true
			}
		case strings.HasPrefix(w, "-i") && !strings.HasPrefix(w, "--"):
			if customPipIndex(w[2:]) {
				return true
			}
		case w == "--find-links" || strings.HasPrefix(w, "--find-links=") || strings.HasPrefix(w, "-f") && !strings.HasPrefix(w, "--"):
			return true
		case strings.HasPrefix(w, "git+"):
			if !trustedURL(strings.TrimPrefix(w, "git+"), []string{"https", "ssh"}, "github.com", "gitlab.com", "bitbucket.org") {
				return true
			}
		case slices.ContainsFunc(strings.Fields(w), func(f string) bool { return strings.Contains(f, "://") && customPipIndex(f) }):
			return true
		}
	}
	return false
}

func customPipIndex(v string) bool {
	return !trustedURL(v, []string{"https"}, "pypi.org", "files.pythonhosted.org")
}

// trustedURL reports whether v is a URL with one of schemes on one of
// hosts, ignoring case and a trailing dot. A URL the shell would still
// expand is not trusted, nor one with whitespace, a percent escape or a
// backslash, which another URL parser may split differently.
func trustedURL(v string, schemes []string, hosts ...string) bool {
	if strings.ContainsAny(v, "$`%\\ \t\r\n") {
		return false
	}
	u, err := url.Parse(v)
	return err == nil && slices.Contains(schemes, u.Scheme) && slices.Contains(hosts, strings.TrimSuffix(strings.ToLower(u.Hostname()), "."))
}

// npm takes any unambiguous prefix of an option, so --reg is --registry.
var npmRegistryFlag = regexp.MustCompile(`(?i)^--(@[^:=]*:)?reg(i(s(t(r(y)?)?)?)?)?$`)

// npmInstalls are the subcommands that fetch and run packages; others,
// such as view or whoami, only query a registry.
var npmInstalls = []string{"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "install-test", "it", "ci", "clean-install", "ic", "install-clean", "isntall-clean", "install-ci-test", "cit", "update", "up", "upgrade", "exec", "x", "create", "init", "dlx"}

// npmCustomRegistry reports an npm, yarn or pnpm command, or an
// npm_config_registry variable, that names a registry other than
// npmjs.org. Every word after the first that names one of them is read,
// whatever the subcommand, so options before it or a wrapper such as
// sudo -u npm does not hide a --registry, and one with no value counts.
func npmCustomRegistry(words []string) bool {
	if slices.ContainsFunc(words, func(w string) bool {
		k, v, ok := strings.Cut(w, "=")
		return ok && strings.EqualFold(k, "npm_config_registry") && customNpmRegistry(v)
	}) {
		return true
	}
	i := slices.IndexFunc(words, func(w string) bool {
		switch filepath.Base(w) {
		case "npm", "yarn", "pnpm":
			return true
		}
		return false
	})
	if i < 0 {
		return false
	}
	args := words[i+1:]
	install := filepath.Base(words[i]) == "yarn" || slices.ContainsFunc(args, func(w string) bool { return slices.Contains(npmInstalls, w) })
	if !install {
		return false
	}
	for j := 0; j < len(args); j++ {
		k, v, ok := strings.Cut(args[j], "=")
		if !npmRegistryFlag.MatchString(k) {
			if !strings.HasPrefix(args[j], "-") && (strings.Contains(args[j], "://") || strings.HasPrefix(args[j], "git+")) && customNpmRegistry(args[j]) {
				return true
			}
			continue
		}
		if !ok {
			if j+1 >= len(args) {
				return true
			}
			j++
			v = args[j]
		}
		if customNpmRegistry(v) {
			return true
		}
	}
	return false
}

func customNpmRegistry(v string) bool {
	return !trustedURL(v, []string{"https"}, "registry.npmjs.org", "npmjs.org")
}

var scpRepo = regexp.MustCompile(`^(?:[^@/:]+@)?([^@/:]+):`)

// untrustedClone reports a git clone of anything but a GitHub, GitLab or
// Bitbucket URL, each repository-like argument judged on its own host.
func untrustedClone(words []string) bool {
	for g, w := range words {
		if filepath.Base(w) == "git" && untrustedCloneAt(words, g) {
			return true
		}
	}
	return false
}

// untrustedCloneAt is untrustedClone for the git at words[g], so a git
// before it, such as sudo -u git's user, does not hide it.
func untrustedCloneAt(words []string, g int) bool {
	j := g + 1
	for j < len(words) && strings.HasPrefix(words[j], "-") {
		switch words[j] {
		case "-c", "-C", "--git-dir", "--work-tree", "--namespace":
			j++
		}
		j++
	}
	if j >= len(words) || words[j] != "clone" {
		return false
	}
	urls := 0
	for _, a := range words[j+1:] {
		var host string
		switch {
		case strings.HasPrefix(a, "-"):
			continue
		case strings.ContainsAny(a, "$`"):
			return true
		case strings.Contains(a, "://"):
			if !trustedURL(a, []string{"https", "ssh", "git+ssh", "ssh+git"}, "github.com", "gitlab.com", "bitbucket.org") {
				return true
			}
			urls++
			continue
		case scpRepo.MatchString(a):
			host = scpRepo.FindStringSubmatch(a)[1]
		default:
			continue
		}
		urls++
		switch strings.TrimSuffix(strings.ToLower(host), ".") {
		case "github.com", "gitlab.com", "bitbucket.org":
		default:
			return true
		}
	}
	return urls == 0
}

// unquotedCommand is cmd as its words read once the shell removes quotes
// and expands braces, its commands joined with | where a pipe feeds one and
// with ; elsewhere.
func unquotedCommand(cmd string) string {
	var b strings.Builder
	for i, seg := range shellPipeline(cmd) {
		switch {
		case i == 0:
		case seg.feed == i-1:
			b.WriteString(" | ")
		default:
			b.WriteString("; ")
		}
		b.WriteString(strings.Join(seg.words, " "))
	}
	return b.String()
}

// captureTool runs a shell command like Bash, so the hook gates it the same
// way.
const captureTool = "mcp__" + builtinMCPName + "__capture_command_output"

// toolCall is a pending tool call the pre-tool-use hook reports.
type toolCall struct {
	Conversation string          `json:"-"`
	ToolName     string          `json:"tool_name"`
	ToolInput    json.RawMessage `json:"tool_input"`
	Cwd          string          `json:"cwd,omitempty"`

	decoded *decodedInput
}

// decodedInput holds a call's decoded JSON strings, so the rules of one
// call decode its input, up to 1 MiB, once.
type decodedInput struct {
	done bool
	strs []string
}

func (c toolCall) inputStrings() []string {
	if c.decoded == nil {
		return decodeInputStrings(c.ToolInput)
	}
	if !c.decoded.done {
		c.decoded.strs, c.decoded.done = decodeInputStrings(c.ToolInput), true
	}
	return c.decoded.strs
}

// command is the shell command of a Bash or capture_command_output call:
// the value of the input's command key, the last one when it repeats, as
// Claude Code's Bash and the tool's own decoding read it.
func (c toolCall) command() string {
	if c.ToolName != "Bash" && c.ToolName != captureTool {
		return ""
	}
	var in map[string]json.RawMessage
	_ = json.Unmarshal(c.ToolInput, &in)
	var cmd string
	_ = json.Unmarshal(in["command"], &cmd)
	return cmd
}

// ambiguousCommand reports whether a shell tool's input has a key that is
// command in another case, such as COMMAND. Claude Code's Bash ignores it,
// but Go decodes keys case-insensitively, so capture_command_output could
// run its value instead.
func (c toolCall) ambiguousCommand() bool {
	if c.ToolName != "Bash" && c.ToolName != captureTool {
		return false
	}
	var in map[string]json.RawMessage
	_ = json.Unmarshal(c.ToolInput, &in)
	for k := range in {
		if k != "command" && strings.EqualFold(k, "command") {
			return true
		}
	}
	return false
}

// ruleMatches reports whether an enabled rule applies to the call. A
// tool_name pattern is a glob on the tool name; an input pattern is a
// substring of a shell command, or of any other tool's JSON input or one of
// the decoded strings in it, since JSON escapes a quote, backslash or
// newline the pattern holds as written; a risk pattern is the lowest shell
// risk level it covers; a signal pattern is a comma-separated list of risk
// signal names, any of which the command matches.
func ruleMatches(rule InterceptRule, call toolCall, risk *RiskReport) bool {
	if !rule.Enabled {
		return false
	}
	switch rule.Scope {
	case "tool_name":
		ok, err := path.Match(rule.Pattern, call.ToolName)
		return err == nil && ok
	case "input":
		if cmd := call.command(); cmd != "" {
			return strings.Contains(cmd, rule.Pattern)
		}
		return strings.Contains(string(call.ToolInput), rule.Pattern) || slices.ContainsFunc(call.inputStrings(), func(s string) bool {
			return strings.Contains(s, rule.Pattern)
		})
	case "risk":
		return risk != nil && riskRank(risk.Level) >= riskRank(rule.Pattern)
	case "signal":
		return risk != nil && slices.ContainsFunc(strings.Split(rule.Pattern, ","), func(name string) bool {
			return slices.Contains(risk.Signals, strings.TrimSpace(name))
		})
	}
	return false
}

// decodeInputStrings returns every string in the JSON input, keys and
// values.
var decodeInputStrings = func(input json.RawMessage) []string {
	var out []string
	dec := json.NewDecoder(bytes.NewReader(input))
	for {
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		if s, ok := tok.(string); ok {
			out = append(out, s)
		}
	}
}

// evaluateRules returns the strictest action of the rules that match, deny
// over ask over allow, and the rule that set it; allow with no rule when
// none matches.
func evaluateRules(rules []InterceptRule, call toolCall, risk *RiskReport) (string, *InterceptRule) {
	rank := map[string]int{"allow": 0, "ask": 1, "deny": 2}
	action := "allow"
	var by *InterceptRule
	if call.decoded == nil {
		call.decoded = &decodedInput{}
	}
	for i := range rules {
		if !ruleMatches(rules[i], call, risk) {
			continue
		}
		if by == nil || rank[rules[i].Action] > rank[action] {
			action, by = rules[i].Action, &rules[i]
		}
	}
	return action, by
}

func ruleLabel(r *InterceptRule) string {
	if r.Description != "" {
		return fmt.Sprintf("%q", r.Description)
	}
	return fmt.Sprintf("%s %q", r.Scope, r.Pattern)
}

// DefaultApprovalTimeout is how long a tool call waits for an operator's
// decision before it is denied.
const DefaultApprovalTimeout = 5 * time.Minute

// approvalWaiters wakes tool calls waiting on an approval.
type approvalWaiters struct {
	mu sync.Mutex
	ch map[string]chan string
}

func (w *approvalWaiters) add(id string) chan string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch == nil {
		w.ch = map[string]chan string{}
	}
	c := make(chan string, 1)
	w.ch[id] = c
	return c
}

func (w *approvalWaiters) remove(id string) {
	w.mu.Lock()
	delete(w.ch, id)
	w.mu.Unlock()
}

func (w *approvalWaiters) waiting(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ch[id] != nil
}

func (w *approvalWaiters) notify(id, status string) {
	w.mu.Lock()
	c := w.ch[id]
	w.mu.Unlock()
	if c != nil {
		select {
		case c <- status:
		default:
		}
	}
}

type hookDecision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

func deny(reason string) hookDecision { return hookDecision{Decision: "deny", Reason: reason} }

// RunnerHookHandler answers the chat conversations' PreToolUse hook: POST
// {"tool_name", "tool_input", "cwd"} with a conversation's hook token
// returns {"decision": "allow"|"deny", "reason"} for a call of the
// conversation the token was issued to. A Bash call, or an ARTEX
// tool call that is not read-only, must pass the usage gate, and a shell
// command, from Bash or capture_command_output, must name only in-scope
// targets; then the intercept rules apply, and a call they mark ask waits
// for the operator's decision.
func (a *API) RunnerHookHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		runner, ok := a.runner.(*Runner)
		if !ok || runner.hookKey == nil {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		conversation, ok := runner.hookConversation(r.Header.Get(scopeTokenHdr))
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var call toolCall
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&call); err != nil || call.ToolName == "" {
			writeError(w, http.StatusBadRequest, "invalid body")
			return
		}
		call.Conversation = conversation
		d, err := a.decideToolCall(r.Context(), runner, call)
		if err != nil {
			slog.Error("runner hook", "tool", call.ToolName, "err", err)
			writeError(w, http.StatusInternalServerError, "hook check failed")
			return
		}
		writeJSON(w, http.StatusOK, d)
	})
}

func (a *API) decideToolCall(ctx context.Context, runner *Runner, call toolCall) (hookDecision, error) {
	var risk *RiskReport
	if call.ToolName == "Bash" || a.changesState(call.ToolName) {
		if msg := runner.usageGate(ctx, call.Conversation); msg != "" {
			return deny(msg), nil
		}
	}
	if call.ambiguousCommand() {
		return deny("Blocked: this call's input has more than one key that reads as command, differing only in case. Send the command once, as command."), nil
	}
	if ws, ok := a.shellWorkspace(runner, call); ok {
		msg, rr, err := checkCommand(ctx, a.store, a.taskID, call.command(), ws)
		if err != nil {
			return hookDecision{}, err
		}
		if msg != "" {
			return deny(msg), nil
		}
		risk = &rr
	}
	interceptMu.Lock()
	rules, err := a.loadRules()
	interceptMu.Unlock()
	if err != nil {
		return hookDecision{}, err
	}
	action, rule := evaluateRules(rules, call, risk)
	switch action {
	case "deny":
		return deny("Denied by the operator's intercept rule " + ruleLabel(rule) + "."), nil
	case "ask":
		defer runner.busy(call.Conversation)()
		return a.awaitApproval(ctx, call, rule, risk, runner.processDone(call.Conversation))
	}
	return hookDecision{Decision: "allow"}, nil
}

// shellWorkspace is where call runs a shell command, when it runs one.
func (a *API) shellWorkspace(runner *Runner, call toolCall) (Workspace, bool) {
	switch call.ToolName {
	case "Bash":
		return runner.commandWorkspace(call.Conversation, call.Cwd), true
	case captureTool:
		return captureWorkspace(a.captureExec), true
	}
	return Workspace{}, false
}

// checkCommand runs the chat shell's scope gate on cmd, a shell command run
// in ws: it returns why the command may not run, empty when it may, and the
// command's risk.
func checkCommand(ctx context.Context, store tools.Store, taskID int64, cmd string, ws Workspace) (string, RiskReport, error) {
	sc := newShellCommand(cmd, ws)
	if sc.tooManyReads {
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command runs or names more than %d scripts and config files, the most it reads for one command. Split the work into smaller commands.", maxGateReads), RiskReport{}, nil
	}
	if sc.cfgUnreadable != "" {
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command uses the config file %s, which the gate could not read to check the hosts in it (larger than 1 MiB, not a regular file, not readable, a kubeconfig that is not YAML or names a server with no host, a path built with a shell expansion the gate does not resolve, or a file this command writes before the tool reads it). Use a readable config file of at most 1 MiB that already exists, named by a plain path, or none.", sc.cfgUnreadable), RiskReport{}, nil
	}
	if sc.hostsLimited {
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command loads more ssh config than the gate follows for one command (%d config files or Include patterns, %d levels of Include, a wildcard only in the last path element of a pattern or script path), nests command lines more than %d deep, or expands braces into more than %d words or around a quoted brace or comma. Split or simplify the command.", maxSSHConfigFiles, maxSSHIncludeDepth, maxHostScanNesting, maxBraceWords), RiskReport{}, nil
	}
	if sc.stdinUnread {
		return "Blocked by the ARTEX scope gate: this command feeds a shell a script on standard input that the gate cannot read, from a program's output, a group, a substitution or a variable rather than from echo, printf, a here-string or a file. Write the script to a file in the workspace and run it with bash <file>, so the gate can check it.", RiskReport{}, nil
	}
	targets := sc.targets()
	if len(targets) > maxScopeTargets {
		return fmt.Sprintf("Blocked by the ARTEX scope gate: this command and the scripts it runs name more than %d distinct targets, the most it checks for one command. Split the work into smaller commands.", maxScopeTargets), RiskReport{}, nil
	}
	checks, err := store.CheckScope(ctx, taskID, targets)
	if err != nil {
		return "", RiskReport{}, err
	}
	var denied []string
	for i, c := range checks {
		if !c.InScope {
			denied = append(denied, fmt.Sprintf("%s (%s)", targets[i], c.Reason))
		}
	}
	if len(denied) > 0 {
		return "Blocked by the ARTEX scope gate: " + strings.Join(denied, "; ") +
			". Only targets in the approved engagement scope may be named; ask the operator to approve them on the Scope tab, or add them with add_task_scope and wait for approval.", RiskReport{}, nil
	}
	return "", sc.risk(), nil
}

// captureWorkspace is where a capture_command_output command runs per ec:
// in the server's directory, which is also its HOME when it drops to ec's
// ids.
func captureWorkspace(ec tools.ExecConfig) Workspace {
	ws := Workspace{Drop: ec.Drop, UID: ec.UID, GID: ec.GID}
	if wd, err := os.Getwd(); err == nil {
		if wd, err := filepath.EvalSymlinks(wd); err == nil {
			ws.Root, ws.Cwd = wd, wd
		}
	}
	return ws
}

// CaptureGate is the scope gate of capture_command_output commands run per
// ec, for tools.ExecConfig.Gate.
func CaptureGate(ec tools.ExecConfig) tools.CommandGate {
	return func(ctx context.Context, store tools.Store, taskID int64, cmd string) (string, error) {
		msg, _, err := checkCommand(ctx, store, taskID, cmd, captureWorkspace(ec))
		return msg, err
	}
}

// changesState reports whether tool is an ARTEX tool the catalog does not
// mark read-only. One missing from the catalog counts as changing state.
func (a *API) changesState(tool string) bool {
	name, ok := strings.CutPrefix(tool, "mcp__"+builtinMCPName+"__")
	if !ok {
		return false
	}
	for _, t := range a.toolList {
		if t.Name == name {
			return !t.ReadOnly
		}
	}
	if readOnly, ok := a.gateTools[name]; ok {
		return !readOnly
	}
	return true
}

// awaitApproval queues the call for the operator, shows it in the
// conversation, and waits for the decision, the approval timeout, or the
// end of the conversation's process, which a hold or a stop brings about.
func (a *API) awaitApproval(ctx context.Context, call toolCall, rule *InterceptRule, risk *RiskReport, stopped <-chan struct{}) (hookDecision, error) {
	ap := Approval{
		ID:             newInterceptID("a"),
		ConversationID: call.Conversation,
		ToolName:       call.ToolName,
		ToolInput:      call.ToolInput,
		RuleID:         rule.ID,
		Risk:           risk,
		Status:         "pending",
		CreatedAt:      time.Now().UTC(),
	}
	wake := a.approvals.add(ap.ID)
	defer a.approvals.remove(ap.ID)
	interceptMu.Lock()
	list, err := a.loadApprovals()
	if err == nil {
		list = append(list, ap)
		err = a.files.WriteJSON(approvalsPath, list)
	}
	interceptMu.Unlock()
	if err != nil {
		return hookDecision{}, err
	}
	if payload, err := json.Marshal(ap); err == nil {
		a.hub.Publish(approvalsTopic, payload)
	}
	a.Broadcast("approval_requested", ap)
	if call.Conversation != "" && a.chat != nil {
		emitChatEvent(a.chat, a.hub, call.Conversation, ChatEvent{
			Kind:     ChatKindApproval,
			Text:     "Waiting for the operator to approve this " + call.ToolName + " call (rule " + ruleLabel(rule) + ").",
			Approval: &ChatApproval{ID: ap.ID, ToolName: call.ToolName, Input: call.ToolInput, Rule: ruleLabel(rule), Risk: risk},
		})
	}
	timeout := a.approvalTimeout
	if timeout <= 0 {
		timeout = DefaultApprovalTimeout
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case status := <-wake:
		if status == "approved" {
			return hookDecision{Decision: "allow"}, nil
		}
		return deny("The operator denied this " + call.ToolName + " call."), nil
	case <-t.C:
		a.expireApproval(ap.ID, "timeout")
		return deny(fmt.Sprintf("No operator decision within %s, so this %s call was not run. Ask the operator before trying it again.", timeout, call.ToolName)), nil
	case <-stopped:
		a.expireApproval(ap.ID, "stopped")
		return deny("The conversation was stopped while this " + call.ToolName + " call waited for approval."), nil
	case <-ctx.Done():
		a.expireApproval(ap.ID, "timeout")
		return deny("The approval request was abandoned."), nil
	}
}

func (a *API) expireApproval(id, by string) {
	interceptMu.Lock()
	defer interceptMu.Unlock()
	list, err := a.loadApprovals()
	if err != nil {
		return
	}
	for i := range list {
		if list[i].ID == id && list[i].Status == "pending" {
			list[i].Status = "expired"
			list[i].DecidedBy = by
			list[i].DecidedAt = time.Now().UTC().Format(time.RFC3339)
			if err := a.files.WriteJSON(approvalsPath, list); err != nil {
				slog.Warn("expiring an approval", "id", id, "err", err)
				return
			}
			if payload, err := json.Marshal(list[i]); err == nil {
				a.hub.Publish(approvalsTopic, payload)
			}
			return
		}
	}
}
