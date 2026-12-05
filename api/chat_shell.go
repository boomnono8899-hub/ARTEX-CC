package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// Values of ARTEX_CHAT_SHELL.
const (
	ShellAuto = "auto"
	ShellOn   = "on"
	ShellOff  = "off"
)

// DefaultExecID is where the uids and gids Bash commands run as start when
// the runner can drop privileges. They are numbers, not accounts: the kernel
// accepts any.
const DefaultExecID = 10001

// execIDRange is how many ids, counting from the base, conversations'
// executor ids are taken from. The default range, 10001 to 60000, stays
// below nobody (65534).
const execIDRange = 50000

// ShellConfig is how the runner gives conversations a Bash tool.
type ShellConfig struct {
	Enabled bool
	// Drop runs every Bash command, and the scope hook, as a uid and gid of
	// the conversation's own, taken from the range starting at UID and GID,
	// instead of the server's user, so a command cannot read the data
	// directory's secrets, the claude login or another conversation's
	// workspace.
	Drop     bool
	UID, GID int
	// NoNewPrivs runs the dropped commands with no_new_privs, so no
	// file-capability program such as nmap gives them CAP_NET_RAW and with
	// it packet sockets, which bypass the executor egress firewall.
	NoNewPrivs bool
	// Accounts adds an /etc/passwd and /etc/group entry for each executor
	// id, so tools that look up the current user, such as ssh, work.
	Accounts bool
}

// ResolveShell reads ARTEX_CHAT_SHELL, ARTEX_EXEC_UID, ARTEX_EXEC_GID and
// ARTEX_EXEC_ACCOUNTS.
// auto, the default, turns the shell on only where the server runs as root
// on Linux, since only there can each command drop to the executor
// identity. on turns it on anyway, without the drop when not root, and
// returns a warning saying so.
func ResolveShell(getenv func(string) string, euid int) (ShellConfig, string, error) {
	cfg := ShellConfig{UID: DefaultExecID, GID: DefaultExecID}
	for _, v := range []struct {
		name string
		dst  *int
	}{{"ARTEX_EXEC_UID", &cfg.UID}, {"ARTEX_EXEC_GID", &cfg.GID}} {
		s := strings.TrimSpace(getenv(v.name))
		if s == "" {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 || n > 1<<31-1-execIDRange {
			return ShellConfig{}, "", fmt.Errorf("%s=%q is not an unprivileged id (a number above 0) that leaves room for %d more", v.name, s, execIDRange)
		}
		*v.dst = n
	}
	switch v := strings.ToLower(strings.TrimSpace(getenv("ARTEX_EXEC_ACCOUNTS"))); v {
	case "", "0", "false":
	case "1", "true":
		cfg.Accounts = true
	default:
		return ShellConfig{}, "", fmt.Errorf("ARTEX_EXEC_ACCOUNTS=%q must be 1 or 0", v)
	}
	canDrop := runtime.GOOS == "linux" && euid == 0
	switch mode := strings.ToLower(strings.TrimSpace(getenv("ARTEX_CHAT_SHELL"))); mode {
	case "", ShellAuto:
		cfg.Enabled, cfg.Drop = canDrop, canDrop
	case ShellOn:
		cfg.Enabled, cfg.Drop = true, canDrop
		if !canDrop {
			return cfg, "ARTEX_CHAT_SHELL=on without root on Linux: chat agents' Bash commands run as the server's own user and can read the data directory, including every conversation's identity token", nil
		}
	case ShellOff:
	default:
		return ShellConfig{}, "", fmt.Errorf("ARTEX_CHAT_SHELL=%q must be auto, on or off", mode)
	}
	return cfg, "", nil
}

const (
	hookTokenDir    = "runner-hooks"
	oldHookToken    = "runner-scope-token"
	execIDsFile     = "exec-ids.json"
	scopeTokenHdr   = "X-Artex-Runner-Token"
	maxScopeTargets = 64
)

// SetShell turns on the Bash tool for the runner's conversations. Each
// conversation gets its own wrapper for Claude Code to run every Bash
// command and hook through when it starts.
func (r *Runner) SetShell(cfg ShellConfig) error {
	if !cfg.Enabled {
		r.shell = ShellConfig{}
		return nil
	}
	if r.hookURL == "" {
		return errors.New("the chat shell needs the runner hook: call SetHooks first")
	}
	dir := filepath.Join(r.dataDir, "chat-mcp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, legacy := range []string{"shell-env", "shell-prefix.sh"} {
		if err := os.Remove(filepath.Join(dir, legacy)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if cfg.Drop {
		if err := r.prepareDrop(); err != nil {
			return err
		}
	}
	r.shell = cfg
	return nil
}

// writeShellScript writes the wrapper conversation id's claude runs every
// Bash command and hook through: artex-cc exec-shell, which keeps only an
// allowlisted environment, adds the conversation's shell env file, and
// applies drop, its --drop option or empty.
func (r *Runner) writeShellScript(id, drop string) error {
	script := fmt.Sprintf("#!/bin/sh\nexec %s exec-shell %s--env %s \"$1\"\n", shellQuote(r.shellExe), drop, shellQuote(r.shellEnvPath(id)))
	return os.WriteFile(r.shellScriptPath(id), []byte(script), 0o700) //nolint:gosec // the server's user runs it as Claude Code's shell prefix
}

func (r *Runner) shellScriptPath(id string) string {
	return filepath.Join(r.dataDir, "chat-mcp", id+".shell.sh")
}

func (r *Runner) shellEnvPath(id string) string {
	return filepath.Join(r.dataDir, "chat-mcp", id+".shell-env")
}

// Forget removes what the runner keeps for conversation id outside its
// workspace once the conversation is deleted: its shell wrapper, env file
// and hook token.
func (r *Runner) Forget(id string) {
	for _, p := range []string{r.shellScriptPath(id), r.shellEnvPath(id), r.hookTokenPath(id)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // id is a UUID-validated conversation id
			slog.Warn("removing a deleted conversation's shell file", "path", p, "err", err)
		}
	}
}

// prepareShell writes conversation id's shell env file, and its wrapper
// when commands keep the server's user; with Drop, chownWorkspace writes it.
func (r *Runner) prepareShell(id string) error {
	if !r.shell.Enabled {
		return nil
	}
	env := strings.Join(r.proxyEnv(id), "\n")
	if env != "" {
		env += "\n"
	}
	if err := os.WriteFile(r.shellEnvPath(id), []byte(env), 0o600); err != nil { //nolint:gosec // id is a UUID-validated conversation id
		return err
	}
	if r.shell.Drop {
		return nil
	}
	return r.writeShellScript(id, "")
}

// RunnerProxy routes conversations through the recording proxy.
type RunnerProxy struct {
	// Env is the proxy and CA variables from tools.ProxyEnv.
	Env []string
	// TaggedURL is the proxy URL carrying label's attribution tag.
	TaggedURL func(label string) (string, error)
	// Agent gives claude itself the variables, not only its Bash commands.
	Agent bool
}

// SetProxy routes conversations' traffic through the recording proxy, each
// tagged with its chat/<id> identity: Bash commands through the shell env
// file and, with p.Agent, claude itself and every process it starts, so its
// web tools are recorded and its Anthropic API traffic goes to the anthropic
// stream.
func (r *Runner) SetProxy(p RunnerProxy) {
	r.proxy = p
}

// proxyEnv is conversation id's proxy and CA variables, or nil without a
// proxy. Without a tag key the URL stays untagged.
func (r *Runner) proxyEnv(id string) []string {
	if len(r.proxy.Env) == 0 {
		return nil
	}
	if r.proxy.TaggedURL != nil {
		if u, err := r.proxy.TaggedURL(conversationIdentity(id)); err == nil {
			return tools.WithProxyURL(r.proxy.Env, u)
		}
	}
	return r.proxy.Env
}

// agentEnv is what Start adds to claude's own environment for the proxy.
// Claude Code's telemetry, error reporting and update checks are turned off,
// so they do not land in the target store under the conversation's tag with
// their API keys.
func (r *Runner) agentEnv(id string) []string {
	if !r.proxy.Agent {
		return nil
	}
	env := r.proxyEnv(id)
	if env == nil {
		return nil
	}
	return append(slices.Clone(env), "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1")
}

// SetHooks gives every conversation a PreToolUse hook on all tools that asks
// url, the server's /runner/pretooluse endpoint, whether a call may run.
// Claude Code runs the hook through the shell prefix, so with Drop it runs
// as the conversation's executor. Each conversation's hook sends a token of
// its own, which names the conversation the server answers for, in a file
// only that executor can read.
func (r *Runner) SetHooks(url string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate the artex-cc binary: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	dir := filepath.Join(r.dataDir, hookTokenDir)
	if err := os.MkdirAll(dir, 0o711); err != nil { //nolint:gosec // traverse only, to each executor's own token
		return err
	}
	if err := os.Chmod(dir, 0o711); err != nil { //nolint:gosec // traverse only, to each executor's own token
		return err
	}
	if err := os.Remove(filepath.Join(r.dataDir, oldHookToken)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	r.shellExe, r.hookKey, r.hookURL = exe, key, url
	return nil
}

// HookToken is the token conversation id's hook sends, empty without hooks.
func (r *Runner) HookToken(id string) string {
	if r.hookKey == nil {
		return ""
	}
	m := hmac.New(sha256.New, r.hookKey)
	m.Write([]byte(id))
	return id + "." + hex.EncodeToString(m.Sum(nil))
}

// hookConversation is the conversation token was issued to.
func (r *Runner) hookConversation(token string) (string, bool) {
	i := strings.LastIndexByte(token, '.')
	if r.hookKey == nil || i < 0 {
		return "", false
	}
	id := token[:i]
	return id, hmac.Equal([]byte(token), []byte(r.HookToken(id)))
}

func (r *Runner) hookTokenPath(id string) string {
	return filepath.Join(r.dataDir, hookTokenDir, id)
}

// writeHookToken writes conversation id's hook token where its hook reads
// it: with Drop, readable by the conversation's executor gid alone.
func (r *Runner) writeHookToken(id string) error {
	path := r.hookTokenPath(id)
	if err := os.WriteFile(path, []byte(r.HookToken(id)), 0o600); err != nil { //nolint:gosec // id is a UUID-validated conversation id
		return err
	}
	if !r.shell.Drop {
		return nil
	}
	_, gid := r.execIDsOf(id)
	if err := os.Chown(path, 0, gid); err != nil { //nolint:gosec // id is a UUID-validated conversation id
		return err
	}
	return os.Chmod(path, 0o440) //nolint:gosec // id is a UUID-validated conversation id
}

func (r *Runner) prepareDrop() error {
	// The executor needs to reach its own workspace below chat-workspaces,
	// not list the others.
	ws := filepath.Join(r.dataDir, chatWorkspacesDir)
	if err := os.MkdirAll(ws, 0o711); err != nil { //nolint:gosec // traverse only
		return err
	}
	sweepPycacheAside(pycachePrefix, ws)
	return os.Chmod(ws, 0o711) //nolint:gosec // traverse only
}

// shellArgs and shellEnv are what Start adds for the Bash tool.
func (r *Runner) shellArgs() []string {
	if !r.shell.Enabled {
		return nil
	}
	return []string{"Bash"}
}

func (r *Runner) shellEnv(id string) []string {
	if !r.shell.Enabled {
		return nil
	}
	return []string{"CLAUDE_CODE_SHELL_PREFIX=" + r.shellScriptPath(id)}
}

// hookTimeout bounds a hook call, which waits for an approval when a rule
// asks for one.
const hookTimeout = time.Hour

// shellHooks is the settings' hooks block: a PreToolUse hook on every tool
// that the server answers; see RunnerHookHandler.
func (r *Runner) shellHooks(id string) map[string]any {
	if r.hookURL == "" {
		return nil
	}
	cmd := strings.Join([]string{
		shellQuote(r.shellExe), "hook", "pre-tool-use",
		"--url", shellQuote(r.hookURL),
		"--token-file", shellQuote(r.hookTokenPath(id)),
	}, " ")
	return map[string]any{
		"PreToolUse": []any{map[string]any{
			"matcher": "*",
			"hooks":   []any{map[string]any{"type": "command", "command": cmd, "timeout": int(hookTimeout / time.Second)}},
		}},
	}
}

const (
	gateBeforeUsage = "Blocked: ARTEX checks this session's usage limits before it runs shell commands or ARTEX tools that change state, and claude reports them only after the session's first tool result. Run the call again."
	gateHeld        = "Blocked: this session started over a wrap-up threshold and is paused until the operator chooses whether to proceed."
	// usageGrace is how long the gate waits, after the first tool result,
	// for the usage reading claude sends right after it, if it sends one.
	usageGrace = 2 * time.Second
)

// usageGate is why a conversation may not run a shell command or a
// state-changing ARTEX tool yet, or empty. Before its process reports a
// tool result, claude has sent no usage reading, so a call could act in a
// session the runner would hold; one that is being held may not act at
// all. Without readings, as with an API key, only the first call waits for
// a tool result.
func (r *Runner) usageGate(ctx context.Context, id string) string {
	w := r.wrapup
	if w == nil || !tools.WrapupAutomatic {
		return ""
	}
	r.mu.Lock()
	rc := r.processes[id]
	r.mu.Unlock()
	if rc == nil {
		return ""
	}
	if !rc.readUsage.Load() {
		if !rc.toolResulted.Load() {
			return gateBeforeUsage
		}
		t := time.NewTimer(usageGrace)
		defer t.Stop()
		for !rc.readUsage.Load() {
			select {
			case <-ctx.Done():
				return gateBeforeUsage
			case <-t.C:
				// No reading came, so this session reports none; stop waiting.
				rc.readUsage.Store(true)
				return ""
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.holding[id] {
		return gateHeld
	}
	return ""
}

// chownWorkspace hands conversation id's workspace, dir, to the
// conversation's own executor ids, so its Bash commands can work there and
// no other conversation's can, and writes the wrapper that drops to them.
// What an earlier executor id in the range owned there, such as the single
// id every conversation shared before, moves to the new one.
func (r *Runner) chownWorkspace(id, dir string) error {
	if !r.shell.Drop {
		return nil
	}
	r.execMu.Lock()
	defer r.execMu.Unlock()
	off, err := r.execOffset(id)
	if err != nil {
		return err
	}
	uid, gid := r.shell.UID+off, r.shell.GID+off
	info, err := os.Lstat(dir) //nolint:gosec // dir is the workspace of a UUID-validated conversation id
	if err != nil {
		return err
	}
	if owner, ok := fileOwner(info); ok && owner != uid && owner >= r.shell.UID && owner < r.shell.UID+execIDRange {
		if err := migrateWorkspace(dir, owner, uid, gid); err != nil {
			return fmt.Errorf("move workspace %s from executor uid %d to %d: %w", id, owner, uid, err)
		}
	}
	if err := lchown(dir, uid, gid); err != nil {
		return err
	}
	if err := pycacheDir(pycachePrefix, dir, uid, gid, func(o int) bool { return o >= r.shell.UID && o < r.shell.UID+execIDRange }); err != nil {
		slog.Warn("no Python bytecode directory for the workspace; py_compile there will fail", "conversation", id, "err", err)
	}
	if r.shell.Accounts {
		if err := addExecAccount(passwdFile, groupFile, uid, gid, dir); err != nil {
			return fmt.Errorf("add the executor account: %w", err)
		}
	}
	drop := fmt.Sprintf("--drop %d %d ", uid, gid)
	if r.shell.NoNewPrivs {
		drop += "--no-new-privs "
	}
	return r.writeShellScript(id, drop)
}

// execIDTable records each conversation's offset from the executor base
// ids. Offsets are never reused, and 0, the id every conversation shared
// before, is never given out, so a workspace not yet moved off it stays out
// of every new conversation's reach.
type execIDTable struct {
	Next int            `json:"next"`
	IDs  map[string]int `json:"ids"`
}

// execOffset is conversation id's offset, allocating the next one on first
// use. The caller holds execMu.
func (r *Runner) execOffset(id string) (int, error) {
	if r.execIDs == nil {
		t, err := r.loadExecIDs()
		if err != nil {
			return 0, err
		}
		r.execIDs = t
	}
	t := r.execIDs
	if off, ok := t.IDs[id]; ok {
		return off, nil
	}
	if t.Next >= execIDRange {
		return 0, fmt.Errorf("all %d executor ids from ARTEX_EXEC_UID are taken", execIDRange-1)
	}
	t.IDs[id] = t.Next
	t.Next++
	data, err := json.Marshal(t)
	if err != nil {
		return 0, err
	}
	path := filepath.Join(r.dataDir, "chat-mcp", execIDsFile)
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil { //nolint:gosec // fixed name in the data dir
		return 0, err
	}
	if err := os.Rename(path+".tmp", path); err != nil { //nolint:gosec // fixed name in the data dir
		return 0, err
	}
	return t.IDs[id], nil
}

// execIDsOf is conversation id's executor uid and gid, or zeros when it has
// none.
func (r *Runner) execIDsOf(id string) (int, int) {
	r.execMu.Lock()
	defer r.execMu.Unlock()
	if r.execIDs == nil {
		t, err := r.loadExecIDs()
		if err != nil {
			return 0, 0
		}
		r.execIDs = t
	}
	off, ok := r.execIDs.IDs[id]
	if !ok {
		return 0, 0
	}
	return r.shell.UID + off, r.shell.GID + off
}

// loadExecIDs reads the table. A workspace it has no record of that an
// executor id in the range already owns keeps that id, so a lost or
// restored table neither hands a live workspace's id to a new conversation
// nor moves the workspace.
func (r *Runner) loadExecIDs() (*execIDTable, error) {
	t := &execIDTable{}
	b, err := os.ReadFile(filepath.Join(r.dataDir, "chat-mcp", execIDsFile)) //nolint:gosec // fixed name in the data dir
	switch {
	case err == nil:
		if err := json.Unmarshal(b, t); err != nil {
			return nil, fmt.Errorf("read %s: %w", execIDsFile, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	if t.IDs == nil {
		t.IDs = map[string]int{}
	}
	t.Next = max(t.Next, 1)
	used := map[int]bool{}
	for _, off := range t.IDs {
		used[off] = true
		t.Next = max(t.Next, off+1)
	}
	entries, err := os.ReadDir(filepath.Join(r.dataDir, chatWorkspacesDir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if _, ok := t.IDs[e.Name()]; ok || !e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		owner, ok := fileOwner(info)
		off := owner - r.shell.UID
		if !ok || off < 1 || off >= execIDRange || used[off] {
			continue
		}
		t.IDs[e.Name()], used[off] = off, true
		t.Next = max(t.Next, off+1)
	}
	return t, nil
}

var lchown = os.Lchown

var pycachePrefix = tools.PythonPycachePrefix

var removeOldPycache = func(path string) {
	go func() {
		if err := os.RemoveAll(path); err != nil { //nolint:gosec // a leaf pycacheDir renamed aside below the root-owned prefix
			slog.Warn("removing an old Python bytecode directory failed", "path", path, "err", err)
		}
	}()
}

// pycacheDir gives the executor uid and gid a fresh, empty directory where
// Python's pycache prefix mirrors workspace dir, so py_compile on a
// workspace file works while the rest of the prefix, the prebuilt system
// modules included, stays root's. It is outside the workspace, so nothing
// unpacked there lands in it, and it is replaced on each start, so bytecode
// does not outlive the conversation's process. Without the prefix it does
// nothing.
//
// It runs as root, so it refuses what could make it remove or chown the
// system cache: a workspace reached through a symlink, a mirror directory
// that already holds a file (the system cache does, the directories made
// here never do), and an existing leaf no executor owns. The old leaf is
// renamed aside and removed in the background, which can take seconds.
func pycacheDir(prefix, dir string, uid, gid int, executorOwned func(int) bool) error {
	if fi, err := os.Lstat(prefix); err != nil || !fi.IsDir() {
		return nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(abs); err != nil {
		return err
	} else if real != abs {
		return fmt.Errorf("workspace %s is reached through a symlink", abs)
	}
	leaf := filepath.Join(prefix, abs)
	if err := checkPycacheMirror(prefix, filepath.Dir(leaf)); err != nil {
		return err
	}
	if fi, err := os.Lstat(leaf); err == nil { //nolint:gosec // leaf mirrors a UUID-validated conversation workspace below the root-owned prefix
		owner, ok := fileOwner(fi)
		if !fi.IsDir() || !ok || !executorOwned(owner) {
			return fmt.Errorf("%s exists and no executor owns it", leaf)
		}
		var b [8]byte
		_, _ = rand.Read(b[:])
		old := filepath.Join(filepath.Dir(leaf), "."+filepath.Base(leaf)+".old-"+hex.EncodeToString(b[:]))
		if err := os.Rename(leaf, old); err != nil { //nolint:gosec // leaf mirrors a UUID-validated conversation workspace below the root-owned prefix
			return err
		}
		removeOldPycache(old)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(leaf), 0o711); err != nil { //nolint:gosec // traverse only, as for the workspaces, so no executor lists conversation ids
		return err
	}
	if err := os.Mkdir(leaf, 0o700); err != nil { //nolint:gosec // leaf mirrors a UUID-validated conversation workspace below the root-owned prefix
		return err
	}
	return lchown(leaf, uid, gid)
}

// checkPycacheMirror refuses a mirror directory, or one above it below
// prefix, that is not a plain directory or that holds files, since the
// system cache does and the directories pycacheDir makes never do.
func checkPycacheMirror(prefix, mirror string) error {
	rel, err := filepath.Rel(prefix, mirror)
	if err != nil {
		return err
	}
	p := prefix
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		p = filepath.Join(p, part)
		entries, err := os.ReadDir(p) //nolint:gosec // a mirror directory below the root-owned prefix
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi, err := os.Lstat(p); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", p)
		}
		for _, e := range entries {
			if !e.IsDir() {
				return fmt.Errorf("%s holds files, so it is not one of the executors' directories", p)
			}
		}
	}
	return nil
}

// sweepPycacheAside removes the leaves pycacheDir renamed aside for any
// conversation below workspaces whose removal a crash or restart cut short.
func sweepPycacheAside(prefix, workspaces string) {
	if fi, err := os.Lstat(prefix); err != nil || !fi.IsDir() {
		return
	}
	abs, err := filepath.Abs(workspaces)
	if err != nil {
		return
	}
	if real, err := filepath.EvalSymlinks(abs); err != nil || real != abs {
		return
	}
	mirror := filepath.Join(prefix, abs)
	if err := checkPycacheMirror(prefix, mirror); err != nil {
		slog.Warn("not sweeping old Python bytecode directories", "err", err)
		return
	}
	entries, _ := os.ReadDir(mirror) //nolint:gosec // a mirror directory below the root-owned prefix
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), ".") && strings.Contains(e.Name(), ".old-") {
			removeOldPycache(filepath.Join(mirror, e.Name()))
		}
	}
}

// migrateWorkspace gives everything below dir that uid from owns to uid and
// gid. It never follows a symlink, and leaves what anyone else owns, such as
// a hard link to a file outside, alone.
func migrateWorkspace(dir string, from, uid, gid int) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error { //nolint:gosec // dir is a conversation workspace
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if owner, ok := fileOwner(info); ok && owner == from {
			return lchown(path, uid, gid)
		}
		return nil
	})
}

var (
	passwdFile = "/etc/passwd"
	groupFile  = "/etc/group"
)

// addExecAccount adds a passwd entry for uid, with home as its home
// directory, and a group entry for gid, unless either id has one.
func addExecAccount(passwd, group string, uid, gid int, home string) error {
	line := fmt.Sprintf("artex-exec-%d:x:%d:%d:ARTEX chat executor:%s:/sbin/nologin", uid, uid, gid, home)
	if err := appendAccount(passwd, uid, line); err != nil {
		return err
	}
	return appendAccount(group, gid, fmt.Sprintf("artex-exec-%d:x:%d:", gid, gid))
}

func appendAccount(path string, id int, line string) error {
	b, err := os.ReadFile(path) //nolint:gosec // /etc/passwd or /etc/group
	if err != nil {
		return err
	}
	want := strconv.Itoa(id)
	for l := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) > 2 && f[2] == want {
			return nil
		}
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		line = "\n" + line
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // /etc/passwd or /etc/group
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var (
	urlTarget      = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s'"<>|;&()]+`)
	ipv4Target     = regexp.MustCompile(`(?:^|[^\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2})|-(\d{1,3}))?`)
	hostPortTarget = regexp.MustCompile(`(?i)(?:^|[^\w.@/-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]):(\d{1,5})\b`)
)

// shellCommand is a Bash command the gate checks, with the command lines
// nested in it, the workspace scripts it runs, the targets of the config
// files it names and all the targets it names, found once for both the
// target and the risk check. reads counts the files the gate tried to read
// for it, and tooManyReads is set when one more was wanted past
// maxGateReads; hostsLimited is set when its ssh config, nested command
// lines or brace expansions go past what the gate follows, and stdinUnread
// when a shell in it reads a script on standard input that the gate cannot
// see.
type shellCommand struct {
	cmd          string
	ws           Workspace
	lines        []string
	scripts      []gateScript
	cfgTargets   []string
	found        []string
	reads        int
	tooManyReads bool
	hostsLimited bool
	stdinUnread  bool
}

func newShellCommand(cmd string, ws Workspace) shellCommand {
	c := shellCommand{cmd: cmd, ws: ws}
	c.lines = c.commandLines()
	c.scripts = c.executedScripts()
	c.cfgTargets = c.configFileTargets()
	c.found = c.findTargets()
	return c
}

// targets lists the distinct network targets a shell command names: the
// host of each URL, IPv4 addresses, both ends of IPv4 CIDRs and of last-octet
// ranges (10.0.0.1-50), the host of host:port, the bare host names given
// to network tools such as nmap, dig and ssh, the remote operands of scp,
// sftp and rsync, and the hosts in the ssh config files they load, in the
// command and in the workspace scripts it runs. A bare word elsewhere is not
// read as a target, since a file name such as x.py is a valid one. This sees
// only what the command and its scripts declare; a program can still connect
// to a host it was not given. It stops collecting past maxScopeTargets, so a
// longer list means more than the gate checks.
func (c shellCommand) targets() []string {
	return c.found
}

func (c *shellCommand) findTargets() []string {
	var out []string
	seen := map[string]bool{}
	add := func(t string) {
		t = strings.ToLower(strings.TrimSuffix(t, "."))
		if t == "" || seen[t] || len(out) > maxScopeTargets {
			return
		}
		if a, err := netip.ParseAddr(t); err == nil && a.IsUnspecified() {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	hosts := hostScan{ws: c.ws, add: add, read: func(path string) ([]byte, bool) {
		return c.readFile(path, false)
	}}
	for _, l := range c.lines {
		extractTargets(l, add)
		extractTargets(unquotedCommand(l), add)
	}
	hosts.command(c.cmd)
	for _, t := range c.cfgTargets {
		add(t)
	}
	for _, s := range c.scripts {
		extractTargets(s.text, add)
		extractTargets(unquotedCommand(s.text), add)
		hosts.command(s.text)
	}
	hosts.canonicalHosts()
	c.hostsLimited = c.hostsLimited || hosts.limited
	return out
}

// extractTargets applies the URL, IPv4 and host:port regexes to s, calling
// add for each target found. It does not inspect config files.
func extractTargets(s string, add func(string)) {
	for _, m := range urlTarget.FindAllString(s, -1) {
		if u, err := url.Parse(m); err == nil {
			add(u.Hostname())
		}
	}
	for _, loc := range ipv4Target.FindAllStringSubmatchIndex(s, -1) {
		if end := loc[1]; end < len(s) && (s[end] == '.' || s[end] == '_' || isAlnum(s[end])) {
			continue
		}
		m := make([]string, 4)
		for i := range m {
			if loc[2*i] >= 0 {
				m[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		a, err := netip.ParseAddr(m[1])
		if err != nil {
			continue
		}
		switch {
		case m[2] != "":
			bits, _ := strconv.Atoi(m[2])
			p, err := a.Prefix(bits)
			if err != nil {
				add(a.String())
				continue
			}
			add(p.Addr().String())
			add(lastAddr(p).String())
		case m[3] != "":
			add(a.String())
			last, err := strconv.Atoi(m[3])
			if err == nil && last <= 255 {
				b := a.As4()
				b[3] = byte(last)
				add(netip.AddrFrom4(b).String())
			}
		default:
			add(a.String())
		}
	}
	for _, m := range hostPortTarget.FindAllStringSubmatch(s, -1) {
		if port, err := strconv.Atoi(m[2]); err == nil && port > 0 && port <= 65535 {
			add(m[1])
		}
	}
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := 32 - p.Bits()
	for i := 3; i >= 0 && host > 0; i-- {
		n := min(host, 8)
		b[i] |= byte(1<<n - 1)
		host -= n
	}
	return netip.AddrFrom4(b)
}

const maxConfigFileSize = 1 << 20

const cfgPathVal = `(?:'([^']*)'|"([^"]*)"|(\S+))`

var (
	cfgAWSConfigFile  = regexp.MustCompile(`(?:^|[\s;|&(` + "`" + `])AWS_CONFIG_FILE=` + cfgPathVal)
	cfgAWSCredsFile   = regexp.MustCompile(`(?:^|[\s;|&(` + "`" + `])AWS_SHARED_CREDENTIALS_FILE=` + cfgPathVal)
	cfgAWSConfigFlag  = regexp.MustCompile(`\baws\b[^;|&]*--config\s+` + cfgPathVal)
	cfgKubeconfigEnv  = regexp.MustCompile(`(?:^|[\s;|&(` + "`" + `])KUBECONFIG=` + cfgPathVal)
	cfgKubeconfigFlag = regexp.MustCompile(`--kubeconfig(?:=|\s+)` + cfgPathVal)
)

var (
	awsEndpointRe = regexp.MustCompile(`(?i)^\s*endpoint_url\s*=\s*(\S+)`)
	awsCredProcRe = regexp.MustCompile(`(?i)^\s*credential_process\s*=\s*(.+)`)
	kubeServerRe  = regexp.MustCompile(`(?i)^\s*server:\s*(\S+)`)
	kubeCommandRe = regexp.MustCompile(`(?i)^\s*command:\s*(.+)`)
)

type cfgFilePattern struct {
	re    *regexp.Regexp
	parse func([]byte) []string
}

var cfgFilePatterns = []cfgFilePattern{
	{cfgAWSConfigFile, parseAWSConfig},
	{cfgAWSCredsFile, parseAWSConfig},
	{cfgAWSConfigFlag, parseAWSConfig},
	{cfgKubeconfigEnv, parseKubeconfig},
	{cfgKubeconfigFlag, parseKubeconfig},
}

// configFileTargets reads config files referenced by cmd and the command
// lines nested in it, a relative path resolved against the workspace's Cwd,
// and extracts their network targets.
// It is best-effort: a file that does not exist or cannot be read, as the
// conversation's executor when the runner drops privileges, is silently
// skipped, so the deny reason never shows what the agent could not read.
func (c *shellCommand) configFileTargets() []string {
	var targets []string
	seen := map[string]bool{}
	for _, p := range cfgFilePatterns {
		for _, line := range c.lines {
			for _, path := range matchConfigPaths(p.re, line) {
				path = c.ws.path(path)
				if seen[path] {
					continue
				}
				seen[path] = true
				data, ok := c.readFile(path, false)
				if !ok {
					continue
				}
				targets = append(targets, p.parse(data)...)
			}
		}
	}
	return targets
}

func matchConfigPaths(re *regexp.Regexp, cmd string) []string {
	var paths []string
	for _, m := range re.FindAllStringSubmatch(cmd, -1) {
		for _, s := range m[1:] {
			if s != "" {
				paths = append(paths, s)
				break
			}
		}
	}
	return paths
}

func parseAWSConfig(data []byte) []string {
	var targets []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if m := awsEndpointRe.FindStringSubmatch(line); m != nil {
			if u, err := url.Parse(m[1]); err == nil && u.Hostname() != "" {
				targets = append(targets, u.Hostname())
			}
		}
		if m := awsCredProcRe.FindStringSubmatch(line); m != nil {
			extractTargets(strings.TrimSpace(m[1]), func(t string) {
				targets = append(targets, t)
			})
		}
	}
	return targets
}

func parseKubeconfig(data []byte) []string {
	var targets []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if m := kubeServerRe.FindStringSubmatch(line); m != nil {
			if u, err := url.Parse(strings.TrimSpace(m[1])); err == nil && u.Hostname() != "" {
				targets = append(targets, u.Hostname())
			}
		}
		if m := kubeCommandRe.FindStringSubmatch(line); m != nil {
			extractTargets(strings.TrimSpace(m[1]), func(t string) {
				targets = append(targets, t)
			})
		}
	}
	return targets
}

// SetUserConfig makes conversations load the user-level Claude Code
// configuration (settings, plugins, skills, CLAUDE.md) of the account the
// server runs as. Off, they load only the runner's own --settings.
func (r *Runner) SetUserConfig(on bool) {
	r.userConfig = on
}

// configArgs keeps every settings source but the runner's own --settings
// out of a conversation. Project and local settings are never loaded: they
// come from the workspace, which the conversation's shell can write, so a
// planted .claude/settings.json could add hooks or env, such as a shell
// prefix that undoes the privilege drop. Without user config, skills and
// commands are off too, since they come from the user's plugins.
func (r *Runner) configArgs() []string {
	if r.userConfig {
		return []string{"--setting-sources", "user"}
	}
	return []string{"--setting-sources", "", "--disable-slash-commands"}
}

func (r *Runner) configEnv() []string {
	if r.userConfig {
		return nil
	}
	return []string{"CLAUDE_CODE_DISABLE_CLAUDE_MDS=1"}
}
