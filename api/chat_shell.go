package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"syscall"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"gopkg.in/yaml.v3"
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
	cmd           string
	ws            Workspace
	lines         []string
	scripts       []gateScript
	cfgTargets    []string
	found         []string
	reads         int
	tooManyReads  bool
	hostsLimited  bool
	stdinUnread   bool
	cfgUnreadable string
	cfgLines      []string
	depth         int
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
	for _, l := range c.cfgLines {
		extractTargets(l, add)
		extractTargets(unquotedCommand(l), add)
		hosts.command(l)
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

// configTools maps the names a word may give kubectl, helm and aws to the
// config files they load.
var configTools = map[string]string{"kubectl": "kube", "helm": "kube", "aws": "aws", "awscli": "aws"}

// configVars are the variables that name a config file or the HOME the
// default ones are below.
var configVars = []string{"KUBECONFIG", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "HOME"}

// configScan gathers, over all the command lines and scripts of a command,
// the config files a kubectl, helm or aws in any of them may load. It only
// ever adds: every word that assigns a config variable, every config flag
// in a segment that names a tool, and the defaults below every HOME the
// tool may see, since the gate cannot model which of them reach the tool.
type configScan struct {
	tools  map[string]bool
	values []configValue
	seen   map[configValue]bool
	depth  int
	// unexported holds the variables a segment of plain assignments sets,
	// and exported those an export, declare -x or set -a hands to commands:
	// the aws CLI expands only what its environment holds.
	unexported, exported map[string]bool
	exportAll            bool
}

// configValue is a word that gives the variable name a value: the word as
// written, and the text before the value in what it expands to, such as
// KUBECONFIG= or --kubeconfig=.
type configValue struct {
	name, word, prefix string
}

func (s *configScan) add(v configValue) {
	if !s.seen[v] {
		s.seen[v] = true
		s.values = append(s.values, v)
	}
}

// segment gathers what seg adds.
func (s *configScan) segment(seg segment) {
	kube, aws := false, false
	for words := seg.words; len(words) > 0; {
		prog, args := simpleCommand(words)
		for _, n := range commandNames(prog) {
			kube = kube || configTools[n] == "kube"
			aws = aws || configTools[n] == "aws"
		}
		words = wrapped(prog, args)
	}
	for _, w := range seg.words {
		for _, t := range strings.FieldsFunc(w, func(r rune) bool {
			return r != '.' && r != '-' && r != '_' && (r >= 128 || !isAlnum(byte(r)))
		}) {
			if len(t) > 4 && strings.EqualFold(t[len(t)-4:], ".exe") {
				t = t[:len(t)-4]
			}
			kube = kube || configTools[t] == "kube"
			aws = aws || configTools[t] == "aws"
		}
	}
	s.tools["kube"] = s.tools["kube"] || kube
	s.tools["aws"] = s.tools["aws"] || aws
	flags := map[string]string{}
	if kube {
		flags["--kubeconfig"] = "--kubeconfig"
		flags["--server"] = "server"
		flags["-s"] = "server"
		flags["--kube-apiserver"] = "server"
	}
	if aws {
		flags["--config"] = "AWS_CONFIG_FILE"
	}
	s.chdirs(seg)
	s.writes(seg)
	s.exports(seg)
	// A -- that is not an option's value ends the tool's own options, so
	// the flags of a command it runs, such as kubectl exec's, are not its.
	// A tool named after it starts reading them again.
	stop, prev := false, ""
	for i, w := range seg.raw {
		plain, _ := wordValues(w, nil, nil)
		switch first := plain[0]; {
		case first == "--" && (!strings.HasPrefix(prev, "-") || strings.Contains(prev, "=") || kubeBoolFlag(prev)):
			stop = true
		case slices.ContainsFunc(commandNames(first), func(n string) bool { return configTools[n] != "" }):
			stop = false
		}
		prev = plain[0]
		if !strings.ContainsAny(w, "=-") {
			continue
		}
		for _, p := range plain {
			// A word with blanks in it may be a command line env -S, watch
			// or su -c runs, which the tokenizer does not split.
			if text := strings.TrimPrefix(strings.TrimPrefix(p, "--split-string="), "-S"); strings.ContainsAny(text, " \t\n") && s.depth < maxHostScanNesting {
				s.depth++
				for _, inner := range shellPipeline(text) {
					s.segment(inner)
				}
				s.depth--
			}
			if name, _, ok := strings.Cut(p, "="); ok && slices.Contains(configVars, strings.TrimSuffix(name, "+")) {
				s.add(configValue{strings.TrimSuffix(name, "+"), w, name + "="})
			} else if ok && assignWord.MatchString(p) {
				s.add(configValue{"$" + name, w, name + "="})
			}
			if strings.HasPrefix(p, "KUBERNETES_SERVICE_HOST=") {
				s.add(configValue{"server", w, "KUBERNETES_SERVICE_HOST="})
			}
			if stop {
				continue
			}
			// -s with its value attached, told from a bundle such as -sh
			// by a value that looks like a host.
			if kube && len(p) > 2 && strings.HasPrefix(p, "-s") && p[2] != '=' && p[2] != '-' && strings.ContainsAny(p[2:], ".:") {
				s.add(configValue{"server", w, "-s"})
			}
			for flag, name := range flags {
				if strings.HasPrefix(p, flag+"=") {
					s.add(configValue{name, w, flag + "="})
				} else if p == flag && i+1 < len(seg.raw) {
					// A flag is not the server, but -user@host is: the - is
					// userinfo kubectl sends.
					if next, _ := wordValues(seg.raw[i+1], nil, nil); name == "server" && strings.HasPrefix(next[0], "-") && !strings.Contains(next[0], "@") {
						continue
					}
					s.add(configValue{name, seg.raw[i+1], ""})
				}
			}
		}
	}
}

// kubeBoolFlags are kubectl exec, run and attach flags that take no
// value, so a -- after one ends kubectl's options.
var kubeBoolFlags = map[string]bool{"--stdin": true, "--tty": true, "--quiet": true, "--rm": true, "--attach": true, "--leave-stdin-open": true, "--privileged": true, "--all-namespaces": true}

func kubeBoolFlag(w string) bool {
	if kubeBoolFlags[w] {
		return true
	}
	return len(w) > 1 && w[0] == '-' && w[1] != '-' && strings.Trim(w[1:], "itqA") == ""
}

// exports notes the variables seg sets without handing them to a command,
// and those it exports.
func (s *configScan) exports(seg segment) {
	plain := make([]string, len(seg.raw))
	for i, w := range seg.raw {
		vals, _ := wordValues(w, nil, nil)
		plain[i] = vals[0]
	}
	if len(plain) > 0 && !slices.ContainsFunc(plain, func(p string) bool { return !assignWord.MatchString(p) }) {
		for _, p := range plain {
			name, _, _ := strings.Cut(p, "=")
			s.unexported[strings.TrimSuffix(name, "+")] = true
		}
		return
	}
	if len(plain) == 0 {
		return
	}
	switch plain[0] {
	case "set":
		s.exportAll = s.exportAll || slices.ContainsFunc(plain[1:], func(p string) bool {
			return len(p) > 1 && p[0] == '-' && strings.Contains(p, "a")
		}) || slices.Contains(plain[1:], "allexport")
	case "export", "declare", "typeset":
		if plain[0] != "export" && !slices.ContainsFunc(plain[1:], func(p string) bool {
			return len(p) > 1 && p[0] == '-' && strings.Contains(p, "x")
		}) {
			return
		}
		for _, p := range plain[1:] {
			name, _, _ := strings.Cut(p, "=")
			s.exported[strings.TrimSuffix(name, "+")] = true
		}
	}
}

var writeRedirect = regexp.MustCompile(`^(?:[0-9]*|&)(?:>>?|>\|)`)

// writes gathers the files seg plainly writes, as write values: the target
// of a > or >> redirection, the files tee writes, the last operand of cp,
// mv, install or ln, and dd's of=.
func (s *configScan) writes(seg segment) {
	tee := false
	for i, w := range seg.raw {
		if m := writeRedirect.FindString(w); m != "" && !strings.HasPrefix(w[len(m):], "&") {
			if m != w {
				s.add(configValue{"write", w[len(m):], ""})
			} else if i+1 < len(seg.raw) {
				s.add(configValue{"write", seg.raw[i+1], ""})
			}
			continue
		}
		plain, _ := wordValues(w, nil, nil)
		switch base := filepath.Base(plain[0]); {
		case base == "tee":
			tee = true
		case base == "cp" || base == "mv" || base == "install" || base == "ln":
			if last := seg.raw[len(seg.raw)-1]; last != w && !strings.HasPrefix(last, "-") {
				name := "write"
				if strings.HasSuffix(last, "/") {
					name = "writedir"
				}
				s.add(configValue{name, last, ""})
			}
			for j := i + 1; j < len(seg.raw); j++ {
				o, _ := wordValues(seg.raw[j], nil, nil)
				switch op := o[0]; {
				case (op == "-t" || op == "--target-directory") && j+1 < len(seg.raw):
					s.add(configValue{"writedir", seg.raw[j+1], ""})
				case strings.HasPrefix(op, "--target-directory="):
					s.add(configValue{"writedir", seg.raw[j], "--target-directory="})
				case len(op) > 2 && strings.HasPrefix(op, "-t") && op[1] != '-':
					s.add(configValue{"writedir", seg.raw[j], "-t"})
				}
			}
		case strings.HasPrefix(plain[0], "of="):
			s.add(configValue{"write", w, "of="})
		case tee && !strings.HasPrefix(plain[0], "-"):
			s.add(configValue{"write", w, ""})
		}
	}
}

// written is the set of paths the write values name, each relative one
// below each of dirs, and the directories the writedir values name or a
// write value names that exists as one, any file below which the command
// may write.
func (s *configScan) written(homes, dirs []string) (files map[string]bool, into []string) {
	files = map[string]bool{}
	for _, v := range s.values {
		if v.name != "write" && v.name != "writedir" {
			continue
		}
		paths, _ := v.expand(homes, dirs, nil)
		for _, p := range paths {
			p = filepath.Clean(p)
			files[p] = true
			if fi, err := os.Stat(p); v.name == "writedir" || err == nil && fi.IsDir() {
				into = append(into, p)
			}
		}
	}
	return files, into
}

// writeOperator finds the redirections that write a file, read from the
// text, since the tokenizer may split >|, >&file, &> or &>> at its | or &,
// and may keep a > or >> that has no blank before it in the word.
var writeOperator = regexp.MustCompile(`(?:^|[^<>&|])[0-9]*(>\||>&|&>>?|<>|>>?)[ \t]*((?:'[^']*'|"[^"]*"|\\.|[^\s;&|<>()'"\\])+)`)

// textWrites gathers, as write values, the files text writes through the
// operators writeOperator finds, but not a >& onto a descriptor.
func (s *configScan) textWrites(text string) {
	for _, m := range writeOperator.FindAllStringSubmatch(text, -1) {
		if m[1] == ">&" && strings.Trim(m[2], "0123456789") == "" || m[2] == "-" {
			continue
		}
		s.add(configValue{"write", m[2], ""})
	}
}

// chdirs gathers the directories env -C or --chdir, or sudo -D or --chdir,
// in seg starts its command in, as dir values: each such option anywhere
// after an env or sudo word counts.
func (s *configScan) chdirs(seg segment) {
	letter := byte(0)
	for i, w := range seg.raw {
		p := w
		if strings.ContainsAny(w, "'\"\\$`") {
			vals, _ := wordValues(w, nil, nil)
			p = vals[0]
		}
		switch base := filepath.Base(p); {
		case base == "env":
			letter = 'C'
		case base == "sudo":
			letter = 'D'
		case letter == 0:
		case p == "--chdir" && i+1 < len(seg.raw):
			s.add(configValue{"dir", seg.raw[i+1], ""})
		case strings.HasPrefix(p, "--chdir="):
			s.add(configValue{"dir", w, "--chdir="})
		case len(p) > 1 && p[0] == '-' && p[1] != '-':
			k := strings.IndexByte(p, letter)
			switch {
			case k < 0:
			case k < len(p)-1:
				s.add(configValue{"dir", w, p[:k+1]})
			case i+1 < len(seg.raw):
				s.add(configValue{"dir", seg.raw[i+1], ""})
			}
		}
	}
}

// expand is what v gives its variable, with homes and dirs as in
// wordValues, each relative path resolved against each of dirs. vars, when
// not nil, is the aws CLI's own expansion of a ~ and of variables in an AWS
// config path, applied after the shell's.
func (v configValue) expand(homes, dirs []string, vars func(string) ([]string, bool, bool)) ([]string, bool) {
	words, known := wordValues(cutRedirect(v.word), homes, dirs)
	var out []string
	seen := map[string]bool{}
	for _, w := range words {
		w = strings.TrimPrefix(w, v.prefix)
		parts := []string{w}
		if v.name == "KUBECONFIG" {
			parts = strings.Split(w, ":")
		}
		if vars != nil {
			var ok bool
			parts, ok = awsExpand(w, homes, vars)
			known = known && ok
		}
		for _, p := range parts {
			if p == "" {
				continue
			}
			for _, d := range dirs {
				path := p
				if !filepath.IsAbs(p) && d != "" {
					path = filepath.Join(d, p)
				}
				if !seen[path] {
					seen[path] = true
					out = append(out, path)
				}
			}
		}
	}
	return out, known
}

// cutRedirect is w up to an unquoted < or > that starts a redirection, as
// in --kubeconfig=kc>out, which the tokenizer may keep in one word.
func cutRedirect(w string) string {
	var q byte
	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case q != 0:
			if c == q {
				q = 0
			} else if c == '\\' && q == '"' {
				i++
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"':
			q = c
		case (c == '<' || c == '>') && (i+1 == len(w) || w[i+1] != '('):
			return w[:i]
		}
	}
	return w
}

var awsVarRe = regexp.MustCompile(`\$(\w+|\{[^}]*\})`)

// awsExpand is what the aws CLI makes of the config path p, as Python's
// expanduser then expandvars do: a leading ~ as each of homes, and each
// $name or ${name} as each value vars gives it, and also as written when
// vars says the aws process may not have it. ok is false for a ~user or
// a variable vars does not know, or past maxWordValues values.
func awsExpand(p string, homes []string, vars func(string) ([]string, bool, bool)) ([]string, bool) {
	vals := []string{p}
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		vals = nil
		for _, h := range homes {
			vals = append(vals, h+p[1:])
		}
	case strings.HasPrefix(p, "~"):
		return vals, false
	}
	known := true
	var out []string
	for _, v := range vals {
		parts := []string{""}
		last := 0
		for _, m := range awsVarRe.FindAllStringSubmatchIndex(v, -1) {
			name := strings.Trim(v[m[2]:m[3]], "{}")
			values, ok, unset := vars(name)
			if unset {
				values = append(values[:len(values):len(values)], v[m[0]:m[1]])
			}
			if !ok || len(parts)*len(values) > maxWordValues {
				known = false
				continue
			}
			var next []string
			for _, p := range parts {
				for _, x := range values {
					next = append(next, p+v[last:m[0]]+x)
				}
			}
			parts, last = next, m[1]
		}
		for _, p := range parts {
			out = append(out, p+v[last:])
		}
	}
	return out, known
}

// varValues is what the command may give the variable name, for awsExpand:
// homes for HOME, dirs for PWD, and each value a word assigns it otherwise.
// ok is false when no word assigns it or a value has an expansion the gate
// does not resolve. unset is true when a plain assignment the command never
// exports sets it, so the aws process may not see it and leaves the
// reference as written.
func (s *configScan) varValues(name string, homes, dirs []string) (values []string, ok, unset bool) {
	switch name {
	case "HOME":
		return homes, true, false
	case "PWD":
		return dirs, true, false
	}
	known, found := true, false
	for _, v := range s.values {
		if v.name != "$"+name {
			continue
		}
		found = true
		words, ok := wordValues(v.word, homes, dirs)
		known = known && ok
		for _, w := range words {
			values = append(values, strings.TrimPrefix(w, v.prefix))
		}
	}
	return values, found && known, s.unexported[name] && !s.exported[name] && !s.exportAll
}

// maxWordValues bounds the values one word expands to for the gate.
const maxWordValues = 64

// wordValues is what word, as written, expands to as the gate reads it,
// by bash's rules: quotes and backslashes removed; a ~ at its start, or in
// an assignment after the = or an unquoted :, as each of homes; $HOME and
// ${HOME} as each of homes and $PWD, ${PWD}, $(pwd) and `pwd` as each of
// dirs, unquoted or in double quotes; an unquoted brace expansion as its
// words, besides the text as written. With no homes or dirs, those stay as
// written. known is false when word holds any other expansion, such as a
// <(...) process substitution, an unquoted glob, a brace expansion next to
// an expansion, or more than maxWordValues
// values, which the gate does not resolve; its text stays as written then.
func wordValues(word string, homes, dirs []string) ([]string, bool) {
	vals := []string{""}
	known, expanded, brace := true, false, false
	var pending strings.Builder
	lit := func(t string) {
		pending.WriteString(t)
	}
	flush := func() {
		for i := range vals {
			vals[i] += pending.String()
		}
		pending.Reset()
	}
	alt := func(text string, alts []string) {
		if len(alts) == 0 {
			lit(text)
			return
		}
		if len(vals)*len(alts) > maxWordValues {
			known = false
			lit(text)
			return
		}
		flush()
		expanded = true
		next := make([]string, 0, len(vals)*len(alts))
		for _, v := range vals {
			for _, a := range alts {
				next = append(next, v+a)
			}
		}
		vals = next
	}
	dollar := func(i int) int {
		for _, m := range []struct {
			text string
			alts []string
		}{{"${HOME}", homes}, {"$HOME", homes}, {"${PWD}", dirs}, {"$PWD", dirs}, {"$(pwd)", dirs}, {"`pwd`", dirs}} {
			rest, ok := strings.CutPrefix(word[i:], m.text)
			if ok && (rest == "" || !strings.HasPrefix(m.text, "$") || strings.ContainsAny(m.text, "})") || !isNameByte(rest[0])) {
				alt(m.text, m.alts)
				return i + len(m.text) - 1
			}
		}
		end := expansionEnd(word, i)
		if end == i+1 && word[i] == '$' {
			lit("$")
			return i
		}
		known = false
		lit(word[i:end])
		return end - 1
	}
	assign := assignWord.MatchString(word)
	eq := strings.IndexByte(word, '=')
	q, colon := byte(0), false
	for i := 0; i < len(word); i++ {
		c := word[i]
		tilde := q == 0 && (i == 0 || assign && (i == eq+1 || colon))
		colon = false
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			} else {
				lit(word[i : i+1])
			}
		case q == '"' && c == '"':
			q = 0
		case c == '\\' && i+1 < len(word) && (q == 0 || strings.IndexByte("$`\"\\\n", word[i+1]) >= 0):
			i++
			if word[i] != '\n' {
				lit(word[i : i+1])
			}
		case c == '$' || c == '`':
			if q == 0 && strings.HasPrefix(word[i:], "$'") {
				known = false
				end := strings.IndexByte(word[i+2:], '\'')
				if end < 0 {
					end = len(word) - i - 2
				}
				lit(word[i:min(i+3+end, len(word))])
				i += 2 + end
				continue
			}
			if q == 0 && strings.HasPrefix(word[i:], "$\"") {
				q = '"'
				i++
				continue
			}
			i = dollar(i)
		case q == '"':
			lit(word[i : i+1])
		case c == '\'' || c == '"':
			q = c
		case c == '~' && tilde:
			name := word[i+1:]
			if j := strings.IndexAny(name, "/:"); j >= 0 && (name[j] == '/' || assign) {
				name = name[:j]
			}
			switch name {
			case "":
				alt("~", homes)
			case "+":
				alt("~+", dirs)
			default:
				known = false
				lit("~" + name)
			}
			i += len(name)
		case strings.IndexByte("*?[()", c) >= 0:
			known = false
			lit(word[i : i+1])
		default:
			brace = brace || c == '{'
			colon = c == ':'
			lit(word[i : i+1])
		}
	}
	flush()
	if q != 0 {
		known = false
	}
	if brace && len(vals) == 1 {
		if expanded {
			return vals, false
		}
		more, ok := braceExpand(vals[0], maxWordValues)
		for _, m := range more {
			if !slices.Contains(vals, m) {
				vals = append(vals, m)
			}
		}
		known = known && ok
	}
	return vals, known
}

func isNameByte(c byte) bool {
	return c == '_' || isAlnum(c)
}

// expansionEnd is the end of the $ or ` expansion at word[i]: a $(...) or
// ${...} to its closing bracket, a backtick to the next, a $name to its last
// name character, and $ and one other character for a special parameter.
// A $ before anything else is a lone $, which ends at i+1.
func expansionEnd(word string, i int) int {
	if word[i] == '`' {
		if j := strings.IndexByte(word[i+1:], '`'); j >= 0 {
			return i + j + 2
		}
		return len(word)
	}
	if i+1 >= len(word) {
		return i + 1
	}
	switch c := word[i+1]; {
	case c == '(' || c == '{':
		closer := byte(')')
		if c == '{' {
			closer = '}'
		}
		depth := 0
		for j := i + 1; j < len(word); j++ {
			switch word[j] {
			case c:
				depth++
			case closer:
				if depth--; depth == 0 {
					return j + 1
				}
			}
		}
		return len(word)
	case isNameByte(c) && (c < '0' || c > '9'):
		j := i + 1
		for j < len(word) && isNameByte(word[j]) {
			j++
		}
		return j
	case strings.IndexByte("0123456789@*#?$!-", c) >= 0:
		return i + 2
	}
	return i + 1
}

// configFileTargets reads the config files a kubectl, helm or aws in the
// command, the command lines nested in it or the scripts it runs may load,
// and extracts their network targets: every file any word names with
// KUBECONFIG, AWS_CONFIG_FILE or AWS_SHARED_CREDENTIALS_FILE, or with
// --kubeconfig or aws --config next to a word that names the tool,
// wherever it sits, a relative path resolved against the workspace's Cwd,
// and always each tool's defaults below every directory that may be its
// HOME: each HOME any word assigns, the directory the command starts in,
// below both Cwd and Root, which the agent and whatever it unpacks there
// can write, and the server user's home when commands keep the server's
// user. A file that does not exist is skipped and does not count against
// the read cap. A file that exists but that the gate cannot read, as the
// conversation's executor when the runner drops privileges, or that is too
// large, not a regular file, or not a kubeconfig it can read, or a path
// the gate cannot expand, sets cfgUnreadable, which blocks the command.
func (c *shellCommand) configFileTargets() []string {
	s := configScan{tools: map[string]bool{}, seen: map[configValue]bool{}, unexported: map[string]bool{}, exported: map[string]bool{}}
	texts := slices.Clone(c.lines)
	for _, sc := range c.scripts {
		texts = append(texts, sc.text)
	}
	var targets []string
	seen, scriptSeen := map[string]bool{}, map[string]bool{}
	start := c.ws.Cwd
	if start == "" {
		start, _ = os.Getwd()
	}
	var dirs []string
	block := func(word string) {
		if c.cfgUnreadable == "" {
			c.cfgUnreadable = word
		}
	}
	var homes []string
	var written map[string]bool
	var writtenDirs []string
	read := func(path string, parse func([]byte) (configRefs, error)) {
		if seen[path] {
			return
		}
		if !exists(path) {
			// The command may write it before the tool reads it.
			clean := filepath.Clean(path)
			if written[clean] || slices.ContainsFunc(writtenDirs, func(d string) bool { return strings.HasPrefix(clean, d+string(filepath.Separator)) }) {
				block(path)
			}
			return
		}
		seen[path] = true
		data, ok := c.readFile(path, false)
		if !ok {
			if !c.tooManyReads && unreadableConfig(path) {
				block(path)
			}
			return
		}
		refs, err := parse(data)
		if err != nil {
			block(path)
		}
		targets = append(targets, refs.targets...)
		for _, l := range refs.commands {
			targets = append(targets, c.configCommand(l)...)
			texts = append(texts, c.configScripts(l, filepath.Dir(path), scriptSeen)...)
		}
	}
	named := func(name string, parse func([]byte) (configRefs, error)) {
		for _, v := range s.values {
			if v.name != name {
				continue
			}
			var vars func(string) ([]string, bool, bool)
			if strings.HasPrefix(name, "AWS_") {
				vars = func(n string) ([]string, bool, bool) { return s.varValues(n, homes, dirs) }
			}
			paths, ok := v.expand(homes, dirs, vars)
			if !ok {
				block(v.word)
			}
			for _, p := range paths {
				read(p, parse)
			}
		}
	}
	defaultFiles := func(def string, parse func([]byte) (configRefs, error)) {
		if c.ws.Root == "" {
			return
		}
		for _, h := range homes {
			read(filepath.Join(h, def), parse)
		}
		if strings.HasPrefix(def, ".aws/") {
			// With HOME unset and no account entry, Python leaves ~ as it is,
			// so the aws CLI reads a directory named ~ below where it starts.
			for _, d := range dirs {
				read(filepath.Join(d, "~", def), parse)
			}
		}
	}
	// Each round reads the files of the tools found so far; the commands
	// and scripts those files run may name another tool, read in the next.
	done := map[string]bool{}
	for scanned := 0; ; {
		for _, text := range texts[scanned:] {
			for _, seg := range shellPipeline(text) {
				s.segment(seg)
			}
			s.textWrites(text)
		}
		scanned = len(texts)
		dirs = s.dirs(start, c.defaultHomes(), block)
		homes = s.homes(c.defaultHomes(), dirs, block)
		written, writtenDirs = s.written(homes, dirs)
		switch {
		case s.tools["kube"] && !done["kube"]:
			done["kube"] = true
			targets = append(targets, s.servers(homes, dirs, block)...)
			named("KUBECONFIG", parseKubeconfig)
			named("--kubeconfig", parseKubeconfig)
			defaultFiles(".kube/config", parseKubeconfig)
		case s.tools["aws"] && !done["aws"]:
			done["aws"] = true
			named("AWS_CONFIG_FILE", parseAWSConfig)
			named("AWS_SHARED_CREDENTIALS_FILE", parseAWSConfig)
			defaultFiles(".aws/config", parseAWSConfig)
			defaultFiles(".aws/credentials", parseAWSConfig)
			defaultFiles(".aws/cli/alias", parseAWSAlias)
		default:
			return targets
		}
	}
}

// dirs are the directories a tool may start in: start, where the command
// does, and each that a dir value names, resolved against start.
func (s *configScan) dirs(start string, homes []string, block func(string)) []string {
	dirs := []string{start}
	seen := map[string]bool{start: true}
	for _, v := range s.values {
		if v.name != "dir" {
			continue
		}
		words, known := wordValues(v.word, homes, []string{start})
		if !known {
			block(v.word)
			continue
		}
		for _, w := range words {
			d := strings.TrimPrefix(w, v.prefix)
			if !filepath.IsAbs(d) && start != "" {
				d = filepath.Join(start, d)
			}
			if !seen[d] {
				seen[d] = true
				dirs = append(dirs, d)
			}
		}
	}
	return dirs
}

// homes are the directories that may be a tool's HOME: defaults, dirs and
// every HOME a word assigns.
func (s *configScan) homes(defaults, dirs []string, block func(string)) []string {
	var homes []string
	seen := map[string]bool{}
	add := func(h string) {
		if !seen[h] {
			seen[h] = true
			homes = append(homes, h)
		}
	}
	for _, h := range defaults {
		add(h)
	}
	for _, d := range dirs {
		add(d)
	}
	for _, v := range s.values {
		if v.name != "HOME" {
			continue
		}
		paths, ok := v.expand(homes, dirs, nil)
		if !ok {
			block(v.word)
		}
		for _, p := range paths {
			add(p)
		}
	}
	return homes
}

// servers are the hosts the server words name.
func (s *configScan) servers(homes, dirs []string, block func(string)) []string {
	var out []string
	for _, v := range s.values {
		if v.name != "server" {
			continue
		}
		words, known := wordValues(v.word, homes, dirs)
		if !known {
			block(v.word)
			continue
		}
		for _, w := range words {
			if h, ok := kubeServerHost(strings.TrimPrefix(w, v.prefix)); ok {
				out = append(out, h)
			}
		}
	}
	return out
}

// maxConfigNesting bounds how deep the command lines config files run, and
// the config files those load, are followed; past it the gate blocks.
const maxConfigNesting = 4

// configCommand runs the gate's reading of a typed command over line, a
// command line a config file has its tool run, so that the command lines
// nested in it, the scripts it runs and the config files it names count as
// the command's own, and returns the targets of those config files.
func (c *shellCommand) configCommand(line string) []string {
	if c.depth >= maxConfigNesting {
		c.hostsLimited = true
		return nil
	}
	sub := shellCommand{cmd: line, ws: c.ws, depth: c.depth + 1, reads: c.reads}
	sub.lines = sub.commandLines()
	sub.scripts = sub.executedScripts()
	sub.cfgTargets = sub.configFileTargets()
	c.reads = sub.reads
	c.tooManyReads = c.tooManyReads || sub.tooManyReads
	c.hostsLimited = c.hostsLimited || sub.hostsLimited
	c.stdinUnread = c.stdinUnread || sub.stdinUnread
	if c.cfgUnreadable == "" {
		c.cfgUnreadable = sub.cfgUnreadable
	}
	c.cfgLines = append(append(c.cfgLines, sub.lines...), sub.cfgLines...)
	c.scripts = append(c.scripts, sub.scripts...)
	return sub.cfgTargets
}

// configScripts reads the workspace scripts a command line a config file
// runs names, a relative path resolved against both the starting directory
// and the config file's directory dir, as kubectl resolves an exec plugin's,
// adds them to c.scripts and returns their text.
func (c *shellCommand) configScripts(line, dir string, seen map[string]bool) []string {
	var texts []string
	for _, seg := range shellPipeline(line) {
		for _, script := range scriptArgs(simpleCommand(seg.words)) {
			paths := c.scriptPaths(script)
			if !filepath.IsAbs(script) {
				paths = append(paths, c.scriptPaths(filepath.Join(dir, script))...)
			}
			for _, p := range paths {
				if seen[p] || !exists(p) {
					continue
				}
				seen[p] = true
				data, ok := c.readFile(p, true)
				if !ok || slices.Contains(data, 0) {
					continue
				}
				text := scriptText(data)
				c.scripts = append(c.scripts, gateScript{name: script, text: text})
				texts = append(texts, text)
			}
		}
	}
	return texts
}

// defaultHomes are the directories a command's HOME may be when it sets
// none: the directory it starts in, below both Cwd and Root, and the server
// user's home when commands run as the server's user.
func (c *shellCommand) defaultHomes() []string {
	var homes []string
	if !c.ws.Drop {
		if h, err := os.UserHomeDir(); err == nil {
			homes = append(homes, h)
		}
	}
	for _, h := range []string{c.ws.Cwd, c.ws.Root} {
		if h != "" && !slices.Contains(homes, h) {
			homes = append(homes, h)
		}
	}
	return homes
}

// unreadableConfig reports whether path, which the gate failed to read,
// is a file a tool can still read. A path that does not exist, a
// directory and /dev/null hold no config; a link to /dev/null, such as
// /dev/stdin, may be another file in the tool's process.
func unreadableConfig(path string) bool {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return false
	}
	if err != nil {
		return true
	}
	if fi.IsDir() {
		return false
	}
	return filepath.Clean(path) != os.DevNull
}

// parseAWSConfig reads the endpoint_url and credential_process values of
// an AWS config or credentials file; a credential_process is a command line
// the tool runs, whose targets the gate reads as it reads the command's.
func parseAWSConfig(data []byte) (configRefs, error) {
	var refs configRefs
	iniValues(data, func(key, value string) {
		switch strings.ToLower(key) {
		case "endpoint_url":
			if f := strings.Fields(value); len(f) > 0 {
				if h, ok := kubeServerHost(f[0]); ok {
					refs.targets = append(refs.targets, h)
				}
			}
		case "credential_process":
			if value != "" {
				refs.commands = append(refs.commands, value)
			}
		}
	})
	return refs, nil
}

// iniValues calls fn with each key and value of an INI file as botocore
// reads one, in one pass: = or : between key and value, and a value
// continued on the indented lines below its key. An indented line that
// itself reads as a key, as in a nested section such as s3 =, is also
// passed on its own.
func iniValues(data []byte, fn func(key, value string)) {
	key := ""
	var value strings.Builder
	open := false
	flush := func() {
		if open {
			fn(key, strings.TrimSpace(value.String()))
		}
		open = false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		indented := trimmed != "" && line[0] != trimmed[0]
		if indented {
			if open {
				value.WriteString("\n")
				value.WriteString(line)
			}
			if k, v, ok := iniKey(trimmed); ok {
				fn(k, v)
			}
			continue
		}
		flush()
		if k, v, ok := iniKey(trimmed); ok {
			key, open = k, true
			value.Reset()
			value.WriteString(v)
		}
	}
	flush()
}

// parseAWSAlias reads the aliases of an aws CLI alias file as the command
// lines they run: one that starts with ! as a shell command line, and any
// other as the aws command it stands for.
func parseAWSAlias(data []byte) (configRefs, error) {
	var refs configRefs
	iniValues(data, func(_, value string) {
		switch {
		case strings.HasPrefix(value, "!"):
			refs.commands = append(refs.commands, value[1:])
		case value != "":
			refs.commands = append(refs.commands, "aws "+value)
		}
	})
	return refs, nil
}

// iniKey splits an INI line at its first = or :.
func iniKey(line string) (key, value string, ok bool) {
	i := strings.IndexAny(line, "=:")
	if i <= 0 || line[0] == '[' {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
}

// configRefs is what a config file points a tool at: the network targets
// it names and the command lines it has the tool run.
type configRefs struct {
	targets  []string
	commands []string
}

// parseKubeconfig reads the fields of a kubeconfig that name hosts kubectl
// reaches, wherever they sit in the file, since a key the gate would skip
// by its place or a repeat may still be the one kubectl reads: each server,
// proxy-url and idp-issuer-url, each auth provider's config values, and
// each exec plugin's command, args and env values. Keys match ignoring
// case, which reads more than kubectl's case-sensitive decoding does, and
// every document of the file counts. A file that is not YAML is an error,
// since the gate cannot tell what kubectl makes of it.
func parseKubeconfig(data []byte) (configRefs, error) {
	var k kubeconfigScan
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return configRefs{}, err
		}
		k.walk(&doc)
	}
	return configRefs{k.targets, k.commands}, k.err
}

// maxKubeconfigAliases bounds the aliases and merge keys the gate follows
// inside a kubeconfig's exec fields, where they may nest, so that a file
// cannot make it expand them exponentially.
const maxKubeconfigAliases = 1 << 12

// kubeconfigScan walks the nodes of a kubeconfig once each. An anchor is
// walked where it is defined, so an alias adds nothing to the walk and is
// not followed, other than inside a field the gate reads, up to
// maxKubeconfigAliases of them.
type kubeconfigScan struct {
	targets  []string
	commands []string
	aliases  int
	err      error
}

func (k *kubeconfigScan) walk(n *yaml.Node) {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, _ := k.scalar(n.Content[i])
			k.field(key, n.Content[i+1])
		}
	}
	for _, c := range n.Content {
		k.walk(c)
	}
}

func (k *kubeconfigScan) field(key string, v *yaml.Node) {
	switch {
	case strings.EqualFold(key, "server"), strings.EqualFold(key, "proxy-url"), strings.EqualFold(key, "idp-issuer-url"):
		if s, ok := k.scalar(v); ok && s != "" {
			h, ok := kubeServerHost(s)
			if !ok {
				k.err = fmt.Errorf("%s %q names no host", key, s)
				return
			}
			k.targets = append(k.targets, h)
		}
	case strings.EqualFold(key, "exec"):
		for _, f := range []string{"command", "args", "env"} {
			for _, x := range k.fields(v, f) {
				k.text(x)
			}
		}
		k.execCommand(v)
	case strings.EqualFold(key, "auth-provider"):
		for _, x := range k.fields(v, "config") {
			k.text(x)
			for _, p := range k.fields(x, "cmd-path") {
				if path, ok := k.scalar(p); ok && path != "" {
					line := shellQuote(path)
					for _, a := range k.fields(x, "cmd-args") {
						if args, ok := k.scalar(a); ok {
							line += " " + args
						}
					}
					k.commands = append(k.commands, line)
				}
			}
		}
	}
}

// execCommand adds the command line an exec plugin runs, its env values
// assigned in front, for each command the exec mapping v gives.
func (k *kubeconfigScan) execCommand(v *yaml.Node) {
	var words []string
	for _, e := range k.fields(v, "env") {
		e, ok := k.follow(e)
		if !ok {
			return
		}
		for _, item := range e.Content {
			for _, n := range k.fields(item, "name") {
				name, _ := k.scalar(n)
				for _, x := range k.fields(item, "value") {
					if value, ok := k.scalar(x); ok && assignWord.MatchString(name+"=") {
						words = append(words, shellQuote(name+"="+value))
					}
				}
			}
		}
	}
	var args []string
	for _, a := range k.fields(v, "args") {
		a, ok := k.follow(a)
		if !ok {
			return
		}
		for _, x := range a.Content {
			if s, ok := k.scalar(x); ok {
				args = append(args, shellQuote(s))
			}
		}
	}
	for _, c := range k.fields(v, "command") {
		if cmd, ok := k.scalar(c); ok && cmd != "" {
			line := append(append(slices.Clone(words), shellQuote(cmd)), args...)
			k.commands = append(k.commands, strings.Join(line, " "))
		}
	}
}

// follow is the node an alias names, or n itself, and false past
// maxKubeconfigAliases.
func (k *kubeconfigScan) follow(n *yaml.Node) (*yaml.Node, bool) {
	if n.Kind != yaml.AliasNode {
		return n, true
	}
	if k.aliases++; k.aliases > maxKubeconfigAliases {
		k.err = errors.New("too many YAML aliases")
		return nil, false
	}
	return n.Alias, true
}

// text adds the targets in the scalars of n, and of a sequence's items and
// a mapping's values, as in an exec plugin's args and env: those the
// command line extraction finds, and a scalar, or the value after its =,
// that is a bare host name or address.
func (k *kubeconfigScan) text(n *yaml.Node) {
	n, ok := k.follow(n)
	if !ok {
		return
	}
	if s, ok := k.scalar(n); ok {
		add := func(t string) { k.targets = append(k.targets, t) }
		extractTargets(s, add)
		hostWord(s, add)
		if _, v, ok := strings.Cut(s, "="); ok {
			hostWord(v, add)
		}
		return
	}
	for _, c := range n.Content {
		k.text(c)
	}
}

// scalar is the string a scalar node, or an alias of one, holds, with a
// !!binary value decoded as kubectl's YAML decoding does; one that does
// not decode is an error.
func (k *kubeconfigScan) scalar(n *yaml.Node) (string, bool) {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n.Kind != yaml.ScalarNode {
		return "", false
	}
	if n.ShortTag() != "!!binary" {
		return n.Value, true
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(n.Value), ""))
	if err != nil {
		k.err = fmt.Errorf("binary value: %w", err)
		return "", false
	}
	return string(b), true
}

// fields is every value in the mapping n under a key equal to key ignoring
// case, a key written as an alias or !!binary read as its value, including
// those its merge keys (<<) bring in.
func (k *kubeconfigScan) fields(n *yaml.Node, key string) []*yaml.Node {
	n, ok := k.follow(n)
	if !ok || n.Kind != yaml.MappingNode {
		return nil
	}
	var out []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		name, _ := k.scalar(n.Content[i])
		v := n.Content[i+1]
		switch {
		case strings.EqualFold(name, key):
			out = append(out, v)
		case name == "<<":
			m, ok := k.follow(v)
			if !ok {
				return out
			}
			if m.Kind == yaml.SequenceNode {
				for _, x := range m.Content {
					out = append(out, k.fields(x, key)...)
				}
			} else {
				out = append(out, k.fields(m, key)...)
			}
		}
	}
	return out
}

// kubeServerHost is the host kubectl reaches for a server value, read as
// client-go's DefaultServerURL does: as a URL, and when that fails or has
// no scheme or host, again with https:// in front. ok is false when that
// still gives no host, which the gate cannot check.
func kubeServerHost(v string) (string, bool) {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		if u, err = url.Parse("https://" + v); err != nil {
			return "", false
		}
	}
	h := u.Hostname()
	return h, h != ""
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
