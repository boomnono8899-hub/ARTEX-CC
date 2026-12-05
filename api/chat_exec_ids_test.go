//go:build !windows

package api

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func execRunner(t *testing.T, dataDir string, base int) *Runner {
	t.Helper()
	noPycachePrefix(t)
	if err := os.MkdirAll(filepath.Join(dataDir, "chat-mcp"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := NewRunner("claude", "/tmp/mcp.json", dataDir, 1)
	r.shell = ShellConfig{Enabled: true, Drop: true, UID: base, GID: base + 1000}
	r.shellExe = "/app/artex-cc"
	return r
}

func TestExecOffsetsAreStableAndUnique(t *testing.T) {
	dir := t.TempDir()
	r := execRunner(t, dir, DefaultExecID)
	got := map[string]int{}
	for _, id := range []string{"a", "b", "a"} {
		off, err := r.execOffset(id)
		if err != nil {
			t.Fatal(err)
		}
		if prev, ok := got[id]; ok && prev != off {
			t.Errorf("%s moved from %d to %d", id, prev, off)
		}
		got[id] = off
	}
	if got["a"] != 1 || got["b"] != 2 {
		t.Errorf("offsets = %v, want a=1 b=2 (0 is never given out)", got)
	}

	restarted := execRunner(t, dir, DefaultExecID)
	if off, _ := restarted.execOffset("a"); off != 1 {
		t.Errorf("a after a restart = %d, want 1", off)
	}
	if off, _ := restarted.execOffset("c"); off != 3 {
		t.Errorf("c after a restart = %d, want 3", off)
	}

	restarted.execIDs.Next = execIDRange
	if _, err := restarted.execOffset("d"); err == nil {
		t.Error("an offset past the range was given out")
	}
}

func TestExecOffsetsAdoptOwnedWorkspaces(t *testing.T) {
	uid := os.Getuid()
	if uid < 6 {
		t.Skip("needs a uid of at least 6")
	}
	dir := t.TempDir()
	ws := filepath.Join(dir, chatWorkspacesDir)
	for _, id := range []string{"owned", "recorded"} {
		if err := os.MkdirAll(filepath.Join(ws, id), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Without a table, a workspace owned by base+5 keeps offset 5, and new
	// conversations start after it.
	r := execRunner(t, dir, uid-5)
	if off, _ := r.execOffset("owned"); off != 5 {
		t.Errorf("owned = %d, want 5", off)
	}
	if off, _ := r.execOffset("new"); off != 6 {
		t.Errorf("new = %d, want 6", off)
	}

	// An offset the table already gives out is not adopted a second time.
	if err := os.Remove(filepath.Join(dir, "chat-mcp", execIDsFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "chat-mcp", execIDsFile), []byte(`{"next":6,"ids":{"recorded":5}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r = execRunner(t, dir, uid-5)
	if off, _ := r.execOffset("owned"); off != 6 {
		t.Errorf("owned beside a recorded owner of the same id = %d, want 6", off)
	}

	// The base id itself, the old shared executor, is never adopted.
	if err := os.Remove(filepath.Join(dir, "chat-mcp", execIDsFile)); err != nil {
		t.Fatal(err)
	}
	r = execRunner(t, dir, uid)
	if off, _ := r.execOffset("owned"); off != 1 {
		t.Errorf("workspace of the shared id = %d, want 1", off)
	}
}

func TestChownWorkspaceMovesTheSharedExecutor(t *testing.T) {
	type call struct {
		path     string
		uid, gid int
	}
	var calls []call
	lchown = func(path string, uid, gid int) error {
		calls = append(calls, call{path, uid, gid})
		return nil
	}
	t.Cleanup(func() { lchown = os.Lchown })

	dir := t.TempDir()
	ws := filepath.Join(dir, chatWorkspacesDir, "conv")
	if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "sub", "notes"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(ws, "link")); err != nil {
		t.Fatal(err)
	}
	passwd, group := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	if err := os.WriteFile(passwd, []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(group, []byte("root:x:0:root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	passwdFile, groupFile = passwd, group
	t.Cleanup(func() { passwdFile, groupFile = "/etc/passwd", "/etc/group" })

	// The workspace is owned by the test's uid, which plays the old shared
	// executor id at the base of the range.
	base := os.Getuid()
	r := execRunner(t, dir, base)
	r.shell.Accounts = true
	if err := r.chownWorkspace("conv", ws); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, c := range calls {
		if c.uid != base+1 || c.gid != base+1001 {
			t.Errorf("%s chowned to %d:%d, want %d:%d", c.path, c.uid, c.gid, base+1, base+1001)
		}
		paths = append(paths, strings.TrimPrefix(c.path, ws))
	}
	slices.Sort(paths)
	if want := []string{"", "", "/link", "/sub", "/sub/notes"}; !slices.Equal(paths, want) {
		t.Errorf("chowned %q, want %q", paths, want)
	}

	script, err := os.ReadFile(r.shellScriptPath("conv"))
	if err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, "chat-mcp", "conv.shell-env")
	if want := "exec-shell --drop " + strconv.Itoa(base+1) + " " + strconv.Itoa(base+1001) + " --env '" + envPath + "'"; !strings.Contains(string(script), want) {
		t.Errorf("script = %s, want %q", script, want)
	}
	r.SetProxy(RunnerProxy{Env: []string{"HTTPS_PROXY=http://127.0.0.1:8788"}})
	if err := r.prepareShell("conv"); err != nil {
		t.Fatal(err)
	}
	// exec-shell reads the env file before it drops privileges, so it stays
	// the server's own, out of the executor's reach.
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if owner, ok := fileOwner(info); info.Mode().Perm() != 0o600 || !ok || owner != os.Getuid() {
		t.Errorf("env file mode %v owner %d, want 0600 and the server's uid %d", info.Mode().Perm(), owner, os.Getuid())
	}
	if b, _ := os.ReadFile(envPath); string(b) != "HTTPS_PROXY=http://127.0.0.1:8788\n" {
		t.Errorf("env file = %q", b)
	}
	for _, c := range calls {
		if strings.HasPrefix(c.path, filepath.Join(dir, "chat-mcp")) {
			t.Errorf("%s handed to the executor", c.path)
		}
	}
	if env := r.shellEnv("conv"); len(env) != 1 || env[0] != "CLAUDE_CODE_SHELL_PREFIX="+filepath.Join(dir, "chat-mcp", "conv.shell.sh") {
		t.Errorf("shell env = %v", env)
	}

	r.shell.NoNewPrivs = true
	if err := r.chownWorkspace("conv", ws); err != nil {
		t.Fatal(err)
	}
	if script, _ := os.ReadFile(r.shellScriptPath("conv")); !strings.Contains(string(script), "exec-shell --drop "+strconv.Itoa(base+1)+" "+strconv.Itoa(base+1001)+" --no-new-privs --env") {
		t.Errorf("script with no_new_privs = %s", script)
	}
	p, _ := os.ReadFile(passwd)
	g, _ := os.ReadFile(group)
	wantP := "artex-exec-" + strconv.Itoa(base+1) + ":x:" + strconv.Itoa(base+1) + ":" + strconv.Itoa(base+1001) + ":ARTEX chat executor:" + ws + ":/sbin/nologin\n"
	if strings.Count(string(p), "artex-exec-") != 1 || !strings.HasSuffix(string(p), wantP) {
		t.Errorf("passwd = %q", p)
	}
	if strings.Count(string(g), "artex-exec-") != 1 || !strings.HasSuffix(string(g), ":x:"+strconv.Itoa(base+1001)+":\n") {
		t.Errorf("group = %q", g)
	}
}

func TestAddExecAccountKeepsExistingIDs(t *testing.T) {
	dir := t.TempDir()
	passwd, group := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	if err := os.WriteFile(passwd, []byte("svc:x:10002:10002::/:/bin/sh"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(group, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := addExecAccount(passwd, group, 10002, 10003, "/ws"); err != nil {
		t.Fatal(err)
	}
	if p, _ := os.ReadFile(passwd); string(p) != "svc:x:10002:10002::/:/bin/sh" {
		t.Errorf("passwd = %q, want it untouched", p)
	}
	if g, _ := os.ReadFile(group); string(g) != "artex-exec-10003:x:10003:\n" {
		t.Errorf("group = %q", g)
	}
	if err := addExecAccount(passwd, group, 10004, 10003, "/ws"); err != nil {
		t.Fatal(err)
	}
	if p, _ := os.ReadFile(passwd); !strings.HasSuffix(string(p), "/bin/sh\nartex-exec-10004:x:10004:10003:ARTEX chat executor:/ws:/sbin/nologin\n") {
		t.Errorf("passwd without a final newline = %q", p)
	}
}

func noPycachePrefix(t *testing.T) {
	orig := pycachePrefix
	pycachePrefix = filepath.Join(t.TempDir(), "no-pycache-prefix")
	t.Cleanup(func() { pycachePrefix = orig })
}

func TestChownWorkspaceSurvivesPycacheFailure(t *testing.T) {
	lchown = func(string, int, int) error { return nil }
	t.Cleanup(func() { lchown = os.Lchown })
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	r := execRunner(t, dir, os.Getuid())
	ws := filepath.Join(dir, chatWorkspacesDir, "conv")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	pycachePrefix = t.TempDir()
	parent := filepath.Join(pycachePrefix, filepath.Dir(ws))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "x.pyc"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.chownWorkspace("conv", ws); err != nil {
		t.Errorf("a pycache failure stopped the conversation: %v", err)
	}
}
