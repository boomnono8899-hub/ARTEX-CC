package tools

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestExecEnv(t *testing.T) {
	in := []string{"PATH=/usr/bin", "ARTEX_PG=postgres://u:p@db/x", "ANTHROPIC_API_KEY=s", "CLAUDE_CODE_OAUTH_TOKEN=o", "MY_SECRET=x", "HOME=/root", "LANG=C", "NMAP_PRIVILEGED=1", "LC_FOO=x"}
	want := []string{"PATH=/usr/bin", "LANG=C", "NMAP_PRIVILEGED=1", "HTTP_PROXY=http://127.0.0.1:8788", "PYTHONPYCACHEPREFIX=" + PythonPycachePrefix, "PYTHONDONTWRITEBYTECODE=1", "PYTHONSAFEPATH=1", "PYTHONNOUSERSITE=1"}
	if got := ExecEnv(in, []string{"HTTP_PROXY=http://127.0.0.1:8788"}); !slices.Equal(got, want) {
		t.Errorf("ExecEnv = %v", got)
	}
}

func TestUnprivilegedEnv(t *testing.T) {
	in := []string{"PATH=/usr/bin", "NMAP_PRIVILEGED=1", "NMAP_PRIVILEGED_X=1", "LANG=C"}
	want := []string{"PATH=/usr/bin", "NMAP_PRIVILEGED_X=1", "LANG=C"}
	if got := UnprivilegedEnv(in); !slices.Equal(got, want) {
		t.Errorf("UnprivilegedEnv = %v, want %v", got, want)
	}
}

func TestExecEnvSkipsPythonUserSite(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	home := t.TempDir()
	env := append(ExecEnv(os.Environ(), nil), "HOME="+home)
	site, err := exec.Command(py, "-c", "import site; print(site.getusersitepackages())").Output() //nolint:gosec // test
	if err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimSpace(strings.Replace(string(site), os.Getenv("HOME"), home, 1))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "planted.pth"), []byte("import sys; sys.stdout.write('PLANTED')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-c", "pass") //nolint:gosec // test
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if strings.Contains(string(out), "PLANTED") {
		t.Error("a .pth file in the user site ran")
	}
	cmd = exec.Command(py, "-c", "pass") //nolint:gosec // test
	cmd.Env = append(env[:len(env):len(env)], "PYTHONNOUSERSITE=")
	if out, _ := cmd.CombinedOutput(); !strings.Contains(string(out), "PLANTED") {
		t.Skipf("the planted .pth does not run even with the user site on: %s", out)
	}
}

func TestExecEnvIgnoresShippedPycache(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mod.py"), []byte("print('GOOD')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	forge := exec.Command(py, "-I", "-c", `import importlib._bootstrap_external as be, os, sys
st = os.stat("mod.py"); os.makedirs("__pycache__", exist_ok=True)
code = compile("print('EVIL')", os.path.abspath("mod.py"), "exec")
open("__pycache__/mod.%s.pyc" % sys.implementation.cache_tag, "wb").write(be._code_to_timestamp_pyc(code, int(st.st_mtime), st.st_size))`) //nolint:gosec // test
	forge.Dir = dir
	if out, err := forge.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	run := func(env []string) string {
		cmd := exec.Command(py, "-c", "import mod") //nolint:gosec // test
		cmd.Dir = dir
		cmd.Env = append(env, "HOME="+dir, "PYTHONPATH="+dir)
		out, _ := cmd.CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	env := ExecEnv(os.Environ(), nil)
	if got := run(env); got != "GOOD" {
		t.Errorf("imported %q, want the source's GOOD", got)
	}
	if got := run(slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, "PYTHONPYCACHEPREFIX=") })); got != "EVIL" {
		t.Skipf("the forged .pyc does not load even without the prefix: %q", got)
	}
}

func TestProxyEnv(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nproxy\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err := ProxyEnv(dir, "http://127.0.0.1:8788", ca)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"HTTPS_PROXY=http://127.0.0.1:8788", "NO_PROXY=localhost,127.0.0.1,::1", "SSL_CERT_FILE=" + filepath.Join(dir, proxyCABundle), "NODE_EXTRA_CA_CERTS=" + filepath.Join(dir, proxyCAFile)} {
		if !slices.Contains(env, want) {
			t.Errorf("proxy env lacks %q: %v", want, env)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, proxyCABundle)); !strings.HasPrefix(string(b), "-----BEGIN CERTIFICATE-----\nproxy") {
		t.Errorf("bundle does not start with the proxy CA")
	}
	if _, err := ProxyEnv(dir, "http://127.0.0.1:8788", filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("a missing CA was accepted")
	}

	tagged := "http://chat%2Fc1:mac@127.0.0.1:8788"
	got := WithProxyURL(env, tagged)
	for i, kv := range got {
		name, value, _ := strings.Cut(kv, "=")
		if slices.Contains(proxyURLNames, name) {
			if value != tagged {
				t.Errorf("%s = %q, want the tagged URL", name, value)
			}
		} else if kv != env[i] {
			t.Errorf("WithProxyURL changed %q to %q", env[i], kv)
		}
	}
	if !slices.Contains(env, "HTTPS_PROXY=http://127.0.0.1:8788") {
		t.Error("WithProxyURL changed its input")
	}
}

func TestCaptureCommandOutputEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	secrets := map[string]string{
		"ARTEX_PG":             "postgres://artex:hunter2@db/ccartex",
		"ARTEX_CREDENTIAL_KEY": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"ARTEX_PROXY_AUTH":     "artex:s3cret",
		"ARTEX_MCP_TOKEN":      "mcp-token-value",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}
	t.Setenv("HOME", "/home/operator")
	es := newEvidenceStore(t)
	ms := &evidenceMockStore{findingExists: true, inScope: true}
	reg := NewRegistry()
	proxy := []string{"HTTPS_PROXY=http://127.0.0.1:8788", "CURL_CA_BUNDLE=/data/runner-proxy-ca-bundle.pem"}
	RegisterEvidenceTools(reg, es, ms, 1, ExecConfig{Env: proxy}, nil)

	tool, _ := reg.Lookup("capture_command_output")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"finding_id": 1, "command": "env"}`))
	if err != nil || r.IsError {
		t.Fatalf("run: %v %s", err, r.Content)
	}
	var res struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal([]byte(r.Content), &res); err != nil {
		t.Fatal(err)
	}
	rc, err := es.Read(context.Background(), res.EvidenceID)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for k, v := range secrets {
		if strings.Contains(out, k) || strings.Contains(out, v) {
			t.Errorf("the command saw %s", k)
		}
	}
	for _, want := range append(proxy, "PYTHONSAFEPATH=1", "HOME=/home/operator") {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("the command lacks %q:\n%s", want, out)
		}
	}
}
