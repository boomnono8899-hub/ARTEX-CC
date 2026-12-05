package tools

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// execEnvNames are the server variables an executor's command keeps: a chat
// agent's shell command or capture_command_output's. It is an allowlist: a
// credential under any name not listed here, such as one an operator or an
// image adds, never reaches the command. The caller sets HOME, and the proxy
// and CA variables come from ProxyEnv.
var execEnvNames = map[string]bool{
	"PATH": true, "LANG": true, "LANGUAGE": true, "TERM": true, "TZ": true, "TMPDIR": true, "SHELL": true,
	"LC_ALL": true, "LC_CTYPE": true, "LC_NUMERIC": true, "LC_TIME": true, "LC_COLLATE": true, "LC_MONETARY": true,
	"LC_MESSAGES": true, "LC_PAPER": true, "LC_NAME": true, "LC_ADDRESS": true, "LC_TELEPHONE": true,
	"LC_MEASUREMENT": true, "LC_IDENTIFICATION": true,
	"PAGER": true, "GIT_PAGER": true, "NMAP_PRIVILEGED": true,
	"CLAUDECODE": true, "CLAUDE_CODE_ENTRYPOINT": true,
}

// PythonPycachePrefix is where executors' Python reads and writes bytecode
// instead of a __pycache__ next to the source. It is root-owned, and the
// Docker image prebuilds the system modules into it; elsewhere it may not
// exist, so Python compiles them on each start, slower but still never
// reading a __pycache__ a target archive shipped.
const PythonPycachePrefix = "/usr/local/lib/artex-pycache"

// pythonSafeEnv is added to every executor command unconditionally.
// PYTHONPYCACHEPREFIX keeps Python from loading a forged .pyc an archive
// ships in __pycache__, and PYTHONDONTWRITEBYTECODE from writing any outside
// an explicit py_compile. PYTHONSAFEPATH (3.11+) keeps the current and
// script directories off sys.path, so a module an extracted archive names
// after a stdlib one is not imported in its place. PYTHONNOUSERSITE skips
// the user site, below HOME, which is in the workspace, so a .pth file
// unpacked or pip-installed there does not run at every interpreter start.
// All are defaults a command can undo, with python -E or env -u, not a
// boundary, and none stops a sourceless .pyc or a .pyc in a zip on sys.path.
var pythonSafeEnv = []string{
	"PYTHONPYCACHEPREFIX=" + PythonPycachePrefix,
	"PYTHONDONTWRITEBYTECODE=1",
	"PYTHONSAFEPATH=1",
	"PYTHONNOUSERSITE=1",
}

// ExecEnv is the environment an executor's command runs with, but for
// HOME: the allowlisted variables of environ, then extra and the Python
// hardening variables.
func ExecEnv(environ, extra []string) []string {
	out := make([]string, 0, len(environ)+len(extra)+len(pythonSafeEnv))
	for _, kv := range environ {
		if name, _, ok := strings.Cut(kv, "="); ok && execEnvNames[name] {
			out = append(out, kv)
		}
	}
	out = append(out, extra...)
	return append(out, pythonSafeEnv...)
}

// UnprivilegedEnv drops NMAP_PRIVILEGED from env, for commands run with
// no_new_privs, which never get nmap's CAP_NET_RAW: nmap then defaults to
// the scans an unprivileged user can run instead of failing on raw ones.
func UnprivilegedEnv(env []string) []string {
	return slices.DeleteFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "NMAP_PRIVILEGED=") })
}

const (
	proxyCAFile   = "runner-proxy-ca.pem"
	proxyCABundle = "runner-proxy-ca-bundle.pem"
)

// ProxyEnv routes executors' commands through the recording proxy at
// proxyURL. It writes the proxy's CA, caCert, to dir, along with a bundle
// of it and the system's CAs so HTTPS through the proxy verifies, both
// readable by executors, and returns the proxy and CA variables.
func ProxyEnv(dir, proxyURL, caCert string) ([]string, error) {
	ca, err := os.ReadFile(caCert) //nolint:gosec // the recording proxy's own CA certificate
	if err != nil {
		return nil, fmt.Errorf("read the proxy CA: %w", err)
	}
	caPath := filepath.Join(dir, proxyCAFile)
	if err := os.WriteFile(caPath, ca, 0o644); err != nil { //nolint:gosec // a CA certificate is public; executors must read it
		return nil, err
	}
	bundle := append([]byte(nil), ca...)
	for _, sys := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"} {
		if b, err := os.ReadFile(sys); err == nil { //nolint:gosec // fixed system paths
			bundle = append(append(bundle, '\n'), b...)
			break
		}
	}
	bundlePath := filepath.Join(dir, proxyCABundle)
	if err := os.WriteFile(bundlePath, bundle, 0o644); err != nil { //nolint:gosec // public certificates
		return nil, err
	}
	var env []string
	for _, name := range proxyURLNames {
		env = append(env, name+"="+proxyURL)
	}
	env = append(env, "NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1", "NODE_USE_ENV_PROXY=1")
	for _, name := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO"} {
		env = append(env, name+"="+bundlePath)
	}
	return append(env, "NODE_EXTRA_CA_CERTS="+caPath), nil
}

var proxyURLNames = []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"}

// WithProxyURL is env, from ProxyEnv, with its proxy URL replaced by
// proxyURL, such as one carrying another client's tag.
func WithProxyURL(env []string, proxyURL string) []string {
	out := make([]string, len(env))
	for i, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(proxyURLNames, name) {
			kv = name + "=" + proxyURL
		}
		out[i] = kv
	}
	return out
}
