package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPreToolUseHook(t *testing.T) {
	var sent map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Artex-Runner-Token") != "tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&sent)
		in, _ := sent["tool_input"].(map[string]any)
		if cmd, _ := in["command"].(string); strings.Contains(cmd, "10.0.30.") {
			_ = json.NewEncoder(w).Encode(map[string]string{"decision": "deny", "reason": "Blocked by the ARTEX scope gate: 10.0.30.1"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"decision": "allow"})
	}))
	defer srv.Close()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(event, url string) (int, string) {
		var stderr bytes.Buffer
		code := runPreToolUseHook(strings.NewReader(event), &stderr, url, tokenFile)
		return code, stderr.String()
	}
	bash := func(cmd string) string {
		b, _ := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]string{"command": cmd}})
		return string(b)
	}

	if code, msg := run(`{"tool_name":"Bash","tool_input":{"command":"id"},"cwd":"/work/sub"}`, srv.URL); code != 0 || sent["cwd"] != "/work/sub" {
		t.Errorf("cwd = %d %q, sent %v", code, msg, sent)
	}
	if code, msg := run(bash("nmap -sn 10.0.20.0/24"), srv.URL); code != 0 || sent["conversation"] != nil || sent["tool_name"] != "Bash" {
		t.Errorf("allowed = %d %q, sent %v", code, msg, sent)
	}
	if code, msg := run(bash("nmap -sn 10.0.30.1"), srv.URL); code != 2 || !strings.Contains(msg, "10.0.30.1") {
		t.Errorf("denied = %d %q", code, msg)
	}
	if code, _ := run(`{"tool_name":"mcp__artex__graph_overview","tool_input":{}}`, srv.URL); code != 0 || sent["tool_name"] != "mcp__artex__graph_overview" {
		t.Errorf("an ARTEX tool = %d, sent %v", code, sent)
	}
	if code, msg := run(bash("id"), "http://127.0.0.1:1/runner/pretooluse"); code != 2 || !strings.Contains(msg, "could not check") {
		t.Errorf("server down = %d %q, want a fail-closed block", code, msg)
	}
	if code, _ := run("not json", srv.URL); code != 2 {
		t.Errorf("bad input = %d", code)
	}
}

func TestReadEnvFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(f, []byte("HTTP_PROXY=http://127.0.0.1:8788\n\nNO_PROXY=localhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readEnvFile(f); err != nil || !slices.Equal(got, []string{"HTTP_PROXY=http://127.0.0.1:8788", "NO_PROXY=localhost"}) {
		t.Errorf("readEnvFile = %v %v", got, err)
	}
	if got, err := readEnvFile(filepath.Join(t.TempDir(), "missing")); err != nil || got != nil {
		t.Errorf("missing env file = %v %v", got, err)
	}
}
