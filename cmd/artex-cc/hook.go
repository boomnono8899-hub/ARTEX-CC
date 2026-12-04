package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// cmdHook runs the runner's Claude Code hooks. pre-tool-use passes a
// PreToolUse event to the server and blocks the call, with exit code 2, when
// the server denies it or cannot be asked.
func cmdHook(args []string) {
	if len(args) == 0 || args[0] != "pre-tool-use" {
		fmt.Fprintln(os.Stderr, "usage: artex-cc hook pre-tool-use --url URL --token-file FILE")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("hook pre-tool-use", flag.ExitOnError)
	hookURL := fs.String("url", "", "the server's /runner/pretooluse endpoint")
	tokenFile := fs.String("token-file", "", "file holding the conversation's hook token")
	fs.Parse(args[1:])
	os.Exit(runPreToolUseHook(os.Stdin, os.Stderr, *hookURL, *tokenFile))
}

func runPreToolUseHook(stdin io.Reader, stderr io.Writer, hookURL, tokenFile string) int {
	var ev struct {
		ToolName  string          `json:"tool_name"`
		ToolInput json.RawMessage `json:"tool_input"`
		Cwd       string          `json:"cwd"`
	}
	if err := json.NewDecoder(io.LimitReader(stdin, 4<<20)).Decode(&ev); err != nil || ev.ToolName == "" {
		fmt.Fprintln(stderr, "Blocked: the ARTEX hook could not read this tool call.")
		return 2
	}
	decision, reason, err := askHook(hookURL, tokenFile, ev.ToolName, ev.Cwd, ev.ToolInput)
	if err != nil {
		fmt.Fprintf(stderr, "Blocked: ARTEX could not check this %s call (%v). Try again shortly.\n", ev.ToolName, err)
		return 2
	}
	if decision != "allow" {
		fmt.Fprintln(stderr, reason)
		return 2
	}
	return 0
}

func askHook(hookURL, tokenFile, tool, cwd string, input json.RawMessage) (string, string, error) {
	token, err := os.ReadFile(tokenFile) //nolint:gosec // the runner names its own token file
	if err != nil {
		return "", "", err
	}
	body, _ := json.Marshal(map[string]any{"tool_name": tool, "tool_input": input, "cwd": cwd})
	req, err := http.NewRequest(http.MethodPost, hookURL, bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Artex-Runner-Token", strings.TrimSpace(string(token)))
	resp, err := (&http.Client{Timeout: time.Hour}).Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("status %s", resp.Status)
	}
	var out struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", "", err
	}
	return out.Decision, out.Reason, nil
}
