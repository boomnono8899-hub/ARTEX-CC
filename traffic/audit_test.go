package traffic

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

type fakeAuditor struct {
	mu     sync.Mutex
	events []audit.Event
}

func (f *fakeAuditor) Emit(stream audit.Stream, ev audit.Event) error {
	if stream != audit.StreamTarget {
		panic("proxy event on stream " + string(stream))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, ev)
	return nil
}

func (f *fakeAuditor) Alert(stream audit.Stream, a audit.Alert) error {
	return f.Emit(stream, a.Event())
}

func (f *fakeAuditor) wait(t *testing.T, name string, n int) []audit.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		var got []audit.Event
		for _, ev := range f.events {
			if ev.Name == name {
				got = append(got, ev)
			}
		}
		f.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d %s events, want %d", len(got), name, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *fakeAuditor) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, ev := range f.events {
		if ev.Name == name {
			n++
		}
	}
	return n
}

func proxyClient(t *testing.T, tr *Traffic) *http.Client {
	t.Helper()
	proxyURL, _ := url.Parse("http://" + tr.Addr())
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test target and proxy CA
		DisableKeepAlives: true,
	}}
}

// A recorded exchange is written to target.jsonl as one artex.http record
// whose exchange id resolves in the index, with the query value redacted.
func TestProxyEmitsHTTPEvent(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("missing"))
	}))
	t.Cleanup(target.Close)
	tr := startProxy(t)
	dir := t.TempDir()
	log, err := audit.Open(audit.Options{Dir: dir, Heartbeat: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	tr.SetAudit(log)

	req, _ := http.NewRequest(http.MethodPost, target.URL+"/api/users/12345?token=s3cret", nil)
	req.Header.Set("User-Agent", "audit-test/1")
	res, err := proxyClient(t, tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	tr.SetAudit(nil)
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(filepath.Join(dir, "target.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var recs []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec map[string]any
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rec)
	}
	if len(recs) != 1 {
		t.Fatalf("target stream has %d records, want 1: %v", len(recs), recs)
	}
	rec := recs[0]
	u, _ := url.Parse(target.URL)
	port, _ := strconv.Atoi(u.Port())
	want := map[string]any{
		"event_name":                audit.EventHTTP,
		"artex.stream":              "target",
		"severity_text":             "INFO",
		"http.request.method":       "POST",
		"url.full":                  "http://" + u.Host + "/api/users/{id}?token=REDACTED",
		"url.scheme":                "http",
		"url.template":              "/api/users/{id}",
		"server.address":            u.Hostname(),
		"server.port":               float64(port),
		"http.response.status_code": float64(404),
		"http.request.body.size":    float64(0),
		"http.response.body.size":   float64(len("missing")),
		"user_agent.original":       "audit-test/1",
		"error.type":                "404",
		"body":                      "POST http://" + u.Host + "/api/users/{id}?token=REDACTED 404",
	}
	for k, v := range want {
		if rec[k] != v {
			t.Errorf("%s = %#v, want %#v", k, rec[k], v)
		}
	}
	if _, ok := rec["artex.registered_domain"]; ok {
		t.Errorf("registered domain set for an IP address: %v", rec["artex.registered_domain"])
	}
	if d, ok := rec["artex.duration_ns"].(float64); !ok || d <= 0 {
		t.Errorf("artex.duration_ns = %v, want a positive duration", rec["artex.duration_ns"])
	}
	id, _ := rec["artex.exchange_id"].(string)
	if ok, err := tr.Exists(id); err != nil || !ok {
		t.Errorf("exchange %q does not resolve: %v", id, err)
	}
}

// A CONNECT passed through unrecorded yields one artex.tunnel event when it
// closes and no artex.http event.
func TestProxyEmitsTunnelEvent(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	u, _ := url.Parse(target.URL)
	tr := startProxy(t)
	fa := &fakeAuditor{}
	tr.SetAudit(fa)
	tr.pass.Store(u.Hostname(), time.Now().Add(time.Minute))

	res, err := proxyClient(t, tr).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	ev := fa.wait(t, audit.EventTunnel, 1)[0]
	port, _ := strconv.Atoi(u.Port())
	if ev.Severity != audit.SeverityInfo || ev.Attrs["server.address"] != u.Hostname() || ev.Attrs["server.port"] != port ||
		ev.Attrs["artex.tunnel.reason"] != TunnelReasonMITMFailed {
		t.Errorf("tunnel event = %+v", ev)
	}
	if _, ok := ev.Attrs["error.type"]; ok {
		t.Errorf("successful tunnel has error.type %v", ev.Attrs["error.type"])
	}
	if d, _ := ev.Attrs["artex.duration_ns"].(int64); d <= 0 {
		t.Errorf("artex.duration_ns = %v", ev.Attrs["artex.duration_ns"])
	}
	if n := fa.count(audit.EventHTTP); n != 0 {
		t.Errorf("passthrough produced %d http events", n)
	}
	if n, _ := tr.Count(); n != 0 {
		t.Errorf("passthrough recorded %d exchanges", n)
	}
}

// A passthrough CONNECT whose target refuses the connection is reported at
// once, as a failed tunnel.
func TestProxyEmitsFailedTunnelEvent(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr := startProxy(t)
	fa := &fakeAuditor{}
	tr.SetAudit(fa)
	tr.pass.Store("127.0.0.1", time.Now().Add(time.Minute))

	if res, err := proxyClient(t, tr).Get("https://" + addr + "/"); err == nil {
		res.Body.Close()
		t.Fatal("request to a closed port succeeded")
	}
	ev := fa.wait(t, audit.EventTunnel, 1)[0]
	if ev.Severity != audit.SeverityWarn || ev.Attrs["error.type"] != "connect_error" {
		t.Errorf("failed tunnel event = %+v", ev)
	}
	time.Sleep(50 * time.Millisecond)
	if n := fa.count(audit.EventTunnel); n != 1 {
		t.Errorf("failed tunnel reported %d times", n)
	}
}
