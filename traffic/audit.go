package traffic

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// AuditEmitter writes events to the audit streams; *audit.Log satisfies it.
type AuditEmitter interface {
	Emit(stream audit.Stream, ev audit.Event) error
	Alert(stream audit.Stream, a audit.Alert) error
}

type auditRef struct{ e AuditEmitter }

// TunnelReasonMITMFailed is artex.tunnel.reason for a host passed through
// because interception of it failed (see maybePassthrough).
const TunnelReasonMITMFailed = "mitm_failed"

// SetAudit sends an artex.http event to the target stream for every exchange
// the proxy records, and an artex.tunnel event for every CONNECT it passes
// through unrecorded. Nil stops them.
func (t *Traffic) SetAudit(e AuditEmitter) {
	if e == nil {
		t.auditor.Store(nil)
		return
	}
	t.auditor.Store(&auditRef{e})
}

func (t *Traffic) emitAudit(ev audit.Event) { t.emitAuditTo(audit.StreamTarget, ev) }

func (t *Traffic) emitAuditTo(stream audit.Stream, ev audit.Event) {
	ref := t.auditor.Load()
	if ref == nil {
		return
	}
	if err := ref.e.Emit(stream, ev); err != nil && !errors.Is(err, audit.ErrClosed) {
		slog.Warn("audit emit failed", "event", ev.Name, "err", err)
	}
}

// exchangeEvent is what an artex.http event reports of a recorded exchange.
// A size below zero is unknown and left out.
type exchangeEvent struct {
	id       string
	method   string
	url      *url.URL
	header   http.Header
	reqSize  int
	status   int
	respSize int
	start    time.Time
	attr     Attribution
}

// emitHTTP reports a recorded exchange. url.full is the logged form of the
// URL (redactedURL): path tokens templated, query values redacted, no
// userinfo, so the event carries no secret the exchange row does.
func (t *Traffic) emitHTTP(x exchangeEvent) {
	if t.auditor.Load() == nil {
		return
	}
	attrs := map[string]any{
		"artex.exchange_id":         x.id,
		"http.request.method":       x.method,
		"http.response.status_code": x.status,
	}
	body := x.method
	if u := x.url; u != nil {
		attrs["url.template"] = templatePath(u.EscapedPath())
		if u.Host != "" {
			full := redactedURL(u)
			body += " " + full
			attrs["url.full"] = full
			attrs["url.scheme"] = u.Scheme
			serverAttrs(attrs, u.Hostname(), portOf(u))
		}
	}
	body += " " + strconv.Itoa(x.status)
	if x.reqSize >= 0 {
		attrs["http.request.body.size"] = x.reqSize
	}
	if x.respSize >= 0 {
		attrs["http.response.body.size"] = x.respSize
	}
	if ua := x.header.Get("User-Agent"); ua != "" {
		attrs["user_agent.original"] = ua
	}
	if x.status >= 400 {
		attrs["error.type"] = strconv.Itoa(x.status)
	}
	if !x.start.IsZero() {
		attrs["artex.duration_ns"] = time.Since(x.start).Nanoseconds()
	}
	attributionAttrs(attrs, x.attr)
	t.emitAudit(audit.Event{Severity: audit.SeverityInfo, Name: audit.EventHTTP, Body: body, Attrs: attrs})
}

// emitStreamStart reports a WebSocket or SSE exchange once it is recorded,
// with the status recordStreamStart stored and no response size, which grows
// for as long as the stream lasts.
func (t *Traffic) emitStreamStart(id string, rq requestView, rs responseView, kind string, start time.Time) {
	if t.auditor.Load() == nil {
		return
	}
	x := exchangeEvent{id: id, method: rq.method, header: rq.header, reqSize: len(rq.body), status: http.StatusSwitchingProtocols, respSize: -1, start: start, attr: rq.attr}
	if kind == "sse" {
		x.status = rs.status
	}
	if rq.unavailable {
		x.reqSize = -1
	}
	if rq.url != nil {
		method, display, _ := streamDisplayURL(rq.method, rq.url, kind)
		x.method = method
		x.url, _ = url.Parse(display)
	}
	t.emitHTTP(x)
}

// tunnel is a CONNECT being passed through unrecorded, reported when it ends.
type tunnel struct {
	host      string
	port      int
	start     time.Time
	attr      Attribution
	anthropic bool
}

// openTunnel notes a passthrough CONNECT; its event is written when the
// client connection closes, or at once when the tunnel cannot be set up.
func (t *Traffic) openTunnel(f *mproxy.Flow) {
	if t.auditor.Load() == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return
	}
	host := f.Request.URL.Hostname()
	if raw := f.Request.Raw(); raw != nil {
		host = hostOnly(raw.Host)
	}
	t.tunnels.Store(f.ConnContext.ClientConn, &tunnel{host: host, port: portOf(f.Request.URL), start: f.StartTime, attr: t.attributionOf(f), anthropic: t.anthropicOwns(f)})
}

func (t *Traffic) closeTunnel(cc *mproxy.ClientConn, err error) {
	v, ok := t.tunnels.LoadAndDelete(cc)
	if !ok {
		return
	}
	tn := v.(*tunnel)
	attrs := map[string]any{
		"artex.tunnel.reason": TunnelReasonMITMFailed,
		"artex.duration_ns":   time.Since(tn.start).Nanoseconds(),
	}
	serverAttrs(attrs, tn.host, tn.port)
	attributionAttrs(attrs, tn.attr)
	body := "tunneled " + net.JoinHostPort(tn.host, strconv.Itoa(tn.port)) + " unrecorded"
	sev := audit.SeverityInfo
	if err != nil {
		attrs["error.type"] = connectErrorType(err)
		body += ", failed"
		sev = audit.SeverityWarn
	}
	stream := audit.StreamTarget
	if tn.anthropic {
		stream = audit.StreamAnthropic
	}
	t.emitAuditTo(stream, audit.Event{Severity: sev, Name: audit.EventTunnel, Body: body, Attrs: attrs})
}

func serverAttrs(attrs map[string]any, host string, port int) {
	attrs["server.address"] = host
	if port > 0 {
		attrs["server.port"] = port
	}
	if d := audit.RegisteredDomain(host); d != "" {
		attrs["artex.registered_domain"] = d
	}
}

// portOf is u's port, else the default of its scheme, else 0.
func portOf(u *url.URL) int {
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	}
	return 0
}

func connectErrorType(err error) string {
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.As(err, &dnsErr):
		return "dns_error"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	default:
		return "connect_error"
	}
}
