package traffic

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/audit/schematest"
)

func TestProxyRefusedAlertMatchesSchema(t *testing.T) {
	log, path := openFixtureLog(t)
	tr := &Traffic{}
	tr.SetAudit(log)
	valid := true
	tr.alertRefused("postgres", 5432, netip.MustParseAddr("172.18.0.2"), RefusedDatabase, Attribution{Identity: "chat/0b6f1c2e", TagValid: &valid, ClientAddr: "127.0.0.1"})
	tr.alertRefused("169.254.169.254", 80, netip.MustParseAddr("169.254.169.254"), RefusedLinkLocal, Attribution{ClientAddr: "127.0.0.1"})

	lines := schematest.ReadLines(t, filepath.Join(filepath.Dir(path), "agent.jsonl"), 2)
	schematest.Check(t, audit.EventAlert+".egress.proxy_refused", lines)
}
