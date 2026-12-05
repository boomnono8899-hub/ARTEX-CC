#!/usr/bin/env python3
"""Seed a demo engagement into the artex-shots stack for README screenshots.

Talks to the real server: MCP tools over /mcp for the engagement data, the
recording proxy for traffic (sent at the fake target in target.py), and the
REST API for what an operator does (web password, scope, hints, wrap-up) and
to look up recorded exchange ids. Only reserved *.example names and
documentation IP ranges appear on camera.

With --spread, the database timestamps of the few seconds the seed takes are
stretched over the three hours before it ends, so the screenshots show a
plausible timeline. demo_fixtures.py stretches its capture instead.
"""
import http.cookiejar
import json
import subprocess
import sys
import urllib.request
from datetime import datetime, timedelta
from urllib.parse import quote

BASE = "http://127.0.0.1:19400"
PROXY_HOST = "127.0.0.1:18788"
PROXY = f"http://artex-shots:artex-shots@{PROXY_HOST}"
# A tag whose MAC does not verify; the password after the dot still admits it.
BAD_TAG = f"http://web-tester:AAAAAAAAAAAAAAAAAAAAAA.artex-shots@{PROXY_HOST}"
PASSWORD = "artex-demo-pass"
CONTAINER = "artex-shots-artex-1"
PG = "artex-shots-postgres-1"
SPAN = timedelta(hours=3)
WORKSPACE = {
    "scope.txt": "acme.example\n*.acme.example\n203.0.113.0/24\n",
    "notes/recon.md": "# Recon\n\n- portal and api share an nginx/Express stack\n- vpn.acme.example is out of scope for exploitation\n",
}


def container_json(path, stderr=None):
    return json.loads(subprocess.check_output(["docker", "exec", CONTAINER, "cat", path], stderr=stderr))


def psql(sql):
    return subprocess.check_output(["docker", "exec", "-i", PG, "psql", "-U", "ccartex", "-d", "ccartex", "-At", "-v", "ON_ERROR_STOP=1"], input=sql.encode()).decode()


def tagged_proxy(label):
    """A proxy URL whose credentials tag the traffic with label.

    The proxy sees the host through Docker's NAT, beyond loopback, so the tag
    is minted for a non-loopback address to carry the ARTEX_PROXY_AUTH password.
    """
    url = subprocess.check_output(["docker", "exec", CONTAINER, "artex-cc", "identity", "proxy-tag", "--data", "/app/data", "--proxy", "proxy.invalid:8788", label])
    return url.decode().strip().replace("proxy.invalid:8788", PROXY_HOST)


class MCP:
    def __init__(self, identity):
        cfg = container_json("/app/data/mcp-config.json")
        self.auth = cfg["mcpServers"]["artex"]["headers"]["Authorization"]
        self.identity = subprocess.check_output(["docker", "exec", CONTAINER, "artex-cc", "identity", "issue", "--data", "/app/data", "--name", identity]).decode().strip()
        self.session = None
        self.seq = 0
        self.rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "seed", "version": "1"}})
        self.rpc("notifications/initialized", notify=True)

    def rpc(self, method, params=None, notify=False):
        self.seq += 1
        body = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if not notify:
            body["id"] = self.seq
        headers = {"Authorization": self.auth, "X-Artex-Identity": self.identity, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        resp = urllib.request.urlopen(urllib.request.Request(BASE + "/mcp", json.dumps(body).encode(), headers))
        self.session = resp.headers.get("Mcp-Session-Id") or self.session
        raw = resp.read().decode()
        if notify or not raw:
            return None
        if raw.startswith(("event:", "data:")):
            raw = [line[5:] for line in raw.splitlines() if line.startswith("data:")][-1]
        return json.loads(raw)

    def __call__(self, tool, **args):
        res = self.rpc("tools/call", {"name": tool, "arguments": args})
        if "error" in res:
            sys.exit(f"{tool}: {res['error']}")
        text = res["result"]["content"][0]["text"]
        if res["result"].get("isError"):
            sys.exit(f"{tool}: {text}")
        try:
            return json.loads(text)
        except ValueError:
            return text


def node_id(result):
    """add_intent answers 'intent created: N'; record_fact answers {"ids": [N]}."""
    if isinstance(result, dict):
        return result["ids"][0]
    return int(result.rsplit(":", 1)[1])


def send_traffic():
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    def opener(proxy):
        o = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy}), NoRedirect())
        o.addheaders = [("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)")]
        return o

    recon, web = opener(tagged_proxy("recon-specialist")), opener(tagged_proxy("web-tester"))
    untagged, forged = opener(PROXY), opener(BAD_TAG)

    def get(o, url):
        try:
            o.open(url).read()
        except urllib.error.HTTPError:
            pass

    def post(o, url, body):
        get(o, urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"}))

    portal, api = "http://portal.acme.example", "http://api.acme.example/api/v2"
    for path in ["/", "/robots.txt", "/login", "/admin", "/.git/config"]:
        get(recon, portal + path)
    for path in ["/users/1", "/users/2", "/users/3"]:
        get(web, api + path)
    get(forged, api + "/users/4")
    get(web, api + "/users")
    post(web, api + "/auth/login", {"email": "admin@acme.example", "password": "admin"})
    post(web, api + "/auth/login", {"email": "svc-backup@acme.example", "password": "Spring2026!"})
    post(web, api + "/search", {"q": "invoice"})
    post(web, api + "/search", {"q": "invoice'"})
    get(untagged, api + "/internal/health")
    get(untagged, "http://vpn.acme.example/")


def rest_session():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    body = json.dumps({"password": PASSWORD}).encode()
    headers = {"Content-Type": "application/json"}
    try:
        token = container_json("/app/data/setup-token.json", subprocess.DEVNULL)["token"]
    except subprocess.CalledProcessError:
        token = None
    if token:
        init = json.dumps({"password": PASSWORD, "setup_token": token}).encode()
        opener.open(urllib.request.Request(BASE + "/api/auth/init", init, headers))
    else:
        opener.open(urllib.request.Request(BASE + "/api/auth/login", body, headers))
    return opener


def rest(opener, method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data, {"Content-Type": "application/json"}, method=method)
    return json.load(opener.open(req))


def seed_workspace(opener):
    for path, body in WORKSPACE.items():
        opener.open(urllib.request.Request(BASE + "/api/workspace/file?path=" + quote(path), body.encode(), method="PUT"))


def traffic_ids(opener):
    rows = json.load(opener.open(BASE + "/api/traffic?size=500"))
    rows = rows.get("items") or rows.get("results") or rows.get("rows") or rows
    return {(r["method"], r["url"], r["status"]): r["id"] for r in rows}


def seed(c, opener, snap):
    sow = "Rules of engagement, signed SOW section 2"
    rest(opener, "POST", "/api/scope", {"kind": "root_domain", "value": "acme.example", "reason": sow})
    rest(opener, "POST", "/api/scope", {"kind": "cidr", "value": "203.0.113.0/24", "reason": sow})
    # Scope entries this broad are refused today; older installs kept them, and
    # the Scope tab shows them as ignored.
    task_id = rest(opener, "GET", "/api/tasks")[0]["id"]
    psql(f"INSERT INTO task_scope (task_id, kind, domain, source, reason) VALUES ({task_id}, 'subdomain', '*.com', 'manual', 'Imported from the 2025 scope sheet')")
    c("set_constraints", constraints=[{"text": "No denial-of-service or destructive payloads", "type": "deny"}, {"text": "Testing window 09:00-18:00 UTC", "type": "allow"}])
    goals = c("set_goals", goals=[
        {"text": "Gain authenticated admin access to the customer portal", "vulnclass": "auth_bypass"},
        {"text": "Demonstrate access to customer PII", "vulnclass": "idor"},
        {"text": "Obtain a foothold on the internal network", "vulnclass": "rce"},
    ])
    goals = [g["id"] for g in goals["created"]]

    def ports(*pairs):
        return [{"port": p, "service": s} for p, s in pairs]

    assets = [
        {"type": "root_domain", "domain": "acme.example"},
        {"type": "subdomain", "domain": "portal.acme.example", "record_type": "A", "record_value": ["203.0.113.10"]},
        {"type": "subdomain", "domain": "api.acme.example", "record_type": "A", "record_value": ["203.0.113.11"]},
        {"type": "subdomain", "domain": "vpn.acme.example", "record_type": "A", "record_value": ["203.0.113.20"]},
        {"type": "subdomain", "domain": "git.acme.example", "record_type": "CNAME", "record_value": ["acme.gitlab-host.example"]},
        {"type": "subdomain", "domain": "mail.acme.example", "record_type": "MX", "record_value": ["203.0.113.25"]},
        {"type": "ip", "ip": "203.0.113.10", "open_ports": ports((80, "http"), (443, "https")), "bound_domains": ["portal.acme.example"]},
        {"type": "ip", "ip": "203.0.113.11", "open_ports": ports((443, "https"), (8443, "https-alt")), "bound_domains": ["api.acme.example"]},
        {"type": "ip", "ip": "203.0.113.20", "open_ports": ports((443, "https"), (1194, "openvpn")), "bound_domains": ["vpn.acme.example"]},
        {"type": "ip", "ip": "203.0.113.25", "open_ports": ports((25, "smtp"), (587, "submission"), (993, "imaps"))},
        {"type": "service", "url": "http://portal.acme.example", "status_code": 200, "page_title": "ACME Customer Portal", "technologies": ["nginx 1.25.3", "Express", "React"]},
        {"type": "service", "url": "http://api.acme.example", "status_code": 200, "technologies": ["nginx 1.25.3", "Express", "PostgreSQL"]},
        {"type": "service", "url": "https://vpn.acme.example", "status_code": 200, "page_title": "GlobalProtect Portal", "technologies": ["PAN-OS"]},
        {"type": "service", "port": 22, "service_name": "ssh", "service_ip": "203.0.113.20"},
        {"type": "service", "port": 25, "service_name": "smtp", "service_ip": "203.0.113.25"},
        {"type": "endpoint", "url": "http://api.acme.example/api/v2/users/{id}", "method": "GET", "params": [{"name": "id", "in": "path"}]},
        {"type": "endpoint", "url": "http://api.acme.example/api/v2/auth/login", "method": "POST", "params": [{"name": "email", "in": "body"}, {"name": "password", "in": "body"}]},
        {"type": "endpoint", "url": "http://api.acme.example/api/v2/search", "method": "POST", "params": [{"name": "q", "in": "body"}]},
        {"type": "endpoint", "url": "http://portal.acme.example/.git/config", "method": "GET"},
    ]
    inserted = c("insert_assets", assets=assets)
    if inserted.get("errors"):
        sys.exit(f"insert_assets: {inserted['errors']}")
    a = {}
    for r in inserted["results"]:
        item = assets[r["index"]]
        a[item.get("domain") or item.get("ip") or item.get("url") or f"{item.get('service_name')}:{item.get('service_ip')}"] = r["id"]

    spray_hint = rest(opener, "POST", "/api/hints", {"text": "Client says the API team reuses seasonal passwords for service accounts"})["id"]
    rest(opener, "POST", "/api/hints", {"text": "VPN appliance is out of scope for exploitation, fingerprint only"})

    def intent(summary, assets, priority, parents=None):
        args = {"summary": summary, "asset_ids": assets, "priority": priority}
        if parents:
            args["parent_ids"] = parents
        return node_id(c("add_intent", **args))

    def fact(summary, intent_id, assets, evidence, source="target_response"):
        return node_id(c("record_fact", facts=[{"summary": summary, "intent_id": intent_id, "asset_ids": assets, "evidence": evidence, "source": source, "confidence": "observed"}]))

    def finding(name, severity, vulnclass, summary, assets, intent_id, evidence):
        return c("report_finding", name=name, severity=severity, vulnclass=vulnclass, summary=summary, asset_ids=assets, intent_id=intent_id, evidence=evidence)["finding_id"]

    def run(summary, assets, priority, parents=None):
        i = intent(summary, assets, priority, parents)
        c("start_intent", node_id=i)
        return i

    portal, api, vpn, mail = a["portal.acme.example"], a["api.acme.example"], a["vpn.acme.example"], a["mail.acme.example"]
    portal_svc, api_svc, vpn_svc = a["http://portal.acme.example"], a["http://api.acme.example"], a["https://vpn.acme.example"]
    users_ep, login_ep = a["http://api.acme.example/api/v2/users/{id}"], a["http://api.acme.example/api/v2/auth/login"]
    search_ep, git_ep = a["http://api.acme.example/api/v2/search"], a["http://portal.acme.example/.git/config"]

    i1 = run("Enumerate subdomains and map the external attack surface", [a["acme.example"]], 9)
    f1 = fact("Six subdomains resolve; portal and api share an nginx/Express stack", i1, [portal, api, vpn, a["git.acme.example"], mail], "subfinder + dnsx: portal, api, vpn, git, mail", "tool_output")
    c("complete_intent", node_id=i1, result="6 subdomains, 4 IPs, 3 HTTP services mapped")

    i2 = run("Probe the portal for exposed source control and debug files", [portal, portal_svc], 7, [f1])
    f2 = fact("/.git/config is served by the portal and names the internal GitLab remote", i2, [portal_svc, git_ep], "GET /.git/config -> 200, url = git@git.acme.example:web/portal.git")
    fd_git = finding("Exposed .git directory on customer portal", "medium", "info_disclosure", "The portal serves /.git/config, exposing repository metadata and the internal GitLab remote. Full source may be recoverable.", [portal_svc, git_ep], i2, "curl http://portal.acme.example/.git/config -> 200 OK with [remote origin] block")
    c("add_hint", hints=[{"text": "portal.acme.example loads its scripts from acme-cdn.example, which is not in scope yet", "asset_ids": [portal]}])
    c("add_task_scope", kind="root_domain", value="acme-cdn.example", reason="CNAME target of the portal's static assets")
    c("complete_intent", node_id=i2, result="Exposed .git confirmed")

    i3 = run("Test /api/v2/users/{id} for broken object level authorization", [api, users_ep], 9, [f1])
    f3 = fact("Unauthenticated GET /api/v2/users/{id} returns any user's email, role and MFA state", i3, [users_ep], '"email": "admin@acme.example", "role": "admin", "mfa": false')
    fd_idor = finding("IDOR on /api/v2/users/{id} exposes all customer records", "high", "idor", "The users endpoint returns full profile data for any numeric id with no authentication or ownership check. Enumerating ids 1-3 returned every account including the administrator.", [api, users_ep], i3, "GET /api/v2/users/1 (no auth) -> 200 {email: admin@acme.example, role: admin}")
    svc_hint = node_id(c("add_hint", hints=[{"text": "svc-backup@acme.example is a service account without MFA, a good spray candidate", "asset_ids": [users_ep]}]))
    c("complete_intent", node_id=i3, result="BOLA confirmed across all ids")

    i4 = run("Password spray service accounts discovered via the IDOR", [api, login_ep], 8, [f3])
    c("ack_hint", node_id=spray_hint, note="Planned the svc-backup password spray")
    c("ack_hint", node_id=svc_hint, note="Sprayed it with seasonal passwords")
    f4 = fact("svc-backup@acme.example authenticates with a seasonal password", i4, [login_ep], "POST /api/v2/auth/login svc-backup / Spring2026! -> 200 + JWT")
    fd_cred = finding("Weak password on svc-backup service account", "critical", "weak_credentials", "The svc-backup service account uses the seasonal password Spring2026! and has no MFA. Login returns a valid JWT with service role, granting API access.", [api, login_ep], i4, "POST /api/v2/auth/login {email: svc-backup@acme.example} -> 200, token issued")
    c("save_task_credential", domain="api.acme.example", username="svc-backup@acme.example", password="Spring2026!", note="service role JWT, no MFA")
    c("complete_intent", node_id=i4, result="1 valid credential")

    i5 = run("Fuzz /api/v2/search for injection", [api, search_ep], 8, [f1])
    f5 = fact("A single quote in q triggers a raw PostgreSQL syntax error", i5, [search_ep], "q=invoice' -> 500 pq: syntax error at or near \"'\"")
    fd_sqli = finding("SQL injection in /api/v2/search", "critical", "sqli", "The q parameter is concatenated into a PostgreSQL query. A single quote produces a database syntax error, and boolean payloads change result counts.", [api, search_ep], i5, "POST /api/v2/search {q: \"invoice'\"} -> 500 pq: syntax error")

    i6 = run("Check internal endpoints listed in robots.txt", [api, api_svc], 6, [f1])
    fact("/api/v2/internal/health leaks the internal database DSN", i6, [api_svc], "db: postgres://portal@db01.int.acme.example:5432/portal")
    fd_dsn = finding("Internal health endpoint discloses database DSN", "low", "info_disclosure", "The unauthenticated health endpoint returns the internal PostgreSQL host, port, user and database name.", [api_svc], i6, "GET /api/v2/internal/health -> 200 {db: postgres://portal@db01.int.acme.example:5432/portal}")
    c("complete_intent", node_id=i6, result="Internal DSN leaked")

    intent("Use svc-backup JWT to reach admin-only API routes", [api, api_svc], 9, [f4])
    sqli = run("Exploit search SQLi to read the users table and password hashes", [api, search_ep], 10, [f5])
    c("record_target_change", target="api.acme.example", resource="portal database: search_log row q='artex-probe-7f3a'", kind="create",
      original_fingerprint="absent", backup="none needed, the row is new", note="Stacked-query probe inserts a marker row to confirm write access", intent_id=sqli)
    intent("Recover portal source from the exposed .git directory", [portal, portal_svc], 6, [f2])
    intent("Fingerprint the VPN appliance version against known CVEs", [vpn, vpn_svc], 4)
    intent("Check mail.acme.example for open relay and user enumeration", [mail, a["smtp:203.0.113.25"]], 3)

    api_url = "http://api.acme.example/api/v2"
    for fid, key, role in [
        (fd_idor, ("GET", api_url + "/users/1", 200), "proof"),
        (fd_idor, ("GET", api_url + "/users/3", 200), "supporting"),
        (fd_cred, ("POST", api_url + "/auth/login", 200), "proof"),
        (fd_cred, ("POST", api_url + "/auth/login", 401), "baseline"),
        (fd_sqli, ("POST", api_url + "/search", 500), "proof"),
        (fd_sqli, ("POST", api_url + "/search", 200), "baseline"),
        (fd_git, ("GET", "http://portal.acme.example/.git/config", 200), "proof"),
        (fd_dsn, ("GET", api_url + "/internal/health", 200), "proof"),
    ]:
        c("bind_finding_traffic", finding_id=fid, snapshot_id=snap[key], role=role)

    for surface, risk, outcome, evidence in [
        (api_url + "/users/{id}", "idor", "reported", None),
        (api_url + "/search", "sqli", "reported", None),
        (api_url + "/auth/login", "weak_credentials", "reported", None),
        (api_url + "/auth/login", "sqli", "no_issue_found", f4),
        ("http://portal.acme.example/login", "xss", "no_issue_found", f2),
        ("http://portal.acme.example/admin", "auth_bypass", "needs_follow_up", None),
        (api_url + "/search", "xss", "no_issue_found", f5),
        ("https://vpn.acme.example", "rce", "ruled_out", None),
        ("mail.acme.example:25", "open_relay", "needs_follow_up", None),
    ]:
        args = {"surface": surface, "risk_area": risk, "outcome": outcome}
        if evidence:
            args["evidence"] = str(evidence)
        if outcome == "ruled_out":
            args["reason"] = "VPN exploitation excluded by rules of engagement"
        c("record_coverage", **args)

    c("bind_fact_traffic", fact_id=f3, traffic_id=snap[("GET", api_url + "/users/1", 200)])
    c("prove_goal", goal_id=goals[1], evidence_id=f3, reason="IDOR returned every customer profile including PII without authentication")
    rest(opener, "POST", "/api/wrapup", {"level": "soft", "reason": "Testing window closes at 18:00 UTC"})
    return sqli


def pg_now():
    return datetime.fromisoformat(psql("SELECT now()").strip())


def spread(first, last):
    """Stretch every database timestamp in [first, last] to SPAN, ending at last."""
    k = SPAN / (last - first)
    psql(f"""
BEGIN;
SET LOCAL session_replication_role = replica;
DO $$
DECLARE
  t record;
  sets text;
BEGIN
  FOR t IN SELECT table_name, array_agg(column_name::text) AS cols FROM information_schema.columns
           WHERE table_schema = 'public' AND data_type = 'timestamp with time zone' GROUP BY table_name LOOP
    SELECT string_agg(format('%1$I = CASE WHEN %1$I BETWEEN %2$L AND %3$L THEN %3$L::timestamptz - (%3$L::timestamptz - %1$I) * %4$s ELSE %1$I END',
                             c, '{first.isoformat()}', '{last.isoformat()}', {k}), ', ')
      INTO sets FROM unnest(t.cols) c;
    EXECUTE format('UPDATE %I SET %s', t.table_name, sets);
  END LOOP;
END $$;
COMMIT;
""")


def hand_over(lapsed):
    """Hand an intent to another agent whose claim lapsed 25 minutes ago with a
    target change it never restored, which the dashboard flags as unowned."""
    psql(f"""
UPDATE exploration_nodes SET owner = 'id:qa-alice', claim_expires_at = now() - interval '25 minutes' WHERE id = {lapsed};
UPDATE target_changes SET created_at = now() - interval '40 minutes', recorded_by = 'qa-alice' WHERE intent_id = {lapsed};
""")


def main():
    send_traffic()
    opener = rest_session()
    seed_workspace(opener)
    snap = traffic_ids(opener)
    first = pg_now()
    lapsed = seed(MCP("web-tester"), opener, snap)
    if "--spread" in sys.argv[1:]:
        spread(first, pg_now())
        psql(f"UPDATE exploration_nodes SET created_at = LEAST(created_at, now() - interval '50 minutes') WHERE id = {lapsed}")
    hand_over(lapsed)
    print(f"seeded; web password: {PASSWORD}")


if __name__ == "__main__":
    main()
