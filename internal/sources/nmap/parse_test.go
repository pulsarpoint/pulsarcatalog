package nmap_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
)

const sampleProbes = `
# Sample Nmap service probes fixture covering real vscan-fileformat syntax
Exclude T:9100-9107

Probe TCP NULL q||
totalwaitms 6000
tcpwrappedms 3000
rarity 1
ports 21,22,80,143,443
sslports 443,993
fallback GenericLines

match ssh m|^SSH-([\d.]+)-OpenSSH_([\w.]+)| p/OpenSSH/ v/$2/ i/protocol $1/ cpe:/a:openbsd:openssh:$2/ cpe:/o:linux:linux_kernel/a
match ssh m|^SSH-2\.0-OpenSSH_for_Windows| p|OpenSSH for Windows| d/general purpose/ h/$1/ o/Windows/ cpe:/a:openbsd:openssh/ cpe:/o:microsoft:windows/a
softmatch ssh m|^SSH-| p/OpenSSH/ cpe:/a:openbsd:openssh/
match imap m|^\* OK Dovecot DirectAdmin| p/Dovecot DirectAdmin imapd/ cpe:/a:dovecot:dovecot/ cpe:/a:directadmin:directadmin/
match http m|^HTTP/1\.[01] 200 OK\r\nServer: cPanel|i p/cPanel httpd/
match http m|^HTTP/1\.1 200 OK\r\nX-Foo: A| p/SplitApp/ cpe:/a:vendor_a:split_a:$1/
match http m|^HTTP/1\.1 200 OK\r\nX-Foo: B| p/SplitApp/ cpe:/a:vendor_b:split_b/
match http m|^HTTP/1\.1 200 OK\r\nX-Prom: (.*)| p/PromExporter/ cpe:/a:prometheus:$1:$2/
match http m|^HTTP/1\.1 200 OK\r\nX-Prom: static| p/PromExporter/ cpe:/a:prometheus:prometheus:2.50/
match http m|^HTTP/1\.1 200 OK\r\nServer: ([\w-]+)| p/$1 httpd/ cpe:/a:nginx:nginx/

Probe UDP IKE q|\x00\x00| source=500
Probe TCP NoPayload q|| no-payload
`

func findRecord(t *testing.T, b source.Batch, kind, key string) source.Record {
	t.Helper()
	for _, r := range b.Records {
		if r.Kind == kind && r.Key == key {
			return r
		}
	}
	t.Fatalf("missing %s record %q", kind, key)
	return source.Record{}
}

func TestParsePreservesPerLineEvidenceAndDynamicCPEs(t *testing.T) {
	b, err := nmap.Parse([]byte(sampleProbes), strings.Repeat("a", 40))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if b.Source != source.Nmap {
		t.Fatalf("source = %q, want nmap", b.Source)
	}

	// OpenSSH: $2 version stripped to canonical product key; p|...| delimiter parsed; softmatch counted.
	sshDoc, err := nmap.DecodeCPE(findRecord(t, b, nmap.KindCPE, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*").Document)
	if err != nil {
		t.Fatal(err)
	}
	if sshDoc.MatchCount != 2 || sshDoc.SoftmatchCount != 1 {
		t.Errorf("openssh counts = (%d, %d), want (2, 1)", sshDoc.MatchCount, sshDoc.SoftmatchCount)
	}
	if !slices.Equal(sshDoc.SingleCPEProductNames, []string{"OpenSSH", "OpenSSH for Windows"}) {
		t.Errorf("openssh single_cpe_product_names = %v", sshDoc.SingleCPEProductNames)
	}

	// Templated p/$1 httpd/ is NOT emitted as a KindProductName, while its static CPE IS kept.
	for _, r := range b.Records {
		if r.Kind == nmap.KindProductName && strings.Contains(r.Key, "$1") {
			t.Errorf("templated product_name emitted: %q", r.Key)
		}
	}
	nginxDoc, err := nmap.DecodeCPE(findRecord(t, b, nmap.KindCPE, "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*").Document)
	if err != nil {
		t.Fatal(err)
	}
	if nginxDoc.MatchCount != 1 || len(nginxDoc.SingleCPEProductNames) != 0 {
		t.Errorf("nginx doc = %+v", nginxDoc)
	}

	// Multi-CPE line preserves co-occurring CPEs and marks multi-app line.
	dovecotName, err := nmap.DecodeProductName(findRecord(t, b, nmap.KindProductName, "dovecot directadmin imapd").Document)
	if err != nil {
		t.Fatal(err)
	}
	if dovecotName.LinesWithMultiAppCPE != 1 || len(dovecotName.EvidenceLines) != 1 || len(dovecotName.EvidenceLines[0].StaticAppCPEs) != 2 {
		t.Errorf("dovecot directadmin evidence = %+v", dovecotName)
	}

	// Cross-line split preserves two distinct CPE sets on SplitApp.
	splitName, err := nmap.DecodeProductName(findRecord(t, b, nmap.KindProductName, "splitapp").Document)
	if err != nil {
		t.Fatal(err)
	}
	if len(splitName.DistinctCPESets) != 2 || len(splitName.EvidenceLines) != 2 {
		t.Errorf("splitapp distinct sets = %v, evidence = %+v", splitName.DistinctCPESets, splitName.EvidenceLines)
	}

	// Dynamic vendor/product CPE is preserved in per-line evidence so PromExporter never looks conclusive.
	promName, err := nmap.DecodeProductName(findRecord(t, b, nmap.KindProductName, "promexporter").Document)
	if err != nil {
		t.Fatal(err)
	}
	if promName.LinesWithDynamicAppCPE != 1 || len(promName.EvidenceLines) != 2 {
		t.Errorf("promexporter evidence = %+v", promName)
	}

	// No-CPE product name is preserved with LinesWithNoAppCPE = 1.
	cpanelName, err := nmap.DecodeProductName(findRecord(t, b, nmap.KindProductName, "cpanel httpd").Document)
	if err != nil {
		t.Fatal(err)
	}
	if cpanelName.LinesWithNoAppCPE != 1 || len(cpanelName.DistinctCPESets) != 0 {
		t.Errorf("cpanel evidence = %+v", cpanelName)
	}
}

func TestParseRejectsIncompleteOrMalformedCorpus(t *testing.T) {
	ver := strings.Repeat("b", 40)
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			"unknown directive",
			"Probe TCP NULL q||\nBogusDirective foo\nmatch ssh m|^SSH| p/OpenSSH/ cpe:/a:openbsd:openssh/\n",
			"unknown directive",
		},
		{
			"unterminated Probe string",
			"Probe TCP NULL q|abc\nmatch ssh m|^SSH| p/OpenSSH/ cpe:/a:openbsd:openssh/\n",
			"unterminated probe string",
		},
		{
			"unknown Probe option",
			"Probe TCP NULL q|| bogus=1\nmatch ssh m|^SSH| p/OpenSSH/ cpe:/a:openbsd:openssh/\n",
			"unknown option",
		},
		{
			"unterminated match pattern",
			"Probe TCP NULL q||\nmatch ssh m|^SSH p/OpenSSH/ cpe:/a:openbsd:openssh/\n",
			"unterminated pattern",
		},
		{
			"unterminated versioninfo field",
			"Probe TCP NULL q||\nmatch ssh m|^SSH| p/OpenSSH\n",
			"unterminated",
		},
		{
			"missing closing delimiter before next token",
			"Probe TCP NULL q||\nmatch ssh m|^SSH| p/OpenSSH cpe:/a:openbsd:openssh/\n",
			"unexpected trailing character",
		},
		{
			"trailing garbage in versioninfo",
			"Probe TCP NULL q||\nmatch ssh m|^SSH| p/OpenSSH/ garbage cpe:/a:openbsd:openssh/\n",
			"unexpected versioninfo token",
		},
		{
			"malformed static application cpe",
			"Probe TCP NULL q||\nmatch ssh m|^SSH| p/OpenSSH/ cpe:/a:openbsd/\n",
			"malformed application cpe",
		},
		{
			"unknown cpe part",
			"Probe TCP NULL q||\nmatch ssh m|^SSH| p/OpenSSH/ cpe:/x:openbsd:openssh/\n",
			"unknown cpe part",
		},
		{
			"no Probe directives",
			"match ssh m|^SSH| p/OpenSSH/ cpe:/a:openbsd:openssh/\n",
			"no Probe directives",
		},
		{
			"no application CPEs",
			"Probe TCP NULL q||\nmatch http m|^HTTP| p/NoCPE/\n",
			"no application CPEs",
		},
	}
	for _, tc := range cases {
		if _, err := nmap.Parse([]byte(tc.body), ver); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got err %v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func TestFetchRejectsBadStatusAndTruncatedBody(t *testing.T) {
	ref := strings.Repeat("c", 40)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, strings.Repeat("d", 40)):
			w.WriteHeader(http.StatusNotFound)
		case strings.Contains(r.URL.Path, strings.Repeat("e", 40)):
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte("Probe TCP NULL q||\n"))
		default:
			_, _ = w.Write([]byte(sampleProbes))
		}
	}))
	defer srv.Close()

	data, err := nmap.Fetch(t.Context(), srv.Client(), srv.URL, ref)
	if err != nil {
		t.Fatalf("Fetch valid: %v", err)
	}
	if _, err := nmap.Parse(data, ref); err != nil {
		t.Fatalf("Parse fetched: %v", err)
	}
	if _, err := nmap.Fetch(t.Context(), srv.Client(), srv.URL, strings.Repeat("d", 40)); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404 err = %v", err)
	}
	if _, err := nmap.Fetch(t.Context(), srv.Client(), srv.URL, strings.Repeat("e", 40)); err == nil {
		t.Errorf("truncated response succeeded, want error")
	}
}

func TestParseInstalledNmapServiceProbesIfPresent(t *testing.T) {
	const p = "/opt/homebrew/share/nmap/nmap-service-probes"
	if _, err := os.Stat(p); err != nil {
		t.Skip("local nmap-service-probes not installed")
	}
	b, err := nmap.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", p, err)
	}
	var cpeCount, nameCount int
	for _, r := range b.Records {
		switch r.Kind {
		case nmap.KindCPE:
			cpeCount++
		case nmap.KindProductName:
			nameCount++
		}
	}
	if cpeCount < 1000 || nameCount < 5000 {
		t.Fatalf("unexpected counts from real nmap-service-probes: cpes=%d names=%d", cpeCount, nameCount)
	}
}
