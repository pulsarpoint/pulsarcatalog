package local_test

import (
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/names"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

func keys(b source.Batch, kind string) []string {
	var out []string
	for _, r := range b.Records {
		if r.Kind == kind {
			out = append(out, r.Key)
		}
	}
	return out
}

func product(t *testing.T, b source.Batch, key string) local.Product {
	t.Helper()
	for _, r := range b.Records {
		if r.Kind == local.KindProduct && r.Key == key {
			p, err := local.DecodeProduct(r.Document)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
	}
	t.Fatalf("no product record %q", key)
	return local.Product{}
}

func TestReadTheDefinitions(t *testing.T) {
	b, err := local.Read(definitions.FS())
	if err != nil {
		t.Fatal(err)
	}
	if b.Source != source.Local || b.Version == "" {
		t.Fatalf("batch %q %q", b.Source, b.Version)
	}
	if n := len(keys(b, local.KindProduct)); n < 70 {
		t.Errorf("got %d product records, want >= 70", n)
	}
	if n := len(keys(b, local.KindProtocolMark)); n != 12 {
		t.Errorf("%d protocol_mark records", n)
	}
	nsKeys := keys(b, local.KindNetworkService)
	if len(nsKeys) < 60 {
		t.Errorf("got %d network_service records, want >= 60", len(nsKeys))
	}
	raw, err := fs.ReadFile(definitions.FS(), "products/exim.json")
	if err != nil {
		t.Fatal(err)
	}
	var want local.Product
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if got := product(t, b, "exim"); len(got.BannerPatterns) == 0 || !slices.Equal(got.BannerPatterns, want.BannerPatterns) {
		t.Errorf("exim banner patterns %v, file has %v", got.BannerPatterns, want.BannerPatterns)
	}
	if got := product(t, b, "apache-tomcat"); len(got.HTMLPatterns) != 0 || got.Name != "Apache Tomcat" || got.CPEProduct == nil || *got.CPEProduct != "tomcat" {
		t.Errorf("apache-tomcat %+v", got)
	}
	for i := 1; i < len(b.Records); i++ {
		p, c := b.Records[i-1], b.Records[i]
		if p.Kind > c.Kind || (p.Kind == c.Kind && p.Key >= c.Key) {
			t.Errorf("not sorted at %d", i)
		}
	}
}

func defs(product string) fstest.MapFS {
	return fstest.MapFS{
		"products/x.json": {Data: []byte(product)},
		"protocols.json":  {Data: []byte(`["IMAP"]`)},
		"pulled.json":     {Data: []byte(`{}`)},
	}
}

func TestReadRefusesAPatternGoCannotCompile(t *testing.T) {
	const exim = `(?i)\bexim\b(?:\s+(?P<version>\d+(?:\.\d+)+))?`
	good, _ := json.Marshal(map[string]any{"name": "X", "banner_patterns": []string{exim}})
	if _, err := local.Read(defs(string(good))); err != nil {
		t.Fatalf("exim pattern refused: %v", err)
	}
	for _, field := range []string{"banner_patterns", "server_patterns", "powered_by_patterns", "generator_patterns"} {
		doc, _ := json.Marshal(map[string]any{"name": "X", field: []string{"(?=x)"}})
		_, err := local.Read(defs(string(doc)))
		if err == nil || !strings.Contains(err.Error(), "products/x.json") || !strings.Contains(err.Error(), "(?=x)") || !strings.Contains(err.Error(), field) {
			t.Errorf("%s: error %v", field, err)
		}
	}
	// html_patterns are JavaScript: Go does not compile them
	doc, _ := json.Marshal(map[string]any{"name": "X", "html_patterns": []string{"(?=x)"}})
	if _, err := local.Read(defs(string(doc))); err != nil {
		t.Errorf("html pattern refused: %v", err)
	}
}

func TestReadErrors(t *testing.T) {
	cases := []struct {
		name string
		fsys fstest.MapFS
		want string
	}{
		{"no products", fstest.MapFS{"protocols.json": {Data: []byte(`[]`)}}, "products"},
		{"not an object", defs(`[1]`), "x.json"},
		{"empty name", defs(`{"name":""}`), "x.json"},
		{"no protocols", fstest.MapFS{"products/x.json": {Data: []byte(`{"name":"X"}`)}}, "protocols.json"},
		{"bad protocols", func() fstest.MapFS {
			m := defs(`{"name":"X"}`)
			m["protocols.json"] = &fstest.MapFile{Data: []byte(`{}`)}
			return m
		}(), "protocols.json"},
	}
	for _, c := range cases {
		if _, err := local.Read(c.fsys); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want it to name %q", c.name, err, c.want)
		}
	}
}

func TestFingerprintChangesWithAFile(t *testing.T) {
	a := defs(`{"name":"X"}`)
	fa, err := local.Fingerprint(a)
	if err != nil {
		t.Fatal(err)
	}
	b := defs(`{"name":"Y"}`)
	if fb, _ := local.Fingerprint(b); fb == fa {
		t.Error("fingerprint did not change with a byte")
	}
	// the same files built in another order give the same fingerprint
	c := fstest.MapFS{}
	for _, n := range []string{"pulled.json", "protocols.json", "products/x.json"} {
		c[n] = a[n]
	}
	if fc, _ := local.Fingerprint(c); fc != fa {
		t.Error("fingerprint depends on order")
	}
	// a file moved to another name changes it
	d := defs(`{"name":"X"}`)
	d["products/z.json"] = d["products/x.json"]
	delete(d, "products/x.json")
	if fd, _ := local.Fingerprint(d); fd == fa {
		t.Error("fingerprint ignores file names")
	}
}

func TestReadPulled(t *testing.T) {
	// Legacy flat format maps into Products.
	got, err := local.ReadPulled(fstest.MapFS{"pulled.json": {Data: []byte(`{"exim":["m1","m2"]}`)}})
	if err != nil || len(got.Products["exim"]) != 2 || !got.Has(local.KindProduct, "exim", "m1") {
		t.Fatalf("legacy flat: %+v %v", got, err)
	}
	// Structured format scopes marks by kind (same key "redis" in both kinds).
	structured := `{"products":{"redis":["p1"]},"network_services":{"redis":["ns1","ns2"]}}`
	got, err = local.ReadPulled(fstest.MapFS{"pulled.json": {Data: []byte(structured)}})
	if err != nil {
		t.Fatalf("structured: %v", err)
	}
	if !got.Has(local.KindProduct, "redis", "p1") || got.Has(local.KindProduct, "redis", "ns1") {
		t.Fatalf("product redis marks leaked: %+v", got)
	}
	if !got.Has(local.KindNetworkService, "redis", "ns2") || got.Has(local.KindNetworkService, "redis", "p1") {
		t.Fatalf("network_service redis marks leaked: %+v", got)
	}
	if got, err := local.ReadPulled(fstest.MapFS{}); err != nil || !got.Empty() {
		t.Fatalf("missing: %+v %v", got, err)
	}
	if _, err := local.ReadPulled(fstest.MapFS{"pulled.json": {Data: []byte(`[1]`)}}); err == nil {
		t.Fatal("a list is not pulled.json")
	}
}

func TestSeedCoversPortscanCatalogAliases(t *testing.T) {
	b, err := local.Read(definitions.FS())
	if err != nil {
		t.Fatal(err)
	}
	aliasToKey := map[string]string{}
	implicitTLS := map[string]bool{}
	for _, r := range b.Records {
		if r.Kind != local.KindNetworkService {
			continue
		}
		ns, err := local.DecodeNetworkService(r.Document)
		if err != nil {
			t.Fatalf("%s: %v", r.Key, err)
		}
		for _, a := range ns.NmapNames {
			aliasToKey[a] = r.Key
		}
		for _, n := range ns.ImplicitTLSNames {
			implicitTLS[n] = true
		}
	}

	// Exact copy of PulsarProtect internal/proberpc/portscan/catalog.go serviceAliases.
	wantAliases := map[string]string{
		"http": "http", "http-proxy": "http", "http-alt": "http",
		"https": "https", "https-alt": "https", "ssl/http": "https", "ssl/http-proxy": "https",
		"ssh": "ssh", "ssh-hostkey": "ssh",
		"smtp": "smtp", "submission": "smtp", "smtps": "smtp", "ssl/smtp": "smtp",
		"imap": "imap", "imaps": "imap", "imap4-ssl": "imap", "ssl/imap": "imap",
		"pop3": "pop3", "pop3s": "pop3", "ssl/pop3": "pop3",
		"dns": "dns", "domain": "dns", "domain-s": "dns",
		"redis": "redis", "redis-server": "redis",
		"mysql":      "mysql",
		"postgresql": "postgresql", "postgres": "postgresql",
		"ms-sql-s": "mssql", "mssql": "mssql",
		"mongodb": "mongodb", "mongod": "mongodb",
		"ftp": "ftp", "ftp-proxy": "ftp", "ssl/ftp": "ftp", "ftps": "ftp",
		"smb": "smb", "microsoft-ds": "smb", "netbios-ssn": "smb", "cifs": "smb",
		"rdp": "rdp", "ms-wbt-server": "rdp", "ms-term-serv": "rdp",
		"vnc": "vnc", "rfb": "vnc", "vnc-http": "vnc", "realvnc": "vnc",
		"telnet": "telnet", "telnetd": "telnet", "telnets": "telnet",
		"ldap": "ldap", "ldaps": "ldap", "ldapssl": "ldap", "ssl/ldap": "ldap",
		"rpcbind": "nfs", "sunrpc": "nfs", "rpc": "nfs", "nfs": "nfs", "mountd": "nfs",
		"elasticsearch": "elasticsearch", "elastic": "elasticsearch",
	}
	for alias, want := range wantAliases {
		if got := aliasToKey[alias]; got != want {
			t.Errorf("alias %q resolved to %q, want %q", alias, got, want)
		}
	}

	wantImplicitTLS := []string{
		"https", "https-alt", "smtps", "imaps", "imap4-ssl", "pop3s",
		"ftps", "ftps-data", "ldaps", "ldapssl", "snews", "telnets",
		"ircs", "ircs-u", "domain-s", "sip-tls", "wsmans",
	}
	for _, name := range wantImplicitTLS {
		if !implicitTLS[name] {
			t.Errorf("implicit TLS name %q missing from seed", name)
		}
	}
}

func TestReadNetworkServiceValidation(t *testing.T) {
	valid := `{"name":"Redis","category":"cache_queue","exposure":"avoid_public","summary":"In-memory store.","nmap_names":["redis"]}`
	withNS := func(files map[string]string) fstest.MapFS {
		m := defs(`{"name":"X"}`)
		for k, v := range files {
			m["network_services/"+k+".json"] = &fstest.MapFile{Data: []byte(v)}
		}
		return m
	}

	if _, err := local.Read(withNS(map[string]string{"redis": valid})); err != nil {
		t.Fatalf("valid network service refused: %v", err)
	}

	// Fingerprint changes when a network service file changes.
	fa, _ := local.Fingerprint(withNS(map[string]string{"redis": valid}))
	fb, _ := local.Fingerprint(withNS(map[string]string{"redis": strings.Replace(valid, "In-memory store.", "Updated summary.", 1)}))
	if fa == fb {
		t.Error("fingerprint did not change when a network_service file changed")
	}

	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			"duplicate nmap_names across services",
			map[string]string{
				"redis":  valid,
				"redis2": `{"name":"Redis 2","category":"cache_queue","exposure":"avoid_public","summary":"Dup.","nmap_names":["redis"]}`,
			},
			"already claimed",
		},
		{
			"reserved key unknown",
			map[string]string{"unknown": `{"name":"Unknown","category":"other","exposure":"avoid_public","summary":"Bad.","nmap_names":["foo"]}`},
			"reserved",
		},
		{
			"reserved key tcpwrapped",
			map[string]string{"tcpwrapped": `{"name":"TCPWrapped","category":"other","exposure":"avoid_public","summary":"Bad.","nmap_names":["foo"]}`},
			"reserved",
		},
		{
			"reserved alias unknown",
			map[string]string{"foo": `{"name":"Foo","category":"other","exposure":"avoid_public","summary":"Bad.","nmap_names":["unknown"]}`},
			"reserved",
		},
		{
			"reserved alias tcpwrapped",
			map[string]string{"foo": `{"name":"Foo","category":"other","exposure":"avoid_public","summary":"Bad.","nmap_names":["tcpwrapped"]}`},
			"reserved",
		},
		{
			"reserved empty alias",
			map[string]string{"foo": `{"name":"Foo","category":"other","exposure":"avoid_public","summary":"Bad.","nmap_names":[""]}`},
			"reserved",
		},
		{
			"invalid category",
			map[string]string{"foo": `{"name":"Foo","category":"bogus","exposure":"avoid_public","summary":"Bad.","nmap_names":["foo"]}`},
			"category",
		},
		{
			"invalid exposure",
			map[string]string{"foo": `{"name":"Foo","category":"other","exposure":"maybe","summary":"Bad.","nmap_names":["foo"]}`},
			"exposure",
		},
		{
			"bad port zero",
			map[string]string{"foo": `{"name":"Foo","category":"other","exposure":"avoid_public","summary":"Bad.","nmap_names":["foo"],"default_ports":[{"port":0,"transport":"tcp","tls":"none"}]}`},
			"invalid port",
		},
		{
			"bad port > 65535",
			map[string]string{"foo": `{"name":"Foo","category":"other","exposure":"avoid_public","summary":"Bad.","nmap_names":["foo"],"default_ports":[{"port":70000,"transport":"tcp","tls":"none"}]}`},
			"invalid port",
		},
	}
	for _, c := range cases {
		if _, err := local.Read(withNS(c.files)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got err %v, want substring %q", c.name, err, c.want)
		}
	}
}

func TestReadProductCPEAndNmapAliasValidation(t *testing.T) {
	withProducts := func(files map[string]string) fstest.MapFS {
		m := fstest.MapFS{
			"protocols.json": {Data: []byte(`["IMAP"]`)},
			"pulled.json":    {Data: []byte(`{}`)},
		}
		for k, v := range files {
			m["products/"+k+".json"] = &fstest.MapFile{Data: []byte(v)}
		}
		return m
	}

	good := `{
		"name": "Example Daemon",
		"cpe_vendor": "example",
		"cpe_product": "daemon",
		"cpe_aliases": ["cpe:2.3:a:legacy_example:daemon:*:*:*:*:*:*:*:*"],
		"nmap_aliases": ["Example Daemon", "exampled"]
	}`
	if _, err := local.Read(withProducts(map[string]string{"example": good})); err != nil {
		t.Fatalf("valid product refused: %v", err)
	}

	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			"half-set cpe_vendor",
			map[string]string{"x": `{"name":"X","cpe_vendor":"example"}`},
			"cpe_vendor and cpe_product",
		},
		{
			"half-set cpe_product",
			map[string]string{"x": `{"name":"X","cpe_product":"daemon"}`},
			"cpe_vendor and cpe_product",
		},
		{
			"versioned cpe_alias refused",
			map[string]string{"x": `{"name":"X","cpe_aliases":["cpe:2.3:a:example:daemon:1.0:*:*:*:*:*:*:*"]}`},
			"cpe_aliases",
		},
		{
			"uri cpe_alias refused",
			map[string]string{"x": `{"name":"X","cpe_aliases":["cpe:/a:example:daemon"]}`},
			"cpe_aliases",
		},
		{
			"unknown cpe_part",
			map[string]string{"x": `{"name":"X","cpe_part":"x","cpe_vendor":"v","cpe_product":"p"}`},
			`cpe_part: unknown value "x"`,
		},
		{
			"cpe_part without a pair",
			map[string]string{"x": `{"name":"X","cpe_part":"o"}`},
			"cpe_part is set but cpe_vendor and cpe_product are empty",
		},
		{
			"cpe_part with a cleared pair",
			map[string]string{"x": `{"name":"X","cpe_part":"o","cpe_vendor":"","cpe_product":""}`},
			"cpe_part is set but cpe_vendor and cpe_product are empty",
		},
		{
			"duplicate os cpe across products",
			map[string]string{
				"a": `{"name":"A","cpe_part":"o","cpe_vendor":"v","cpe_product":"p"}`,
				"b": `{"name":"B","cpe_aliases":["cpe:2.3:o:v:p:*:*:*:*:*:*:*:*"]}`,
			},
			`cpe "cpe:2.3:o:v:p:*:*:*:*:*:*:*:*" is already claimed`,
		},
		{
			"duplicate cpe across products",
			map[string]string{
				"a": `{"name":"A","cpe_vendor":"example","cpe_product":"daemon"}`,
				"b": `{"name":"B","cpe_aliases":["cpe:2.3:a:example:daemon:*:*:*:*:*:*:*:*"]}`,
			},
			"already claimed",
		},
		{
			"empty nmap_alias",
			map[string]string{"x": `{"name":"X","nmap_aliases":["   "]}`},
			"nmap_aliases",
		},
		{
			"duplicate nmap_alias within product",
			map[string]string{"x": `{"name":"X","nmap_aliases":["OpenSSH","openssh"]}`},
			"duplicate alias",
		},
		{
			"duplicate nmap_alias across products",
			map[string]string{
				"a": `{"name":"A","nmap_aliases":["Postfix smtpd"]}`,
				"b": `{"name":"B","nmap_aliases":["postfix smtpd"]}`,
			},
			"already claimed",
		},
	}
	for _, tc := range cases {
		if _, err := local.Read(withProducts(tc.files)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got err %v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func TestSeedNmapProductsResolveCleanly(t *testing.T) {
	b, err := local.Read(definitions.FS())
	if err != nil {
		t.Fatal(err)
	}
	byCPE := map[cpe.ProductKey]string{}
	byNmapAlias := map[string]string{}
	for _, r := range b.Records {
		if r.Kind != local.KindProduct {
			continue
		}
		p, err := local.DecodeProduct(r.Document)
		if err != nil {
			t.Fatalf("%s: %v", r.Key, err)
		}
		keys, err := local.ProductCPEKeys(p)
		if err != nil {
			t.Fatalf("%s: %v", r.Key, err)
		}
		for _, k := range keys {
			byCPE[k] = r.Key
		}
		for _, a := range p.NmapAliases {
			byNmapAlias[names.Normalize(a)] = r.Key
		}
	}

	wantCPEs := map[string]string{
		"cpe:/a:openbsd:openssh:9.6p1":          "openssh",
		"cpe:/a:apache:http_server:2.4.58":      "apache-http-server",
		"cpe:/a:igor_sysoev:nginx:1.25.4":       "nginx",
		"cpe:/a:f5:nginx:1.25.4":                "nginx",
		"cpe:/a:postfix:postfix:3.8.6":          "postfix",
		"cpe:/a:exim:exim:4.97":                 "exim",
		"cpe:/a:dovecot:dovecot:2.3.21":         "dovecot",
		"cpe:/a:postgresql:postgresql:16.2":     "postgresql",
		"cpe:/a:redis:redis:7.2.4":              "redis",
		"cpe:/a:haproxy:haproxy:2.9.6":          "haproxy",
		"cpe:/a:samba:samba:4.19.5":             "samba",
		"cpe:/a:microsoft:iis:10.0":             "iis",
		"cpe:/a:isc:bind:9.18.24":               "isc-bind",
		"cpe:/a:vsftpd_project:vsftpd:3.0.5":    "vsftpd",
		"cpe:/a:proftpd:proftpd:1.3.8":          "proftpd",
		"cpe:/a:mariadb:mariadb:11.3.2":         "mariadb",
		"cpe:/a:oracle:mysql:8.0.36":            "mysql",
		"cpe:/a:mongodb:mongodb:7.0.8":          "mongodb",
		"cpe:/a:elastic:elasticsearch:8.13.0":   "elasticsearch",
		"cpe:/a:pivotal_software:rabbitmq:3.13": "rabbitmq",
	}
	for raw, want := range wantCPEs {
		parsed, err := cpe.Parse(raw)
		if err != nil {
			t.Fatalf("cpe.Parse(%q): %v", raw, err)
		}
		k, ok := parsed.ApplicationKey()
		if !ok {
			t.Fatalf("%q: not an application key", raw)
		}
		if got := byCPE[k.ProductKey()]; got != want {
			t.Errorf("CPE %q -> %q, want %q", raw, got, want)
		}
	}

	wantAliases := map[string]string{
		"OpenSSH":               "openssh",
		"Apache httpd":          "apache-http-server",
		"Postfix smtpd":         "postfix",
		"Exim smtpd":            "exim",
		"Dovecot imapd":         "dovecot",
		"PostgreSQL DB":         "postgresql",
		"Redis key-value store": "redis",
		"HAProxy http proxy":    "haproxy",
		"Samba smbd":            "samba",
		"Microsoft IIS httpd":   "iis",
		"ISC BIND":              "isc-bind",
		"vsftpd":                "vsftpd",
		"ProFTPD":               "proftpd",
	}
	for raw, want := range wantAliases {
		if got := byNmapAlias[names.Normalize(raw)]; got != want {
			t.Errorf("nmap alias %q -> %q, want %q", raw, got, want)
		}
	}
}

func TestReadProductDeliveryAndServicesValidation(t *testing.T) {
	valid := `{
		"name": "Amazon ELB",
		"delivery": "managed_service",
		"services": [{
			"key": "aws.elb",
			"display_name": "AWS Elastic Load Balancing",
			"types": ["load_balancer"],
			"dns_rules": [{
				"record_type": "CNAME",
				"match_field": "target",
				"matcher_type": "suffix",
				"pattern": "elb.amazonaws.com",
				"confidence": 0.95
			}]
		}]
	}`
	if _, err := local.Read(defs(valid)); err != nil {
		t.Fatalf("valid product with delivery and services refused: %v", err)
	}
	if _, err := local.Read(defs(`{"name":"AWS Certificate Manager","delivery":"managed_service","cpe_vendor":"","cpe_product":""}`)); err != nil {
		t.Fatalf("valid product with explicit empty CPE clear refused: %v", err)
	}

	badCases := []struct {
		name string
		fs   fstest.MapFS
		want string
	}{
		{
			name: "invalid delivery",
			fs:   defs(`{"name":"X","delivery":"cloud"}`),
			want: "delivery",
		},
		{
			name: "empty service key",
			fs:   defs(`{"name":"X","services":[{"key":"","types":["load_balancer"]}]}`),
			want: "empty key",
		},
		{
			name: "missing service types",
			fs:   defs(`{"name":"X","services":[{"key":"x.lb","types":[]}]}`),
			want: "at least one type",
		},
		{
			name: "unknown service type typo",
			fs:   defs(`{"name":"X","services":[{"key":"x.lb","types":["load_balencer"]}]}`),
			want: "unknown service type",
		},
		{
			name: "unknown dns rule matcher_type",
			fs:   defs(`{"name":"X","services":[{"key":"x.lb","types":["load_balancer"],"dns_rules":[{"record_type":"CNAME","match_field":"target","matcher_type":"bogus","pattern":"x.test"}]}]}`),
			want: "unknown matcher_type",
		},
		{
			name: "duplicate service key across files",
			fs: fstest.MapFS{
				"products/a.json": {Data: []byte(`{"name":"A","services":[{"key":"dup.svc","types":["load_balancer"]}]}`)},
				"products/b.json": {Data: []byte(`{"name":"B","services":[{"key":"dup.svc","types":["load_balancer"]}]}`)},
				"protocols.json":  {Data: []byte(`[]`)},
			},
			want: "already claimed",
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := local.Read(tc.fs)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Read() err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestProductCPEKeysCarryThePart(t *testing.T) {
	str := func(v string) *string { return &v }
	k := func(part, v, p string) cpe.ProductKey {
		key, err := cpe.NewProductKey(part, v, p)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	got, err := local.ProductCPEKeys(local.Product{CPEPart: str("o"), CPEVendor: str("linux"), CPEProduct: str("linux_kernel"),
		CPEAliases: []string{"cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"}})
	if err != nil || !slices.Equal(got, []cpe.ProductKey{k("o", "linux", "linux_kernel"), k("o", "canonical", "ubuntu_linux")}) {
		t.Fatalf("got %v, %v", got, err)
	}
	got, err = local.ProductCPEKeys(local.Product{CPEVendor: str("f5"), CPEProduct: str("nginx")})
	if err != nil || !slices.Equal(got, []cpe.ProductKey{k("a", "f5", "nginx")}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestTheSameNameInTwoPartsIsNotADuplicate(t *testing.T) {
	fsys := fstest.MapFS{
		"protocols.json":  {Data: []byte(`["IMAP"]`)},
		"pulled.json":     {Data: []byte(`{}`)},
		"products/a.json": {Data: []byte(`{"name":"A","cpe_vendor":"v","cpe_product":"p"}`)},
		"products/b.json": {Data: []byte(`{"name":"B","cpe_part":"o","cpe_vendor":"v","cpe_product":"p"}`)},
	}
	if _, err := local.Read(fsys); err != nil {
		t.Fatal(err)
	}
}
