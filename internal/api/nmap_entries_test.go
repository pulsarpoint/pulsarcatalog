package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestNmapImportAndMappingAPI(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()

	probes := `
Probe TCP NULL q||
match ssh m|^SSH-2\.0-OpenSSH| p/OpenSSH/ cpe:/a:openbsd:openssh:$1/
match http m|^HTTP.*Noise| p/Embedded HTTP Server/
`
	ref := strings.Repeat("a", 40)
	e.srv.NmapForTest(func(context.Context, string) (source.Batch, error) {
		return nmap.Parse([]byte(probes), ref)
	})

	// 1. Trigger Nmap import via POST /api/imports/nmap.
	w := e.do("POST", "/api/imports/nmap", `{"ref":""}`, "", c)
	if w.Code != http.StatusAccepted {
		t.Fatalf("POST /api/imports/nmap: %d %s", w.Code, w.Body)
	}
	var started startAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &started); err != nil || started.ID == 0 {
		t.Fatalf("%v %s", err, w.Body)
	}
	e.srv.Wait()
	if st, errText, _ := e.importRow(started.ID); st != "merged" {
		t.Fatalf("nmap import status = %q (err=%q), want merged", st, errText)
	}

	// 2. List entries via GET /api/nmap-entries.
	var list store.NmapEntryList
	get(t, e, c, "/api/nmap-entries?kind=cpe", &list)
	if list.Total != 1 || len(list.Items) != 1 || list.Items[0].Key != "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*" {
		t.Fatalf("list cpe = %+v", list)
	}

	// 3. Detail endpoint handles CPE special chars via query params.
	var detail store.NmapEntry
	get(t, e, c, "/api/nmap-entries/detail?kind=cpe&key="+url.QueryEscape(list.Items[0].Key), &detail)
	if detail.Key != list.Items[0].Key || len(detail.EvidenceLines) != 1 {
		t.Fatalf("detail = %+v", detail)
	}

	// 4. Create product from OpenSSH CPE.
	createBody := `{
		"kind": "cpe",
		"key": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
		"definition": {
			"name": "OpenSSH",
			"cpe_vendor": "openbsd",
			"cpe_product": "openssh",
			"nmap_aliases": ["OpenSSH"]
		}
	}`
	w = e.do("POST", "/api/nmap-entries/create-product", createBody, "", c)
	if w.Code != http.StatusCreated {
		t.Fatalf("create-product: %d %s", w.Code, w.Body)
	}
	var created struct {
		ProductKey string          `json:"product_key"`
		Entry      store.NmapEntry `json:"entry"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ProductKey != "openssh" || created.Entry.ApprovedProductKey != "openssh" || created.Entry.Resolution != "approved" {
		t.Fatalf("created = %+v", created)
	}

	// 5. Ignore then unignore Embedded HTTP Server.
	w = e.do("POST", "/api/nmap-entries/ignore", `{"kind":"product_name","key":"embedded http server","reason":"generic_banner","note":"generic"}`, "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("ignore: %d %s", w.Code, w.Body)
	}
	get(t, e, c, "/api/nmap-entries/detail?kind=product_name&key="+url.QueryEscape("embedded http server"), &detail)
	if !detail.Ignored || detail.IgnoreReason != "generic_banner" {
		t.Fatalf("after ignore = %+v", detail)
	}

	w = e.do("POST", "/api/nmap-entries/unignore", `{"kind":"product_name","key":"embedded http server"}`, "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("unignore: %d %s", w.Code, w.Body)
	}
	get(t, e, c, "/api/nmap-entries/detail?kind=product_name&key="+url.QueryEscape("embedded http server"), &detail)
	if detail.Ignored {
		t.Fatalf("after unignore still ignored: %+v", detail)
	}

	// 6. Create a second product, map "embedded http server" to openssh, remap it directly to
	// the second product via POST /api/nmap-entries/map, then unmap via POST /api/nmap-entries/unmap.
	w = e.do("POST", "/api/nmap-entries/create-product", `{"kind":"product_name","key":"embedded http server","definition":{"name":"Alt HTTP"}}`, "", c)
	if w.Code != http.StatusCreated {
		t.Fatalf("create second product: %d %s", w.Code, w.Body)
	}

	w = e.do("POST", "/api/nmap-entries/map", `{"kind":"product_name","key":"embedded http server","product_key":"openssh"}`, "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("map product_name: %d %s", w.Code, w.Body)
	}
	get(t, e, c, "/api/nmap-entries/detail?kind=product_name&key="+url.QueryEscape("embedded http server"), &detail)
	if detail.ApprovedProductKey != "openssh" || detail.Resolution != "approved" {
		t.Fatalf("after map = %+v", detail)
	}

	w = e.do("POST", "/api/nmap-entries/map", `{"kind":"product_name","key":"embedded http server","product_key":"alt-http"}`, "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("remap product_name: %d %s", w.Code, w.Body)
	}
	get(t, e, c, "/api/nmap-entries/detail?kind=product_name&key="+url.QueryEscape("embedded http server"), &detail)
	if detail.ApprovedProductKey != "alt-http" || detail.Resolution != "approved" {
		t.Fatalf("after remap = %+v", detail)
	}

	w = e.do("POST", "/api/nmap-entries/unmap", `{"kind":"product_name","key":"embedded http server"}`, "", c)
	if w.Code != http.StatusOK {
		t.Fatalf("unmap product_name: %d %s", w.Code, w.Body)
	}
	get(t, e, c, "/api/nmap-entries/detail?kind=product_name&key="+url.QueryEscape("embedded http server"), &detail)
	if detail.ApprovedProductKey != "" || detail.Resolution == "approved" {
		t.Fatalf("after unmap = %+v", detail)
	}

	// Unmapping an unmapped entry returns 400.
	w = e.do("POST", "/api/nmap-entries/unmap", `{"kind":"product_name","key":"embedded http server"}`, "", c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("second unmap: got %d %s, want 400", w.Code, w.Body)
	}
}
