package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestNetworkServiceRoutesNeedASession(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	for _, r := range [][2]string{
		{"GET", "/api/network-services"},
		{"GET", "/api/network-services/ssh"},
		{"POST", "/api/network-services"},
		{"PUT", "/api/network-services/ssh"},
	} {
		errCode(t, e.do(r[0], r[1], `{}`, "", nil), http.StatusUnauthorized, "unauthorized")
		errCode(t, e.do(r[0], r[1], `{}`, "", nil, bearer("a1")...), http.StatusUnauthorized, "unauthorized")
	}
}

func TestNetworkServiceListDetailCreateAndUpdate(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()

	b, err := local.Read(definitions.FS())
	if err != nil {
		t.Fatal(err)
	}
	pulled, err := local.ReadPulled(definitions.FS())
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.st.ApplyLocal(ctx, b, pulled, b.Version, e.clk.now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Merge(ctx, res.ImportID, e.clk.now()); err != nil {
		t.Fatal(err)
	}

	c := sessionCookie(t, e.login("owner", goodPassword, ""))

	// List with search by alias & filter.
	rec := e.do("GET", "/api/network-services?q=ms-wbt-server&category=remote_access&exposure=avoid_public", "", "", c)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Items   []store.NetworkServiceRow `json:"items"`
		Total   int64                     `json:"total"`
		HasMore bool                      `json:"has_more"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || len(list.Items) != 1 || list.Items[0].Key != "rdp" {
		t.Fatalf("unexpected list: %+v", list)
	}

	// Bad category returns 400.
	errCode(t, e.do("GET", "/api/network-services?category=bogus", "", "", c), http.StatusBadRequest, "bad_request")

	// Detail 200 and 404.
	rec = e.do("GET", "/api/network-services/redis", "", "", c)
	if rec.Code != http.StatusOK {
		t.Fatalf("detail: %d %s", rec.Code, rec.Body.String())
	}
	errCode(t, e.do("GET", "/api/network-services/does-not-exist", "", "", c), http.StatusNotFound, "not_found")

	// Create new service.
	createBody := `{
		"key": "nats",
		"name": "NATS",
		"category": "cache_queue",
		"exposure": "avoid_public",
		"summary": "Cloud-native messaging system.",
		"nmap_names": ["nats"],
		"default_ports": [{"port": 4222, "transport": "tcp", "tls": "starttls"}],
		"security_notes": ["Require authentication and keep off the public internet."]
	}`
	rec = e.do("POST", "/api/network-services", createBody, "", c)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var saved struct {
		Service store.NetworkServiceDetail `json:"service"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Service.Key != "nats" || saved.Service.EditMark == "" || saved.Service.Revision == "" {
		t.Fatalf("saved: %+v", saved.Service)
	}
	rev1 := saved.Service.Revision

	// Duplicate create returns 409 conflict.
	errCode(t, e.do("POST", "/api/network-services", createBody, "", c), http.StatusConflict, "conflict")

	// Alias collision returns 400 bad_request.
	dupAlias := `{
		"key": "nats-two",
		"name": "NATS Two",
		"category": "cache_queue",
		"exposure": "avoid_public",
		"summary": "Duplicate alias.",
		"nmap_names": ["nats"]
	}`
	errCode(t, e.do("POST", "/api/network-services", dupAlias, "", c), http.StatusBadRequest, "bad_request")

	// Update without revision returns 409 conflict.
	missingRev := `{
		"name": "NATS Messaging",
		"category": "messaging",
		"exposure": "avoid_public",
		"summary": "Missing revision.",
		"nmap_names": ["nats"]
	}`
	errCode(t, e.do("PUT", "/api/network-services/nats", missingRev, "", c), http.StatusConflict, "conflict")

	// Update existing service with current revision succeeds.
	updateBody := `{
		"revision": "` + rev1 + `",
		"name": "NATS Messaging",
		"category": "messaging",
		"exposure": "avoid_public",
		"summary": "Updated summary.",
		"nmap_names": ["nats", "nats-server"],
		"default_ports": [{"port": 4222, "transport": "tcp", "tls": "starttls"}],
		"security_notes": ["Keep private."]
	}`
	rec = e.do("PUT", "/api/network-services/nats", updateBody, "", c)
	if rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Service.Name != "NATS Messaging" || saved.Service.Category != "messaging" || len(saved.Service.NmapNames) != 2 || saved.Service.Revision == rev1 {
		t.Fatalf("updated: %+v", saved.Service)
	}

	// Re-submitting the stale rev1 returns 409 conflict and leaves the newer edit intact.
	errCode(t, e.do("PUT", "/api/network-services/nats", updateBody, "", c), http.StatusConflict, "conflict")

	// Update missing key returns 404.
	errCode(t, e.do("PUT", "/api/network-services/nope", updateBody, "", c), http.StatusNotFound, "not_found")
}
