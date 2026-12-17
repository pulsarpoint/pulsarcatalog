// Package api is the HTTP API of PulsarCatalog: sign-in and, on top of it, the data API.
//
// Every error answers {"error": text, "code": code} with one of the codes: unauthorized
// (401), forbidden (403, another Origin), bad_request (400), not_found (404), rate_limited
// (429), conflict (409, an import of the source or a merge is running, the registry bucket is
// not set up or its check is running, a security list's import is running or the lists are off, the names for search are building, a backup or a restore is running,
// the backup is not set up, a publish target's name or place is taken, a key's name is taken, the machine has no
// secret key), internal (500) and unavailable (503, the sign-in limit's store failed).
package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/mcp"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// maxBody is the ceiling of a request body: 1 MiB, copied from PulsarProtect's admin API.
// It is not a measured size. The largest body this API takes is the sign-in's two fields.
const maxBody = 1 << 20

// Server is the API. The clock is injected so tests need no sleeping.
type Server struct {
	st    *store.Store
	cat   *catalog.Service
	clock func() time.Time

	// bg is the context the button's background imports run with (serve's own, so a stop ends
	// them), wg waits for them, and wappalyzer/nmap read upstream repos (tests replace them).
	bg         context.Context
	wg         sync.WaitGroup
	wappalyzer func(ctx context.Context, ref string) (source.Batch, []string, error)
	nmap       func(ctx context.Context, ref string) (source.Batch, error)

	// userByName is the user lookup of the sign-in; tests replace it to count lookups.
	userByName func(ctx context.Context, name string) (store.User, error)

	// mcp is the agents' MCP server, behind the agent-key check.
	mcp http.Handler

	// sched is serve's jobs the admin starts or shows: the registry check and the backup's
	// work (the page, back up now, restore); without SetSchedules it has no bucket, and the
	// pages say the registry and the backup are not set up.
	sched *schedule.Schedules
}

// New returns the API on the store; cat makes the version of what a request changed (its
// pushes run in the background) and holds the publish targets.
func New(st *store.Store, cat *catalog.Service, clock func() time.Time) *Server {
	st.SetClock(clock) // the store's caches expire by the server's clock
	return &Server{st: st, cat: cat, clock: clock, userByName: st.UserByName, bg: context.Background(), wappalyzer: cat.DownloadWappalyzer, nmap: downloadNmap,
		mcp:   mcp.Handler(mcp.Deps{Store: st, KeyName: KeyName}),
		sched: schedule.New(schedule.Config{Store: st, Clock: clock, Logf: logf})}
}

// SetSchedules gives the server serve's backup (its bucket, prefix and Restart).
func (s *Server) SetSchedules(b *schedule.Schedules) { s.sched = b }

// logf is the log of the server's own backup, which has no bucket and so never runs.
func logf(format string, args ...any) { slog.Error(fmt.Sprintf(format, args...)) }

// Background sets the context the background imports run with: serve's, so that a stop
// cancels them.
func (s *Server) Background(ctx context.Context) { s.bg = ctx }

// Wait waits for the background imports to end.
func (s *Server) Wait() { s.wg.Wait() }

// Handler returns the API's routes. Every handler of a later task is registered here and
// wrapped in authed.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.Handle("GET /api/me", s.authed(s.me))
	mux.Handle("PUT /api/me/prefs/vuln-sort", s.authed(s.pinVulnSort))
	mux.Handle("DELETE /api/me/prefs/vuln-sort", s.authed(s.unpinVulnSort))
	mux.Handle("GET /api/entries", s.authed(s.entries))
	mux.Handle("GET /api/entries/cpe-options", s.authed(s.entryCPEOptions))
	mux.Handle("GET /api/entries/{key}", s.authed(s.entry))
	mux.Handle("GET /api/entries/{key}/security", s.authed(s.entrySecurity))
	mux.Handle("PUT /api/entries/{key}/replaced-by", s.authed(s.setReplacedBy))
	mux.Handle("GET /api/vendors", s.authed(s.vendors))
	mux.Handle("GET /api/vendors/{key}", s.authed(s.vendor))
	mux.Handle("GET /api/providers", s.authed(s.providers))
	mux.Handle("GET /api/providers/{slug}", s.authed(s.provider))
	mux.Handle("GET /api/providers/{slug}/ranges", s.authed(s.providerRanges))
	mux.Handle("GET /api/provider-services", s.authed(s.providerServices))
	mux.Handle("GET /api/provider-ranges", s.authed(s.providerRangesSearch))
	mux.Handle("GET /api/detections", s.authed(s.detections))
	mux.Handle("GET /api/network-services", s.authed(s.networkServices))
	mux.Handle("GET /api/network-services/{key}", s.authed(s.networkService))
	mux.Handle("POST /api/network-services", s.authed(s.createNetworkService))
	mux.Handle("PUT /api/network-services/{key}", s.authed(s.updateNetworkService))
	mux.Handle("GET /api/imports", s.authed(s.imports))
	mux.Handle("GET /api/imports/{id}", s.authed(s.importByID))
	mux.Handle("GET /api/imports/wappalyzer/settings", s.authed(s.wappalyzerSettings))
	mux.Handle("PUT /api/imports/wappalyzer/settings", s.authed(s.editWappalyzer))
	mux.Handle("POST /api/imports/wappalyzer/test", s.authed(s.editWappalyzer))
	mux.Handle("POST /api/imports/wappalyzer", s.authed(s.startWappalyzer))
	mux.Handle("POST /api/imports/nmap", s.authed(s.startNmap))
	mux.Handle("POST /api/imports/registry", s.authed(s.startRegistry))
	mux.Handle("POST /api/imports/security/{feed}", s.authed(s.startSecurity))
	mux.Handle("POST /api/imports/security-names", s.authed(s.startSecurityNames))
	mux.Handle("GET /api/vulnerabilities", s.authed(s.vulnerabilities))
	mux.Handle("GET /api/vulnerabilities/names", s.authed(s.securityNameSuggestions))
	mux.Handle("GET /api/vulnerabilities/{id}", s.authed(s.vulnerability))
	mux.Handle("GET /api/security-lists", s.authed(s.securityLists))
	mux.Handle("GET /api/security-lists/{key}", s.authed(s.securityList))
	mux.Handle("GET /api/end-of-life", s.authed(s.endOfLife))
	mux.Handle("GET /api/end-of-life/{name}", s.authed(s.endOfLifeProduct))
	mux.Handle("POST /api/imports/merge", s.authed(s.startMerge))
	mux.Handle("GET /api/nmap-entries", s.authed(s.nmapEntries))
	mux.Handle("GET /api/nmap-entries/detail", s.authed(s.nmapEntry))
	mux.Handle("POST /api/nmap-entries/map", s.authed(s.mapNmapEntry))
	mux.Handle("POST /api/nmap-entries/unmap", s.authed(s.unmapNmapEntry))
	mux.Handle("POST /api/nmap-entries/create-product", s.authed(s.createProductFromNmapEntry))
	mux.Handle("POST /api/nmap-entries/ignore", s.authed(s.ignoreNmapEntry))
	mux.Handle("POST /api/nmap-entries/unignore", s.authed(s.unignoreNmapEntry))
	mux.Handle("GET /api/published-versions", s.authed(s.publishedVersions))
	mux.Handle("GET /api/icons/{sha256}", s.authed(s.icon))
	mux.Handle("POST /api/v1/unknown-names", s.keyed("client", s.postUnknownNames))
	mux.Handle("GET /api/unknown-names", s.authed(s.unknownNames))
	mux.Handle("GET /api/unknown-names/{normalized}", s.authed(s.unknownName))
	mux.Handle("GET /api/proposals", s.authed(s.proposals))
	mux.Handle("GET /api/proposals/{id}", s.authed(s.proposal))
	mux.Handle("POST /api/proposals/{id}/accept", s.authed(s.acceptProposal))
	mux.Handle("POST /api/proposals/{id}/reject", s.authed(s.rejectProposal))
	mux.Handle("POST /api/v1/proposals/import", s.keyed("client", s.importProposals))
	mux.Handle("GET /api/backups", s.authed(s.backupsPage))
	mux.Handle("PUT /api/backups/settings", s.authed(s.saveBackupSettings))
	mux.Handle("POST /api/backups", s.authed(s.backUpNow))
	mux.Handle("POST /api/backups/restore", s.authed(s.restore))
	mux.Handle("DELETE /api/backups/old-databases/{name}", s.authed(s.deleteOldDatabase))
	mux.Handle("GET /api/tasks", s.authed(s.tasks))
	mux.Handle("GET /api/publish-targets", s.authed(s.publishTargets))
	mux.Handle("POST /api/publish-targets", s.authed(s.addPublishTarget))
	mux.Handle("PUT /api/publish-targets/{id}", s.authed(s.savePublishTarget))
	mux.Handle("DELETE /api/publish-targets/{id}", s.authed(s.removePublishTarget))
	mux.Handle("POST /api/publish-targets/{id}/push", s.authed(s.pushPublishTarget))
	mux.Handle("POST /api/publish-targets/{id}/check", s.authed(s.checkPublishTarget))
	mux.Handle("POST /api/publish-targets/push", s.authed(s.pushAllPublishTargets))
	mux.Handle("POST /api/publish-targets/{id}/nuclei/push", s.authed(s.pushNucleiTarget))
	mux.Handle("POST /api/publish-targets/nuclei/push", s.authed(s.pushNucleiAll))
	mux.Handle("POST /api/publish-targets/{id}/nuclei/publish-anyway", s.authed(s.publishNucleiAnyway))
	mux.Handle("POST /api/publish-targets/{id}/security/push", s.authed(s.pushSecurityTarget))
	mux.Handle("POST /api/publish-targets/security/push", s.authed(s.pushSecurityAll))
	mux.Handle("GET /api/nuclei/templates", s.authed(s.nucleiTemplates))
	mux.Handle("GET /api/nuclei/templates/{slug}/{path...}", s.authed(s.nucleiTemplate))
	mux.Handle("POST /api/nuclei/templates/decide", s.authed(s.decideNucleiTemplate))
	mux.Handle("POST /api/nuclei/templates/decide-all", s.authed(s.decideNucleiTemplates))
	mux.Handle("GET /api/nuclei/sources", s.authed(s.nucleiSources))
	mux.Handle("POST /api/nuclei/sources", s.authed(s.addNucleiSource))
	mux.Handle("PUT /api/nuclei/sources/{id}", s.authed(s.saveNucleiSource))
	mux.Handle("POST /api/nuclei/sources/{id}/preview", s.authed(s.previewNucleiSource))
	mux.Handle("DELETE /api/nuclei/sources/{id}", s.authed(s.removeNucleiSource))
	mux.Handle("POST /api/nuclei/sources/{id}/import", s.authed(s.startNucleiSource))
	mux.Handle("GET /api/keys", s.authed(s.keys))
	mux.Handle("POST /api/keys", s.authed(s.addKey))
	mux.Handle("DELETE /api/keys/{name}", s.authed(s.removeKey))
	mux.Handle("/api/mcp", s.keyed("agent", s.mcp.ServeHTTP))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such API path")
	})
	return s.sameOrigin(mux)
}

// sameOrigin refuses a state-changing request whose Origin header names another host than
// the request's Host. A request without an Origin header (command-line clients) passes.
func (s *Server) sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || u.Host == "" || u.Host != r.Host {
					httpx.WriteErr(w, http.StatusForbidden, "forbidden", "the request comes from another origin")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

type ctxKey struct{}

// Username is the signed-in user of a request that went through authed; "" otherwise.
func Username(ctx context.Context) string {
	u, _ := ctx.Value(ctxKey{}).(string)
	return u
}
