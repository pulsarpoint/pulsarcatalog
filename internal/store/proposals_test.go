package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func proposalClock() time.Time { return at }

// proposalCatalogue applies a folder of `local` products and merges it: each record's key is
// the key the merge gives its product (the slug of its name).
func proposalCatalogue(t *testing.T, recs ...source.Record) (*store.Store, *sql.DB) {
	t.Helper()
	st, d := localStore(t)
	if len(recs) == 0 {
		recs = []source.Record{rec("product", "exim", `{"name":"Exim"}`)}
	}
	res, err := st.ApplyLocal(t.Context(), folder(recs...), local.Pulled{}, "f1", at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(t.Context(), res.ImportID, at); err != nil {
		t.Fatal(err)
	}
	return st, d
}

func definition(key, doc string) store.NewProposal {
	return store.NewProposal{Kind: store.ProposalDefinition, ProductKey: key, Definition: json.RawMessage(doc),
		Reason: "the vendor's site says so", SourceURL: "https://example.org/product"}
}

func propose(t *testing.T, st *store.Store, p store.NewProposal) int64 {
	t.Helper()
	id, err := st.Propose(t.Context(), p, "agent1", at)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func proposal(t *testing.T, st *store.Store, id int64) store.Proposal {
	t.Helper()
	p, err := st.Proposal(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func one(t *testing.T, d *sql.DB, query string, args ...any) string {
	t.Helper()
	var s string
	if err := d.QueryRowContext(t.Context(), query, args...).Scan(&s); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return s
}

func pendingNow(t *testing.T, st *store.Store) bool {
	t.Helper()
	p, _, err := st.PublishState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAcceptWhileUnchanged(t *testing.T) {
	st, d := proposalCatalogue(t)
	svc := catalog.New(st, proposalClock)
	before, err := svc.Make(t.Context())
	if err != nil || before == 0 {
		t.Fatalf("published %d: %v", before, err)
	}
	id := propose(t, st, definition("exim", `{"name":"Exim", "website":"https://exim.org"}`))
	p := proposal(t, st, id)
	if p.State != store.ProposalOpen || p.Kind != store.ProposalDefinition || p.ProductKey != "exim" || p.Name != "Exim" ||
		p.SeenDefinition != `{"name": "Exim"}` || p.SeenMark != "" || p.ProposedBy != "agent1" || !p.CreatedAt.Equal(at) {
		t.Fatalf("proposal %+v", p)
	}
	v, err := svc.Accept(t.Context(), id, "owner")
	if err != nil || v <= before {
		t.Fatalf("accept published %d (before %d): %v", v, before, err)
	}
	p = proposal(t, st, id)
	if p.State != store.ProposalAccepted || p.DecidedBy != "owner" || p.DecidedAt == nil {
		t.Fatalf("decided %+v", p)
	}
	if got := localDoc(t, st, "exim"); !strings.Contains(got, "https://exim.org") {
		t.Fatalf("local record %s", got)
	}
	e, err := st.ExportLocal(t.Context())
	if err != nil || len(e.Marks["exim"]) != 32 {
		t.Fatalf("mark %+v %v", e.Marks, err)
	}
	if w := one(t, d, `SELECT website FROM products WHERE key = 'exim'`); w != "https://exim.org" {
		t.Fatalf("the merge did not run: website %q", w)
	}
	if s := one(t, d, `SELECT status FROM imports WHERE version = $1`, "accept "+e.Marks["exim"]); s != "merged" {
		t.Fatalf("the accept's import is %q", s)
	}
	if pendingNow(t, st) {
		t.Fatal("pending after a published accept")
	}
}

func TestAcceptRefusedWhenTheProductChanged(t *testing.T) {
	st, d := proposalCatalogue(t)
	svc := catalog.New(st, proposalClock)
	id := propose(t, st, definition("exim", `{"name":"Exim","website":"https://exim.org"}`))
	// another accept wrote the product meanwhile
	tx, err := d.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.WriteLocalDefinition(t.Context(), dbq.New(tx), "exim", json.RawMessage(`{"name":"Exim","icon":"exim.svg"}`), "other", at); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Accept(t.Context(), id, "owner"); !errors.Is(err, store.ErrProposalStale) {
		t.Fatalf("accept: %v", err)
	}
	if p := proposal(t, st, id); p.State != store.ProposalOpen {
		t.Fatalf("state %s", p.State)
	}
	if got := localDoc(t, st, "exim"); strings.Contains(got, "exim.org") {
		t.Fatalf("a stale proposal was written: %s", got)
	}
	if stale, err := st.ProposalStale(t.Context(), proposal(t, st, id)); err != nil || !stale {
		t.Fatalf("stale %v %v", stale, err)
	}

	// only the mark changed: still stale
	id2 := func() int64 {
		if err := st.Reject(t.Context(), id, "owner", "stale", at); err != nil {
			t.Fatal(err)
		}
		return propose(t, st, definition("exim", `{"name":"Exim","website":"https://exim.org"}`))
	}()
	if _, err := d.ExecContext(t.Context(), `UPDATE local_marks SET edit_mark = 'other' WHERE key = 'exim'`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Accept(t.Context(), id2, "owner"); !errors.Is(err, store.ErrProposalStale) {
		t.Fatalf("accept after a new mark: %v", err)
	}
}

func TestOneOpenProposalPerProduct(t *testing.T) {
	st, _ := proposalCatalogue(t)
	id := propose(t, st, definition("exim", `{"name":"Exim","website":"https://exim.org"}`))
	if _, err := st.Propose(t.Context(), definition("exim", `{"name":"Exim","icon":"x.svg"}`), "agent2", at); !errors.Is(err, store.ErrProposalOpen) {
		t.Fatalf("second open proposal: %v", err)
	}
	if err := st.Reject(t.Context(), id, "owner", "not the vendor's page", at); err != nil {
		t.Fatal(err)
	}
	propose(t, st, definition("exim", `{"name":"Exim","icon":"x.svg"}`))
}

func TestOneOpenProposalPerNewProductName(t *testing.T) {
	st, _ := proposalCatalogue(t)
	id := propose(t, st, definition("", `{"name":"Foo"}`))
	if p := proposal(t, st, id); p.ProductKey != "" || p.Name != "Foo" || p.NormalizedName != "foo" || p.SeenDefinition != "" {
		t.Fatalf("new product proposal %+v", p)
	}
	if _, err := st.Propose(t.Context(), definition("", `{"name":"foo "}`), "agent2", at); !errors.Is(err, store.ErrProposalOpen) {
		t.Fatalf("the same new name again: %v", err)
	}
	propose(t, st, definition("", `{"name":"Bar"}`))
}

func TestANewProductNeverOverwritesALocalRecord(t *testing.T) {
	// the `local` record "foo" is another product's (its merge key is bar-server)
	st, d := proposalCatalogue(t, rec("product", "foo", `{"name":"Bar Server"}`))
	svc := catalog.New(st, proposalClock)
	id := propose(t, st, definition("", `{"name":"Foo","website":"https://foo.example"}`))
	if _, err := svc.Accept(t.Context(), id, "owner"); err != nil {
		t.Fatal(err)
	}
	if got := localDoc(t, st, "foo"); got != `{"name": "Bar Server"}` {
		t.Fatalf("the record foo was overwritten: %s", got)
	}
	if got := localDoc(t, st, "foo-2"); !strings.Contains(got, `"Foo"`) {
		t.Fatalf("foo-2: %s", got)
	}
	if n := one(t, d, `SELECT name FROM products WHERE website = 'https://foo.example' AND retired_at IS NULL`); n != "Foo" {
		t.Fatalf("the merge made %q", n)
	}
	if n := one(t, d, `SELECT name FROM products WHERE key = 'bar-server'`); n != "Bar Server" {
		t.Fatalf("bar-server is %q", n)
	}
}

func TestAnAcceptSurvivesAFailedMake(t *testing.T) {
	st, d := proposalCatalogue(t)
	svc := catalog.New(st, proposalClock)
	// the version's record fails after the accept committed
	if _, err := d.ExecContext(t.Context(), `
		CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse BEFORE INSERT ON published_versions FOR EACH ROW EXECUTE FUNCTION refuse();`); err != nil {
		t.Fatal(err)
	}
	id := propose(t, st, definition("exim", `{"name":"Exim","website":"https://exim.org"}`))
	v, err := svc.Accept(t.Context(), id, "owner")
	if !errors.Is(err, catalog.ErrAcceptedNotPublished) || v != 0 {
		t.Fatalf("accept with the make failing: %d %v", v, err)
	}
	if p := proposal(t, st, id); p.State != store.ProposalAccepted {
		t.Fatalf("state %s", p.State)
	}
	if got := localDoc(t, st, "exim"); !strings.Contains(got, "https://exim.org") {
		t.Fatalf("local record %s", got)
	}
	if w := one(t, d, `SELECT website FROM products WHERE key = 'exim'`); w != "https://exim.org" {
		t.Fatalf("website %q", w)
	}
	if !pendingNow(t, st) {
		t.Fatal("a failed make left pending false")
	}
}

func TestRejectNeedsAReason(t *testing.T) {
	st, _ := proposalCatalogue(t)
	svc := catalog.New(st, proposalClock)
	id := propose(t, st, definition("exim", `{"name":"Exim","website":"https://exim.org"}`))
	for _, r := range []string{"", "  \n "} {
		if err := st.Reject(t.Context(), id, "owner", r, at); !errors.Is(err, store.ErrProposalNoReason) {
			t.Fatalf("reason %q: %v", r, err)
		}
	}
	if p := proposal(t, st, id); p.State != store.ProposalOpen {
		t.Fatalf("state %s", p.State)
	}
	if err := st.Reject(t.Context(), id, "owner", " the site is a reseller's ", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	p := proposal(t, st, id)
	if p.State != store.ProposalRejected || p.RejectReason != "the site is a reseller's" || p.DecidedBy != "owner" ||
		p.DecidedAt == nil || !p.DecidedAt.Equal(at.Add(time.Minute)) {
		t.Fatalf("rejected %+v", p)
	}
	if err := st.Reject(t.Context(), id, "owner", "again", at); !errors.Is(err, store.ErrProposalDecided) {
		t.Fatalf("a second decision: %v", err)
	}
	if _, err := svc.Accept(t.Context(), id, "owner"); !errors.Is(err, store.ErrProposalDecided) {
		t.Fatalf("accept of a rejected one: %v", err)
	}
	if err := st.Reject(t.Context(), id+100, "owner", "x", at); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no such proposal: %v", err)
	}
}

func TestAProposalWithAPatternGoCannotCompileIsRefused(t *testing.T) {
	st, d := proposalCatalogue(t)
	svc := catalog.New(st, proposalClock)
	for _, field := range []string{"banner_patterns", "server_patterns", "powered_by_patterns", "generator_patterns"} {
		doc, _ := json.Marshal(map[string]any{"name": "Exim", field: []string{"(?=x)"}})
		_, err := st.Propose(t.Context(), definition("exim", string(doc)), "agent1", at)
		var refused *store.ProposalRefused
		if !errors.As(err, &refused) || !strings.Contains(err.Error(), "(?=x)") || !strings.Contains(err.Error(), field) {
			t.Fatalf("%s: %v", field, err)
		}
	}
	id := propose(t, st, definition("exim", `{"name":"Exim","banner_patterns":["exim"]}`))
	imports := one(t, d, `SELECT count(*)::text FROM imports`)
	// the stored definition is changed behind the store's back: the accept compiles again
	if _, err := d.ExecContext(t.Context(), `UPDATE proposals SET definition = '{"name":"Exim","banner_patterns":["(?=x)"]}' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Accept(t.Context(), id, "owner")
	if !errors.Is(err, store.ErrProposalCannotApply) || !strings.Contains(err.Error(), "(?=x)") {
		t.Fatalf("accept: %v", err)
	}
	if p := proposal(t, st, id); p.State != store.ProposalOpen {
		t.Fatalf("state %s", p.State)
	}
	if got := localDoc(t, st, "exim"); got != `{"name": "Exim"}` {
		t.Fatalf("local record %s", got)
	}
	if n := one(t, d, `SELECT count(*)::text FROM imports`); n != imports {
		t.Fatalf("imports rows %s, were %s", n, imports)
	}
}

func TestAReplacementProposalSetsReplacedBy(t *testing.T) {
	st, d := localStore(t)
	ctx := t.Context()
	wap := func(v string, names ...string) {
		t.Helper()
		var recs []source.Record
		for _, n := range names {
			recs = append(recs, rec("technology", n, `{}`))
		}
		res, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: v, Records: recs}, nil, "test", at)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Merge(ctx, res.ID, at); err != nil {
			t.Fatal(err)
		}
	}
	wap("a", "Nginx", "Gone")
	wap("b", "Nginx") // gone is retired
	svc := catalog.New(st, proposalClock)
	replacement := func(key, target string) store.NewProposal {
		return store.NewProposal{Kind: store.ProposalReplacement, ProductKey: key, ReplacedBy: target,
			Reason: "renamed", SourceURL: "https://example.org/rename"}
	}
	for _, bad := range []store.NewProposal{replacement("nginx", "gone"), replacement("gone", "nope"), replacement("nope", "nginx"),
		replacement("gone", "")} {
		var refused *store.ProposalRefused
		if _, err := st.Propose(ctx, bad, "agent1", at); !errors.As(err, &refused) {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
	id := propose(t, st, replacement("gone", "nginx"))
	if p := proposal(t, st, id); p.Kind != store.ProposalReplacement || p.ReplacedBy != "nginx" || p.Definition != "" {
		t.Fatalf("%+v", p)
	}
	v, err := svc.Accept(ctx, id, "owner")
	if err != nil || v == 0 {
		t.Fatalf("accept published %d: %v", v, err)
	}
	if r := one(t, d, `SELECT coalesce(replaced_by, '') FROM products WHERE key = 'gone'`); r != "nginx" {
		t.Fatalf("replaced_by %q", r)
	}
	if by := one(t, d, `SELECT "by" FROM replaced_by_log WHERE key = 'gone'`); by != "owner" {
		t.Fatalf("log by %q", by)
	}
	if p := proposal(t, st, id); p.State != store.ProposalAccepted {
		t.Fatalf("state %s", p.State)
	}
}

func TestImportedProposalsKeepTheirStateAndAreImportedOnce(t *testing.T) {
	st, _ := proposalCatalogue(t)
	created := at.Add(-48 * time.Hour)
	decided := at.Add(-24 * time.Hour)
	ps := []store.ImportedProposal{
		{ID: 7, ProductKey: "exim", Definition: json.RawMessage(`{"name":"Exim","website":"https://exim.org"}`),
			SeenDefinition: json.RawMessage(`{"name":"Exim"}`), Reason: "r1", SourceURL: "https://exim.org", ProposedBy: "agent-pp",
			CreatedAt: created, State: store.ProposalOpen},
		{ID: 8, ProductKey: "postfix", Definition: json.RawMessage(`{"name":"Postfix"}`), Reason: "r2", SourceURL: "https://postfix.org",
			ProposedBy: "agent-pp", CreatedAt: created, State: store.ProposalRejected, DecidedBy: "goran", DecidedAt: &decided,
			RejectReason: "not a product"},
		{ID: 9, Kind: store.ProposalDefinition, ProductKey: "", Definition: json.RawMessage(`{"name":"New Thing"}`), Reason: "r3",
			SourceURL: "https://new.example", ProposedBy: "agent-pp", CreatedAt: created, State: store.ProposalAccepted, DecidedBy: "goran",
			DecidedAt: &decided},
	}
	n, err := st.ImportProposals(t.Context(), "pulsarprotect", ps)
	if err != nil || n != 3 {
		t.Fatalf("imported %d: %v", n, err)
	}
	if n, err := st.ImportProposals(t.Context(), "pulsarprotect", ps); err != nil || n != 0 {
		t.Fatalf("again: imported %d: %v", n, err)
	}
	rows, more, err := st.Proposals(t.Context(), store.ProposalFilter{}, 1)
	if err != nil || more || len(rows) != 3 {
		t.Fatalf("list %d %v %v", len(rows), more, err)
	}
	byOrig := map[int64]store.Proposal{}
	for _, r := range rows {
		p := proposal(t, st, r.ID)
		if p.ImportedFrom != "pulsarprotect" || p.ImportedID == nil || !p.CreatedAt.Equal(created) || p.ProposedBy != "agent-pp" {
			t.Fatalf("imported row %+v", p)
		}
		byOrig[*p.ImportedID] = p
	}
	if p := byOrig[7]; p.State != store.ProposalOpen || p.DecidedAt != nil || p.SeenDefinition != `{"name": "Exim"}` || p.Name != "Exim" {
		t.Fatalf("7: %+v", p)
	}
	if p := byOrig[8]; p.State != store.ProposalRejected || p.RejectReason != "not a product" || p.DecidedBy != "goran" ||
		p.DecidedAt == nil || !p.DecidedAt.Equal(decided) {
		t.Fatalf("8: %+v", p)
	}
	if p := byOrig[9]; p.State != store.ProposalAccepted || p.Name != "New Thing" || p.NormalizedName != "new thing" || p.ProductKey != "" {
		t.Fatalf("9: %+v", p)
	}
	// the imported open proposal is the product's one open proposal, and it is unchanged: it can be accepted
	if _, err := st.Propose(t.Context(), definition("exim", `{"name":"Exim","icon":"x.svg"}`), "agent1", at); !errors.Is(err, store.ErrProposalOpen) {
		t.Fatalf("propose beside an imported open one: %v", err)
	}
	if stale, err := st.ProposalStale(t.Context(), byOrig[7]); err != nil || stale {
		t.Fatalf("stale %v %v", stale, err)
	}
	// a row the table refuses names its index
	bad := []store.ImportedProposal{{ID: 1, ProductKey: "x", Definition: json.RawMessage(`{"name":"X"}`), Reason: "r", SourceURL: "https://x",
		ProposedBy: "a", CreatedAt: created, State: store.ProposalRejected, DecidedBy: "g", DecidedAt: &decided}}
	var refused *store.ProposalRefused
	if _, err := st.ImportProposals(t.Context(), "pulsarprotect", bad); !errors.As(err, &refused) || !strings.Contains(err.Error(), "proposals[0]") {
		t.Fatalf("a rejected row without a reason: %v", err)
	}
}

func TestProposalsListFiltersAndSearches(t *testing.T) {
	st, _ := proposalCatalogue(t)
	a := propose(t, st, definition("exim", `{"name":"Exim","website":"https://exim.org"}`))
	propose(t, st, definition("", `{"name":"Foo"}`))
	if err := st.Reject(t.Context(), a, "owner", "no", at); err != nil {
		t.Fatal(err)
	}
	rows, _, err := st.Proposals(t.Context(), store.ProposalFilter{}, 1)
	if err != nil || len(rows) != 2 || rows[0].State != store.ProposalOpen {
		t.Fatalf("open first: %+v %v", rows, err)
	}
	rows, _, err = st.Proposals(t.Context(), store.ProposalFilter{State: store.ProposalRejected, Search: "EXI"}, 1)
	if err != nil || len(rows) != 1 || rows[0].ID != a {
		t.Fatalf("filtered: %+v %v", rows, err)
	}
	if n, err := st.CountProposals(t.Context(), store.ProposalFilter{Search: "foo"}); err != nil || n != 1 {
		t.Fatalf("count %d %v", n, err)
	}
	if _, _, err := st.Proposals(t.Context(), store.ProposalFilter{State: "maybe"}, 1); !errors.Is(err, store.ErrBadFilter) {
		t.Fatalf("bad state: %v", err)
	}
	if _, err := st.Proposal(t.Context(), 9999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no such proposal: %v", err)
	}
}

func TestAProposalNeedsAReasonAndASource(t *testing.T) {
	st, _ := proposalCatalogue(t)
	withReason := func(r string) store.NewProposal { p := definition("exim", `{"name":"Exim"}`); p.Reason = r; return p }
	withSource := func(u string) store.NewProposal {
		p := definition("exim", `{"name":"Exim"}`)
		p.SourceURL = u
		return p
	}
	cases := map[string]store.NewProposal{
		"no reason":        withReason(" "),
		"no source":        withSource(""),
		"ftp source":       withSource("ftp://x.org"),
		"user info":        withSource("https://u:p@x.org"),
		"no name":          definition("exim", `{"website":"https://x"}`),
		"not an object":    definition("exim", `[1]`),
		"not JSON":         definition("exim", `{`),
		"no such entry":    definition("nope", `{"name":"Nope"}`),
		"a kind not known": {Kind: "alias", ProductKey: "exim", Reason: "r", SourceURL: "https://x.org"},
	}
	for name, p := range cases {
		var refused *store.ProposalRefused
		if _, err := st.Propose(t.Context(), p, "agent1", at); !errors.As(err, &refused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestANewProductWhoseNameIsAnEntrysIsRefused(t *testing.T) {
	st, _ := proposalCatalogue(t, rec("product", "exim", `{"name":"Exim","aliases":["Exim4"]}`))
	for _, name := range []string{"EXIM ", "exim4"} {
		_, err := st.Propose(t.Context(), definition("", `{"name":"`+name+`"}`), "agent1", at)
		var refused *store.ProposalRefused
		if !errors.As(err, &refused) || !strings.Contains(err.Error(), `"exim"`) {
			t.Fatalf("%q: %v", name, err)
		}
	}
	propose(t, st, definition("exim", `{"name":"Exim","website":"https://exim.org"}`))
}

func TestANewProductWhoseNameBecameAnEntryIsRefusedAtAccept(t *testing.T) {
	st, _ := proposalCatalogue(t)
	svc := catalog.New(st, proposalClock)
	id := propose(t, st, definition("", `{"name":"Foo"}`))
	// an entry named Foo comes after the proposal
	res, err := st.ApplyLocal(t.Context(), folder(rec("product", "foo-server", `{"name":"foo"}`)), local.Pulled{}, "f2", at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(t.Context(), res.ImportID, at); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Accept(t.Context(), id, "owner"); !errors.Is(err, store.ErrProposalCannotApply) || !strings.Contains(err.Error(), `"foo"`) {
		t.Fatalf("accept: %v", err)
	}
	if p := proposal(t, st, id); p.State != store.ProposalOpen {
		t.Fatalf("state %s", p.State)
	}
	if localDoc(t, st, "foo") != "" {
		t.Fatal("a record foo was written")
	}
}

func TestAnImportedOpenProposalIsRebasedAndCanBeAccepted(t *testing.T) {
	st, d := proposalCatalogue(t)
	svc := catalog.New(st, proposalClock)
	decided := at.Add(-time.Hour)
	n, err := st.ImportProposals(t.Context(), "pulsarprotect", []store.ImportedProposal{
		{ID: 1, ProductKey: "exim", Definition: json.RawMessage(`{"name":"Exim","website":"https://exim.org"}`),
			SeenDefinition: json.RawMessage(`{"name":"Exim","key":"exim","banner_patterns":["x"]}`), SeenMark: "pp-mark",
			Reason: "r", SourceURL: "https://exim.org", ProposedBy: "agent-pp", CreatedAt: at.Add(-2 * time.Hour), State: store.ProposalOpen},
		{ID: 2, ProductKey: "exim", Definition: json.RawMessage(`{"name":"Exim"}`), SeenDefinition: json.RawMessage(`{"name":"PP"}`),
			SeenMark: "pp-mark", Reason: "r", SourceURL: "https://exim.org", ProposedBy: "agent-pp", CreatedAt: at.Add(-3 * time.Hour),
			State: store.ProposalRejected, DecidedBy: "goran", DecidedAt: &decided, RejectReason: "no"},
	})
	if err != nil || n != 2 {
		t.Fatalf("imported %d: %v", n, err)
	}
	open := one(t, d, `SELECT id::text FROM proposals WHERE imported_id = 1`)
	rejected := one(t, d, `SELECT seen_definition || '|' || seen_mark FROM proposals WHERE imported_id = 2`)
	if rejected != `{"name": "PP"}|pp-mark` {
		t.Fatalf("a decided proposal was re-based: %s", rejected)
	}
	var id int64
	if _, err := fmt.Sscan(open, &id); err != nil {
		t.Fatal(err)
	}
	if p := proposal(t, st, id); p.SeenDefinition != `{"name": "Exim"}` || p.SeenMark != "" {
		t.Fatalf("not re-based: %+v", p)
	}
	if _, err := svc.Accept(t.Context(), id, "owner"); err != nil {
		t.Fatalf("accept of an imported open proposal: %v", err)
	}
	if got := localDoc(t, st, "exim"); !strings.Contains(got, "https://exim.org") {
		t.Fatalf("local record %s", got)
	}
}

func TestImportedProposalIDsAreChecked(t *testing.T) {
	st, _ := proposalCatalogue(t)
	row := func(id int64, state string) store.ImportedProposal {
		return store.ImportedProposal{ID: id, ProductKey: "exim", Definition: json.RawMessage(`{"name":"Exim"}`), Reason: "r",
			SourceURL: "https://exim.org", ProposedBy: "a", CreatedAt: at, State: state}
	}
	closed := func(id int64) store.ImportedProposal {
		r := row(id, store.ProposalRejected)
		r.DecidedBy, r.DecidedAt, r.RejectReason = "g", &at, "no"
		return r
	}
	for name, c := range map[string]struct {
		rows []store.ImportedProposal
		want string
	}{
		"id 0":         {[]store.ImportedProposal{row(0, store.ProposalOpen)}, "proposals[0]"},
		"negative id":  {[]store.ImportedProposal{closed(1), row(-4, store.ProposalOpen)}, "proposals[1]"},
		"the same id":  {[]store.ImportedProposal{closed(5), closed(5)}, "proposals[1]"},
		"two open ids": {[]store.ImportedProposal{row(6, store.ProposalOpen), row(7, store.ProposalOpen)}, "proposals[1]"},
	} {
		var refused *store.ProposalRefused
		if _, err := st.ImportProposals(t.Context(), "pp", c.rows); !errors.As(err, &refused) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a clash with an open proposal made here names the product and that proposal's id
	here := propose(t, st, definition("exim", `{"name":"Exim","icon":"x.svg"}`))
	_, err := st.ImportProposals(t.Context(), "pp", []store.ImportedProposal{row(8, store.ProposalOpen)})
	if err == nil || !strings.Contains(err.Error(), `"exim"`) || !strings.Contains(err.Error(), fmt.Sprintf("proposal %d", here)) {
		t.Fatalf("clash: %v", err)
	}
}

// The merge joins a `local` record to an entry by its name: a definition for product_key under
// a name that is none of the entry's names or aliases would make or join another product.
func TestADefinitionUnderAnotherNameThanItsEntrysIsRefused(t *testing.T) {
	st, _ := proposalCatalogue(t, rec("product", "exim", `{"name":"Exim","aliases":["Exim4"]}`))
	var refused *store.ProposalRefused
	if _, err := st.Propose(t.Context(), definition("exim", `{"name":"Postfix"}`), "agent1", at); !errors.As(err, &refused) ||
		!strings.Contains(err.Error(), `"Postfix"`) || !strings.Contains(err.Error(), `"exim"`) {
		t.Fatalf("another name: %v", err)
	}
	id := propose(t, st, definition("exim", `{"name":" EXIM4","website":"https://exim.org"}`)) // an alias, normalised
	if err := st.Reject(t.Context(), id, "owner", "r", at); err != nil {
		t.Fatal(err)
	}
	propose(t, st, definition("exim", `{"name":"exim"}`))
}

func TestADefinitionUnderAnotherNameIsRefusedAtAccept(t *testing.T) {
	st, _ := proposalCatalogue(t)
	svc := catalog.New(st, proposalClock)
	// an imported proposal is stored as its client sent it; the accept checks the name
	if _, err := st.ImportProposals(t.Context(), "pulsarprotect", []store.ImportedProposal{{ID: 1, ProductKey: "exim",
		Definition: json.RawMessage(`{"name":"Postfix"}`), Reason: "r", SourceURL: "https://example.org", ProposedBy: "agent-pp",
		CreatedAt: at, State: store.ProposalOpen}}); err != nil {
		t.Fatal(err)
	}
	rows, _, err := st.Proposals(t.Context(), store.ProposalFilter{State: store.ProposalOpen}, 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%d open: %v", len(rows), err)
	}
	if _, err := svc.Accept(t.Context(), rows[0].ID, "owner"); !errors.Is(err, store.ErrProposalCannotApply) || !strings.Contains(err.Error(), `"Postfix"`) {
		t.Fatalf("accept: %v", err)
	}
	if got := localDoc(t, st, "exim"); got != `{"name": "Exim"}` {
		t.Fatalf("exim was written: %s", got)
	}
}

// A request never waits for the publish lock: with it held, the accept is committed, nothing
// is published, pending stays set, and the holder (or the next publish) publishes it.
func TestAnAcceptNeverWaitsForThePublishLock(t *testing.T) {
	st, _ := proposalCatalogue(t)
	svc := catalog.New(st, proposalClock)
	before, err := svc.Make(t.Context())
	if err != nil || before == 0 {
		t.Fatalf("published %d: %v", before, err)
	}
	id := propose(t, st, definition("exim", `{"name":"Exim","website":"https://exim.org"}`))
	lock, err := st.LockPublish(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			lock.Release()
		}
	}()
	// the deadline is the test's: today's Accept waits, and the RED shows as a context error
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	v, err := svc.Accept(ctx, id, "owner")
	if !errors.Is(err, catalog.ErrPublishBusy) || v != 0 {
		t.Fatalf("accept with the publish lock held: %d %v", v, err)
	}
	if p := proposal(t, st, id); p.State != store.ProposalAccepted {
		t.Fatalf("state %s", p.State)
	}
	if !pendingNow(t, st) {
		t.Fatal("pending was cleared although nothing was published")
	}
	lock.Release()
	released = true
	if v, err := svc.MakeIfPending(t.Context()); err != nil || v <= before {
		t.Fatalf("the pending accept published %d (before %d): %v", v, before, err)
	}
	if pendingNow(t, st) {
		t.Fatal("still pending after the publish")
	}
}

// A proposal claiming a CPE name is refused when a living product owns the name with the same
// part, and is not when a product owns only the application name with that vendor and product.
func TestAProposalClaimingACPENameIsRefusedByThePartOfItsOwner(t *testing.T) {
	for _, c := range []struct {
		ownerPart string
		refused   bool
	}{{"o", true}, {"a", false}} {
		t.Run("owner holds "+c.ownerPart, func(t *testing.T) {
			st, _ := proposalCatalogue(t,
				rec("product", "exim", `{"name":"Exim"}`),
				rec("product", "owner", fmt.Sprintf(`{"name":"Owner","cpe_part":%q,"cpe_vendor":"v","cpe_product":"p"}`, c.ownerPart)))
			id := propose(t, st, definition("exim", `{"name":"Exim","cpe_part":"o","cpe_vendor":"v","cpe_product":"p"}`))
			err := st.AcceptProposal(t.Context(), id, "owner", at)
			if c.refused {
				if !errors.Is(err, store.ErrProposalCannotApply) || !strings.Contains(err.Error(), "cpe:2.3:o:v:p") {
					t.Fatalf("accept: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("accept: %v", err)
			}
		})
	}
}
