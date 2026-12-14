package store

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

// The list, its count and its counts per state read the same templates (their WHEREs are kept in
// step by hand): for every filter the page has as many rows as Count says, and the states add up
// to the count of the filter without its state.
func TestTheListItsCountAndItsStateCountsAgree(t *testing.T) {
	s := newStore(t)
	importInto(t, s, 2, "c1", t0, feed([]nuclei.Template{
		tmpl("a/one.yaml", "b1", "x1"),
		with(tmpl("a/two.yaml", "b2", "x2"), func(tp *nuclei.Template) { tp.Tags, tp.Severity, tp.Runs = []string{"XSS"}, "low", []string{"code"} }),
		with(tmpl("b/three.yaml", "b3", "x3"), func(tp *nuclei.Template) { tp.CVEs = []string{"CVE-2024-1234"} }),
		with(tmpl("b/four.yaml", "b4", "x4"), func(tp *nuclei.Template) { tp.Workflow, tp.Runs = true, []string{"workflows"} }),
	}, nil, nuclei.Report{}))
	filters := []NucleiFilter{{}, {State: "held"}, {State: "workflow"}, {Severity: "low"}, {Runs: "code"}, {Tag: "xss"}, {Folder: "b/"},
		{CVE: "cve-2024-1234"}, {Query: "THREE"}, {Query: "name of a"}, {Changed: true}, {Reason: "runs"}, {Source: "wordpress"}, {Source: "official"},
		{Sort: "changed"}, {Sort: "id", Dir: "desc"}}
	for i, f := range filters {
		rows, more, err := s.NucleiTemplates(t.Context(), f, 1)
		if err != nil || more {
			t.Fatalf("%d: %v %v", i, err, more)
		}
		n, err := s.CountNucleiTemplates(t.Context(), f)
		if err != nil || n != int64(len(rows)) {
			t.Errorf("%d %+v: %d rows, count %d (%v)", i, f, len(rows), n, err)
		}
		counts, err := s.NucleiStateCounts(t.Context(), f)
		if err != nil {
			t.Fatal(err)
		}
		g := f
		g.State = ""
		want, err := s.CountNucleiTemplates(t.Context(), g)
		if err != nil {
			t.Fatal(err)
		}
		if sum := counts["published"] + counts["held"] + counts["disallowed"] + counts["workflow"]; sum != want {
			t.Errorf("%d %+v: states add up to %d, want %d (%v)", i, f, sum, want, counts)
		}
	}
	for _, bad := range []NucleiFilter{{State: "x"}, {Severity: "x"}, {Runs: "x"}, {CVE: "x"}, {Sort: "x"}, {Dir: "x"}, {Tag: "a\x00"}} {
		if _, _, err := s.NucleiTemplates(t.Context(), bad, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: %v", bad, err)
		}
		if _, err := s.CountNucleiTemplates(t.Context(), bad); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	d, err := s.NucleiTemplate(t.Context(), "wordpress", "a/two.yaml")
	if err != nil || d.ID != "two" || string(d.Content) != "x2" || d.Kinds == nil {
		t.Errorf("%+v %v", d, err)
	}
	if _, err := s.NucleiTemplate(t.Context(), "wordpress", "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
}

// A CVE's templates are those of every source that name it, by source (the order they were
// added), then template id, then path; a template naming two CVEs is under both; the count is the
// CVE's whole number whatever the page.
func TestACVEsTemplates(t *testing.T) {
	s := newStore(t)
	named := func(cves ...string) func(*nuclei.Template) {
		return func(tp *nuclei.Template) { tp.CVEs = cves }
	}
	importInto(t, s, 2, "c1", t0, feed([]nuclei.Template{
		with(tmpl("b/zeta.yaml", "b1", "x1"), named("CVE-2024-1234")),
		with(tmpl("b/alpha.yaml", "b2", "x2"), named("CVE-2024-1234", "CVE-2025-0001")),
		with(tmpl("a/alpha.yaml", "b3", "x3"), named("CVE-2024-1234")),
		with(tmpl("b/other.yaml", "b4", "x4"), named("CVE-2024-9999")),
	}, nil, nuclei.Report{}))
	importInto(t, s, 1, "c2", t0, feed([]nuclei.Template{
		with(tmpl("x/one.yaml", "b5", "x5"), named("CVE-2024-1234")),
	}, nil, nuclei.Report{}))
	ctx := t.Context()

	rows, more, total, err := s.CVENucleiTemplates(ctx, "CVE-2024-1234", 1)
	if err != nil || more || total != 4 {
		t.Fatalf("%v, more %v, total %d", err, more, total)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.Slug+":"+r.Path)
	}
	// source 1 (official) first, then wordpress by template id and path
	if want := []string{"official:x/one.yaml", "wordpress:a/alpha.yaml", "wordpress:b/alpha.yaml", "wordpress:b/zeta.yaml"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if r := rows[1]; r.SourceName != "WordPress (Wordfence)" || r.ID != "alpha" || !r.Verified || r.State == "" {
		t.Errorf("a row: %+v", r)
	}
	// a template naming two CVEs is under both
	rows, _, total, err = s.CVENucleiTemplates(ctx, "CVE-2025-0001", 1)
	if err != nil || total != 1 || len(rows) != 1 || rows[0].Path != "b/alpha.yaml" {
		t.Errorf("second CVE: %+v %d %v", rows, total, err)
	}
	// none: an empty list, never nil
	rows, more, total, err = s.CVENucleiTemplates(ctx, "CVE-2000-0001", 1)
	if err != nil || rows == nil || len(rows) != 0 || more || total != 0 {
		t.Errorf("none: %+v %v %d %v", rows, more, total, err)
	}
}

func TestACVEsTemplatesArePaged(t *testing.T) {
	s := newStore(t)
	var tpls []nuclei.Template
	for i := range PageSize + 5 {
		tpls = append(tpls, with(tmpl(fmt.Sprintf("t/%03d.yaml", i), fmt.Sprintf("b%d", i), fmt.Sprintf("c%d", i)),
			func(tp *nuclei.Template) { tp.CVEs = []string{"CVE-2024-1234"} }))
	}
	importInto(t, s, 2, "c1", t0, feed(tpls, nil, nuclei.Report{}))
	rows, more, total, err := s.CVENucleiTemplates(t.Context(), "CVE-2024-1234", 1)
	if err != nil || len(rows) != PageSize || !more || total != PageSize+5 || rows[0].ID != "000" {
		t.Fatalf("page 1: %d rows, more %v, total %d, %v", len(rows), more, total, err)
	}
	rows, more, total, err = s.CVENucleiTemplates(t.Context(), "CVE-2024-1234", 2)
	if err != nil || len(rows) != 5 || more || total != PageSize+5 || rows[0].ID != fmt.Sprintf("%03d", PageSize) {
		t.Fatalf("page 2: %d rows, more %v, total %d, %v", len(rows), more, total, err)
	}
}

// The two statements read a CVE's templates through the GIN index on cve_ids, in the generic plan
// a prepared statement falls to (sequential scans off, so a plan that can use an index does).
func TestACVEsTemplatesReadTheirIndex(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sec_nuclei_templates (source_id, path, template_id, name, cve_ids, body, sha256, check_changed_at)
		SELECT 2, 'p/' || g, 'id-' || g, 'n', ARRAY['CVE-2023-' || (1000 + g)], 'b' || g, 's' || g, now() FROM generate_series(1, 5000) g`); err != nil {
		t.Fatal(err)
	}
	c, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, q := range []string{`SET plan_cache_mode = force_generic_plan`, `SET enable_seqscan = off`, `ANALYZE sec_nuclei_templates`} {
		if _, err := c.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	pl := &genericPlans{c: c, t: t}
	ps := &Store{db: s.db, q: dbq.New(pl)}
	if _, _, _, err := ps.CVENucleiTemplates(ctx, "CVE-2023-1001", 1); err != nil {
		t.Fatal(err)
	}
	if len(pl.plans) != 2 {
		t.Fatalf("%d plans", len(pl.plans))
	}
	for i, p := range pl.plans {
		if !strings.Contains(p, "sec_nuclei_templates_cves") || strings.Contains(p, "Seq Scan") {
			t.Errorf("statement %d does not read sec_nuclei_templates_cves:\n%s", i, p)
		}
	}
}
