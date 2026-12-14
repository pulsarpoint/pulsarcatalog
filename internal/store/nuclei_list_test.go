package store

import (
	"errors"
	"testing"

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
