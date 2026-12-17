package catalog

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var stateNow = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func stateCheck(found store.CheckFound, pointer string, files, missing int, errText string) *store.TargetCheck {
	return &store.TargetCheck{Kind: store.CheckCatalogue, CheckedAt: stateNow.Add(-time.Hour), Found: found, Pointer: pointer, Files: files, Missing: missing, Error: errText}
}

type stateRow struct {
	name       string
	check      *store.TargetCheck
	lastError  string
	wantState  TargetState
	wantReason string
	wantRemote any
}

func (r stateRow) verify(t *testing.T, got KindStatus) {
	t.Helper()
	if got.State != r.wantState || got.Reason != r.wantReason {
		t.Errorf("%s: state %q reason %q, want %q %q", r.name, got.State, got.Reason, r.wantState, r.wantReason)
	}
	if !reflect.DeepEqual(got.Remote, r.wantRemote) {
		t.Errorf("%s: remote %#v, want %#v", r.name, got.Remote, r.wantRemote)
	}
	if r.check != nil && (!got.CheckedAt.Equal(r.check.CheckedAt) || got.Files != r.check.Files || got.Missing != r.check.Missing) {
		t.Errorf("%s: the check's time and counts are not carried: %+v", r.name, got)
	}
	if r.check == nil && (!got.CheckedAt.IsZero() || got.Files != 0) {
		t.Errorf("%s: a status with no check carries one: %+v", r.name, got)
	}
}

func cataloguePointer(v int64, sha string) string {
	b, _ := json.Marshal(publish.Pointer{Version: v, SHA256: sha, Bytes: 100, CreatedAt: "2026-12-16T10:00:00.000Z"})
	return string(b)
}

func TestStateOfATarget(t *testing.T) {
	t.Run("catalogue", func(t *testing.T) {
		local := store.PublishedFile{Version: 5, SHA256: strings.Repeat("a", 64), Bytes: 100}
		remote := func(v int64, sha string) CatalogueRemote {
			return CatalogueRemote{Version: v, SHA256: sha, Bytes: 100, CreatedAt: "2026-12-16T10:00:00.000Z"}
		}
		sha, other := strings.Repeat("a", 64), strings.Repeat("b", 64)
		same := cataloguePointer(5, sha)
		rows := []struct {
			stateRow
			hasLocal bool
		}{
			{stateRow{"1 the error is set over an in-sync check", stateCheck(store.FoundPointer, same, 3, 0, ""), "the key was refused", StateFailed, "the key was refused", remote(5, sha)}, true},
			{stateRow{"1 the error is set, nothing checked", nil, "boom", StateFailed, "boom", nil}, true},
			{stateRow{"2 no check", nil, "", StateUnchecked, "", nil}, true},
			{stateRow{"3 the check could not read", stateCheck(store.FoundError, "", 0, 0, "listing was refused"), "", StateCheckFailed, "listing was refused", nil}, true},
			{stateRow{"4 nothing there", stateCheck(store.FoundNone, "", 0, 0, ""), "", StateNever, "", nil}, true},
			{stateRow{"5 a pointer that is not one", stateCheck(store.FoundUnreadable, "<html>", 0, 0, ""), "", StateDiffers, "S3 holds a pointer this database cannot read", nil}, true},
			{stateRow{"5 a pointer text that does not parse", stateCheck(store.FoundPointer, "{", 0, 0, ""), "", StateDiffers, "S3 holds a pointer this database cannot read", nil}, true},
			{stateRow{"6 this database holds no version", stateCheck(store.FoundPointer, same, 0, 0, ""), "", StateNewer, "", remote(5, sha)}, false},
			{stateRow{"7 lower version", stateCheck(store.FoundPointer, cataloguePointer(4, sha), 0, 0, ""), "", StateBehind, "", remote(4, sha)}, true},
			{stateRow{"7 higher version", stateCheck(store.FoundPointer, cataloguePointer(6, sha), 0, 0, ""), "", StateNewer, "", remote(6, sha)}, true},
			{stateRow{"7 the same version, another sha", stateCheck(store.FoundPointer, cataloguePointer(5, other), 0, 0, ""), "", StateDiffers, "S3 holds another file as version 5", remote(5, other)}, true},
			{stateRow{"7 a check older than a newly made version", stateCheck(store.FoundPointer, cataloguePointer(4, other), 9, 0, ""), "", StateBehind, "", remote(4, other)}, true},
			{stateRow{"8 same, nothing missing", stateCheck(store.FoundPointer, same, 9, 0, ""), "", StateInSync, "", remote(5, sha)}, true},
			{stateRow{"8 same, a file missing", stateCheck(store.FoundPointer, same, 9, 2, ""), "", StateIncomplete, "", remote(5, sha)}, true},
		}
		for _, r := range rows {
			r.verify(t, catalogueState(r.check, r.lastError, local, r.hasLocal))
		}
	})

	t.Run("templates", func(t *testing.T) {
		archive := strings.Repeat("c", 64)
		view := store.NucleiPublish{Revision: 7,
			Sources:  []store.NucleiSource{{ID: 1, Slug: "official", Name: "Official", Repository: "r", Publishing: true, HasData: true, Read: store.NucleiRead{Commit: "abc"}, LicenceNote: "MIT"}},
			Archives: map[int32]store.NucleiArchive{1: {SourceID: 1, SHA256: archive, Bytes: 500, Templates: 40}}}
		own, _ := nucleiPointerOf(view, nil, stateNow)
		text := func(p publish.NucleiPointer) string { b, _ := json.Marshal(p); return string(b) }
		with := func(f func(*publish.NucleiPointer)) string {
			p := own
			p.Sources = append([]publish.NucleiPointerSource(nil), own.Sources...)
			p.MadeAt = "2026-12-01T00:00:00.000Z"
			f(&p)
			return text(p)
		}
		rem := func(rev int64, templates int) TemplatesRemote {
			return TemplatesRemote{Revision: rev, MadeAt: "2026-12-01T00:00:00.000Z", Archives: 1, Templates: templates, Bytes: 500}
		}
		empty := store.NucleiPublish{Revision: 3}
		emptyAt := func(rev int64) string {
			return text(publish.NucleiPointer{Format: publish.NucleiFormat, MadeAt: "2026-12-01T00:00:00.000Z", DecisionsRevision: rev, Sources: []publish.NucleiPointerSource{}})
		}
		rows := []struct {
			stateRow
			view store.NucleiPublish
		}{
			{stateRow{"1 the error is set over an in-sync check", stateCheck(store.FoundPointer, with(func(*publish.NucleiPointer) {}), 1, 0, ""), "the template push failed", StateFailed, "the template push failed", rem(7, 40)}, view},
			{stateRow{"2 no check", nil, "", StateUnchecked, "", nil}, view},
			{stateRow{"3 the check could not read", stateCheck(store.FoundError, "", 0, 0, "reading failed"), "", StateCheckFailed, "reading failed", nil}, view},
			{stateRow{"4 nothing there", stateCheck(store.FoundNone, "", 0, 0, ""), "", StateNever, "", nil}, view},
			{stateRow{"5 another format", stateCheck(store.FoundUnreadable, `{"format":"x"}`, 0, 0, ""), "", StateDiffers, "S3 holds a pointer this database cannot read", nil}, view},
			{stateRow{"5 a pointer of another format that parses as JSON", stateCheck(store.FoundPointer, `{"format":"x","sources":[]}`, 0, 0, ""), "", StateDiffers, "S3 holds a pointer this database cannot read", nil}, view},
			{stateRow{"6 this database has no archive to publish", stateCheck(store.FoundPointer, with(func(*publish.NucleiPointer) {}), 1, 0, ""), "", StateNewer, "", rem(7, 40)}, empty},
			{stateRow{"6 the empty pointer a publish wrote, at this revision", stateCheck(store.FoundPointer, emptyAt(3), 0, 0, ""), "", StateInSync, "", TemplatesRemote{Revision: 3, MadeAt: "2026-12-01T00:00:00.000Z"}}, empty},
			{stateRow{"6 the empty pointer a publish wrote, a file missing", stateCheck(store.FoundPointer, emptyAt(3), 0, 1, ""), "", StateIncomplete, "", TemplatesRemote{Revision: 3, MadeAt: "2026-12-01T00:00:00.000Z"}}, empty},
			{stateRow{"6 the empty pointer of another revision", stateCheck(store.FoundPointer, emptyAt(2), 0, 0, ""), "", StateNewer, "", TemplatesRemote{Revision: 2, MadeAt: "2026-12-01T00:00:00.000Z"}}, empty},
			{stateRow{"7 the same entries and revision", stateCheck(store.FoundPointer, with(func(*publish.NucleiPointer) {}), 1, 0, ""), "", StateInSync, "", rem(7, 40)}, view},
			{stateRow{"7 the same, a file missing", stateCheck(store.FoundPointer, with(func(*publish.NucleiPointer) {}), 1, 1, ""), "", StateIncomplete, "", rem(7, 40)}, view},
			{stateRow{"7 a lower revision", stateCheck(store.FoundPointer, with(func(p *publish.NucleiPointer) { p.DecisionsRevision = 6 }), 1, 0, ""), "", StateBehind, "", rem(6, 40)}, view},
			{stateRow{"7 another entry at the same revision", stateCheck(store.FoundPointer, with(func(p *publish.NucleiPointer) { p.Sources[0].Templates = 41 }), 1, 0, ""), "", StateBehind, "", rem(7, 41)}, view},
			{stateRow{"7 a higher revision", stateCheck(store.FoundPointer, with(func(p *publish.NucleiPointer) { p.DecisionsRevision = 9 }), 1, 0, ""), "", StateNewer, "", rem(9, 40)}, view},
		}
		for _, r := range rows {
			r.verify(t, templatesState(r.check, r.lastError, r.view, stateNow))
		}
	})

	t.Run("security", func(t *testing.T) {
		hash := strings.Repeat("d", 64)
		f := func(v string) secset.Feed { return secset.Feed{Version: v, ImportedAt: "2026-12-15T07:00:00.123Z"} }
		mk := func(madeAt string) (secset.Pointer, string) {
			p := secset.Pointer{Format: secset.Format, MadeAt: madeAt,
				Feeds: secset.Feeds{CVEList: f("cvelist-v"), NVD: f("nvd-v"), KEV: f("kev-v"), EPSS: f("epss-v"),
					ExploitDB: f("exploitdb-v"), Metasploit: f("metasploit-v"), PoCGitHub: f("pocgithub-v"), EOL: f("eol-v")},
				NamesBuiltAt: "2026-12-15T08:00:00.000Z",
				Parts:        []secset.PartRef{{Name: "cves-2024", SHA256: hash, Bytes: 1000, Rows: 10}, {Name: "kev", SHA256: hash, Bytes: 20, Rows: 2}}}
			b, err := p.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			return p, string(b)
		}
		const at = "2026-12-15T09:00:00.000Z"
		ours, oursRaw := mk(at)
		set := store.SecSet{Pointer: ours, Raw: oursRaw}
		rem := func(madeAt string) SecurityRemote {
			return SecurityRemote{Format: secset.Format, MadeAt: madeAt, Parts: 2, Bytes: 1020, Rows: 12, Feeds: []SecurityFeed{
				{"cvelist", "cvelist-v", "2026-12-15T07:00:00.123Z"}, {"nvd", "nvd-v", "2026-12-15T07:00:00.123Z"},
				{"kev", "kev-v", "2026-12-15T07:00:00.123Z"}, {"epss", "epss-v", "2026-12-15T07:00:00.123Z"},
				{"exploitdb", "exploitdb-v", "2026-12-15T07:00:00.123Z"}, {"metasploit", "metasploit-v", "2026-12-15T07:00:00.123Z"},
				{"pocgithub", "pocgithub-v", "2026-12-15T07:00:00.123Z"}, {"eol", "eol-v", "2026-12-15T07:00:00.123Z"}}}
		}
		_, earlier := mk("2026-12-14T09:00:00.000Z")
		_, later := mk("2026-12-16T09:00:00.000Z")
		// the same time, other bytes: a part's rows differ
		otherP, _ := mk(at)
		otherP.Parts[1].Rows = 3
		ob, _ := otherP.Marshal()
		v1 := strings.Replace(oursRaw, secset.Format, secset.FormatV1, 1)
		rows := []struct {
			stateRow
			hasSet bool
		}{
			{stateRow{"1 the error is set over an in-sync check", stateCheck(store.FoundPointer, oursRaw, 2, 0, ""), "a part was refused", StateFailed, "a part was refused", rem(at)}, true},
			{stateRow{"2 no check", nil, "", StateUnchecked, "", nil}, true},
			{stateRow{"3 the check could not read", stateCheck(store.FoundError, "", 0, 0, "listing was refused"), "", StateCheckFailed, "listing was refused", nil}, true},
			{stateRow{"4 nothing there", stateCheck(store.FoundNone, "", 0, 0, ""), "", StateNever, "", nil}, true},
			{stateRow{"5 a pointer that is not one", stateCheck(store.FoundUnreadable, "nonsense", 0, 0, ""), "", StateDiffers, "S3 holds a pointer this database cannot read", nil}, true},
			{stateRow{"5 a pointer of the older format", stateCheck(store.FoundUnreadable, v1, 0, 0, ""), "", StateDiffers, "S3 holds a set of the older format", nil}, true},
			{stateRow{"5 a v1 pointer saved as found", stateCheck(store.FoundPointer, v1, 0, 0, ""), "", StateDiffers, "S3 holds a set of the older format", nil}, true},
			{stateRow{"6 this database holds no set", stateCheck(store.FoundPointer, oursRaw, 2, 0, ""), "", StateNewer, "", rem(at)}, false},
			{stateRow{"7 an earlier set", stateCheck(store.FoundPointer, earlier, 2, 0, ""), "", StateBehind, "", rem("2026-12-14T09:00:00.000Z")}, true},
			{stateRow{"7 a later set", stateCheck(store.FoundPointer, later, 2, 0, ""), "", StateNewer, "", rem("2026-12-16T09:00:00.000Z")}, true},
			{stateRow{"7 another set made at the same time", stateCheck(store.FoundPointer, string(ob), 2, 0, ""), "", StateDiffers, "S3 holds another set made at the same time", func() any { r := rem(at); r.Rows = 13; return r }()}, true},
			{stateRow{"8 the same text, nothing missing", stateCheck(store.FoundPointer, oursRaw, 2, 0, ""), "", StateInSync, "", rem(at)}, true},
			{stateRow{"8 the same text, a part missing", stateCheck(store.FoundPointer, oursRaw, 2, 1, ""), "", StateIncomplete, "", rem(at)}, true},
		}
		for _, r := range rows {
			r.verify(t, securityState(r.check, r.lastError, set, r.hasSet))
		}
	})
}
