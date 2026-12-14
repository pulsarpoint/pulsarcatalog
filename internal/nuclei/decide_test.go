package nuclei

import (
	"slices"
	"strings"
	"testing"
)

// official is the seeded official source's rules with an ignore list.
var official = Rules{
	RunsMode: "hold_listed", Runs: []string{"code", "headless", "javascript", "file"},
	HoldTags: []string{"intrusive"}, HoldFolders: []string{"dast/"},
	IgnoreTags: []string{"dos"}, IgnoreFiles: []string{"http/skip.yaml"},
}

// plain is a template no kind holds.
func plain() Facts {
	return Facts{Path: "http/plain.yaml", Runs: []string{"http"}, Tags: []string{"cve"}, Fingerprint: "fp1", FilesWithID: 1}
}

func publishing(r Rules) Rules { r.DefaultPublish = true; return r }

func TestTheSevenLines(t *testing.T) {
	code := plain()
	code.Runs = []string{"code"}
	workflow := plain()
	workflow.Workflow, workflow.Runs = true, []string{"workflows"}
	many := plain()
	many.Runs, many.Tags, many.UnknownKeys = []string{"code", "http"}, []string{"intrusive", "dos"}, []string{"magic"}
	for _, tc := range []struct {
		name    string
		r       Rules
		d       Decision
		f       Facts
		state   string
		reasons []string
	}{
		{"1 a disallow", publishing(official), Decision{Kind: "disallow"}, plain(), Disallowed, nil},
		{"1 a disallow keeps the kinds beside", official, Decision{Kind: "disallow"}, code, Disallowed, []string{"runs:code"}},
		{"2 a workflow", publishing(official), Decision{}, workflow, WorkflowState, nil},
		{"2 a workflow even with an allow", official, Decision{Kind: "allow", Fingerprint: "fp1"}, workflow, WorkflowState, nil},
		{"3 a matching allow with a held kind, beside", official, Decision{Kind: "allow", Fingerprint: "fp1", Reasons: []string{"runs:code"}}, code, Published, []string{"runs:code"}},
		{"3 a matching allow, no kind", official, Decision{Kind: "allow", Fingerprint: "fp1"}, plain(), Published, nil},
		{"4 an allow of another check", official, Decision{Kind: "allow", Fingerprint: "old"}, plain(), Held, []string{"changed"}},
		{"5 a kind", publishing(official), Decision{}, code, Held, []string{"runs:code"}},
		{"5 every code that applies", publishing(official), Decision{}, many, Held, []string{"ignore-tag:dos", "runs:code", "tag:intrusive", "unknown-key:magic"}},
		{"6 default publish", publishing(official), Decision{}, plain(), Published, nil},
		{"7 otherwise new", official, Decision{}, plain(), Held, []string{"new"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, reasons := Decide(tc.r, tc.d, tc.f)
			if state != tc.state || !sameList(reasons, tc.reasons) {
				t.Errorf("got %s %q, want %s %q", state, reasons, tc.state, tc.reasons)
			}
			if reasons == nil {
				t.Error("reasons is nil")
			}
			kindsOfReasons(t, tc.r, tc.f, reasons)
		})
	}
}

func TestAChangedAllowedTemplateIsAlwaysHeld(t *testing.T) {
	for _, publish := range []bool{false, true} {
		for _, kind := range []bool{false, true} {
			r := official
			r.DefaultPublish = publish
			f := plain()
			f.Fingerprint = "new check"
			if kind {
				f.Tags = []string{"intrusive"}
			}
			state, reasons := Decide(r, Decision{Kind: "allow", Fingerprint: "fp1"}, f)
			kindsOfReasons(t, r, f, reasons)
			if state != Held || !slices.Contains(reasons, "changed") {
				t.Errorf("publish %v kind %v: %s %q", publish, kind, state, reasons)
			}
			if kind != slices.Contains(reasons, "tag:intrusive") {
				t.Errorf("publish %v kind %v: the kind is not beside it: %q", publish, kind, reasons)
			}
		}
	}
}

func TestANewReasonSinceAllowed(t *testing.T) {
	f := plain()
	f.Runs, f.Tags = []string{"code"}, []string{"intrusive"}
	state, reasons := Decide(official, Decision{Kind: "allow", Fingerprint: "fp1", Reasons: []string{"runs:code"}}, f)
	want := []string{"new-reason:tag:intrusive", "runs:code", "tag:intrusive"}
	if state != Held || !sameList(reasons, want) {
		t.Errorf("%s %q, want held %q", state, reasons, want)
	}
	kindsOfReasons(t, official, f, reasons)
	// An allow that recorded a reason that no longer applies still holds.
	f.Tags = nil
	if state, reasons := Decide(official, Decision{Kind: "allow", Fingerprint: "fp1", Reasons: []string{"runs:code", "tag:intrusive"}}, f); state != Published {
		t.Errorf("a reason gone: %s %q", state, reasons)
	}
}

func TestKinds(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    Rules
		f    func(*Facts)
		want []string
	}{
		{"runs listed", official, func(f *Facts) { f.Runs = []string{"code", "http"} }, []string{"runs:code"}},
		{"runs unlisted", Rules{RunsMode: "hold_unlisted", Runs: []string{"http"}}, func(f *Facts) { f.Runs = []string{"http", "tcp"} }, []string{"runs:tcp"}},
		{"tag", official, func(f *Facts) { f.Tags = []string{"cve", "intrusive"} }, []string{"tag:intrusive"}},
		{"tag in another case", official, func(f *Facts) { f.Tags = []string{"Intrusive"} }, []string{"tag:intrusive"}},
		{"folder", official, func(f *Facts) { f.Path = "dast/x.yaml" }, []string{"folder:dast/"}},
		{"a folder is a prefix of the path", official, func(f *Facts) { f.Path = "http/dast/x.yaml" }, []string{}},
		{"ignore tag", official, func(f *Facts) { f.Tags = []string{"dos"} }, []string{"ignore-tag:dos"}},
		{"ignore file", official, func(f *Facts) { f.Path = "http/skip.yaml" }, []string{"ignore-file"}},
		{"ignore folder", Rules{RunsMode: "hold_listed", IgnoreFiles: []string{"http/old/"}}, func(f *Facts) { f.Path = "http/old/x.yaml" }, []string{"ignore-file"}},
		{"ignore folder without a slash", Rules{RunsMode: "hold_listed", IgnoreFiles: []string{"http/old"}}, func(f *Facts) { f.Path = "http/old/x.yaml" }, []string{"ignore-file"}},
		{"ignore is no name prefix", Rules{RunsMode: "hold_listed", IgnoreFiles: []string{"http/old"}}, func(f *Facts) { f.Path = "http/older.yaml" }, []string{}},
		{"unknown keys", official, func(f *Facts) { f.UnknownKeys = []string{"zeta", "alpha"} }, []string{"unknown-key:alpha", "unknown-key:zeta"}},
		{"id shared", official, func(f *Facts) { f.FilesWithID = 2 }, []string{"id-shared"}},
		{"id in an earlier source", official, func(f *Facts) { f.EarlierSlug = "official" }, []string{"id-in:official"}},
		{"helpers missing", official, func(f *Facts) { f.MissingHelpers = []string{"helpers/b.txt", "helpers/a.txt"} }, []string{"helper-missing:helpers/a.txt", "helper-missing:helpers/b.txt"}},
		{"none", official, func(*Facts) {}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := plain()
			tc.f(&f)
			got := Kinds(tc.r, f)
			if got == nil || !sameList(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			if again := Kinds(tc.r, f); !sameList(again, got) {
				t.Errorf("not the same twice: %q, %q", got, again)
			}
		})
	}
}

func TestASharedId(t *testing.T) {
	f := plain()
	f.FilesWithID = 2
	if state, reasons := Decide(official, Decision{}, f); state != Held || !sameList(reasons, []string{"id-shared"}) {
		t.Errorf("no decision: %s %q", state, reasons)
	}
	if state, reasons := Decide(official, Decision{Kind: "allow", Fingerprint: "fp1", Reasons: []string{"id-shared"}}, f); state != Published {
		t.Errorf("this file allowed: %s %q", state, reasons)
	}
	if state, reasons := Decide(official, Decision{Kind: "allow", Fingerprint: "the other file", Reasons: []string{"id-shared"}}, f); state != Held ||
		!slices.Contains(reasons, "other-file") || slices.Contains(reasons, "changed") {
		t.Errorf("the other file allowed: %s %q", state, reasons)
	}
}

func TestADisallowBeatsEverything(t *testing.T) {
	f := plain()
	f.UnknownKeys = []string{"magic"}
	if state, _ := Decide(publishing(official), Decision{Kind: "disallow"}, f); state != Disallowed {
		t.Errorf("state %s", state)
	}
	f.Workflow = true
	if state, _ := Decide(official, Decision{Kind: "disallow"}, f); state != Disallowed {
		t.Errorf("a workflow: state %s", state)
	}
	if _, reasons := Decide(official, Decision{Kind: "disallow"}, f); !sameList(reasons, []string{"unknown-key:magic"}) {
		t.Errorf("the kinds beside a disallow: %q", reasons)
	}
}

// kindsOfReasons checks that OnlyKinds gives back, from a stored reasons list, the kinds.
func kindsOfReasons(t *testing.T, r Rules, f Facts, reasons []string) {
	t.Helper()
	if got, want := OnlyKinds(reasons), Kinds(r, f); got == nil || !sameList(got, want) {
		t.Errorf("OnlyKinds(%q) = %q, want %q", reasons, got, want)
	}
}

func TestOnlyKinds(t *testing.T) {
	f := plain()
	f.FilesWithID = 2
	for _, d := range []Decision{{}, {Kind: "allow", Fingerprint: "fp1"}, {Kind: "allow", Fingerprint: "other"}, {Kind: "disallow"}} {
		_, reasons := Decide(official, d, f)
		kindsOfReasons(t, official, f, reasons)
	}
	if got := OnlyKinds([]string{"tag:x", "new", "changed", "other-file", "new-reason:tag:x", "id-shared"}); !sameList(got, []string{"id-shared", "tag:x"}) {
		t.Errorf("got %q", got)
	}
}

// sameList compares two lists; nil and empty are the same.
func sameList(a, b []string) bool {
	return strings.Join(a, "\x00") == strings.Join(b, "\x00") && len(a) == len(b)
}
