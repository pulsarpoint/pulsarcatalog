package nuclei

import (
	"slices"
	"sort"
	"strings"
)

// The states of a template. Published means "would be in the archive when the source's
// publishing is on"; a source with publishing off still has its states worked out.
const (
	Published     = "published"
	Held          = "held"
	Disallowed    = "disallowed"
	WorkflowState = "workflow"
)

// RunsHoldListed is the runs mode that holds what the list names; any other mode holds what
// it does not name.
const RunsHoldListed = "hold_listed"

// Rules are what is set about a source: IgnoreTags and IgnoreFiles from its read's
// .nuclei-ignore, the rest from the source's settings.
type Rules struct {
	DefaultPublish              bool
	RunsMode                    string // "hold_listed" | "hold_unlisted"
	Runs, HoldTags, HoldFolders []string
	IgnoreTags, IgnoreFiles     []string
}

// Decision is what a person decided about a template id of a source. An allow records the
// fingerprint and the kinds (Kinds) of the file it was given on.
type Decision struct {
	Kind, Fingerprint string // Kind: "" | "allow" | "disallow"
	Reasons           []string
}

// Facts are what a template file is.
type Facts struct {
	Path                                    string // relative to the source's folder
	Runs, Tags, UnknownKeys, MissingHelpers []string
	Workflow                                bool
	Fingerprint                             string
	FilesWithID                             int    // files of this source with this template id, workflows included
	EarlierSlug                             string // slug of the first earlier-added source that has this id, or ""
}

// Kinds returns the always-held reasons that apply, sorted and distinct (never nil):
// runs:<name>, tag:<tag>, folder:<prefix>, ignore-tag:<tag>, ignore-file, unknown-key:<key>,
// id-shared, id-in:<slug>, helper-missing:<path>. Tags compare without regard to case, as
// Nuclei's do.
func Kinds(r Rules, f Facts) []string {
	set := map[string]bool{}
	for _, run := range f.Runs {
		if slices.Contains(r.Runs, run) == (r.RunsMode == RunsHoldListed) {
			set["runs:"+run] = true
		}
	}
	for _, tag := range f.Tags {
		if hasFold(r.HoldTags, tag) {
			set["tag:"+strings.ToLower(tag)] = true
		}
		if hasFold(r.IgnoreTags, tag) {
			set["ignore-tag:"+strings.ToLower(tag)] = true
		}
	}
	for _, prefix := range r.HoldFolders {
		if strings.HasPrefix(f.Path, prefix) {
			set["folder:"+prefix] = true
		}
	}
	for _, entry := range r.IgnoreFiles {
		if namesFile(entry, f.Path) {
			set["ignore-file"] = true
		}
	}
	for _, key := range f.UnknownKeys {
		set["unknown-key:"+key] = true
	}
	if f.FilesWithID > 1 {
		set["id-shared"] = true
	}
	if f.EarlierSlug != "" {
		set["id-in:"+f.EarlierSlug] = true
	}
	for _, p := range f.MissingHelpers {
		set["helper-missing:"+p] = true
	}
	if len(set) == 0 {
		return []string{}
	}
	return sortedKeys(set)
}

// Decide returns the state and its reasons, sorted (never nil). The reasons always hold every
// kind that applies (Kinds), whatever the state, so a list never hides a risk from the person
// who decides on it; the lines add their own codes. The first line of the spec that applies
// decides:
//  1. a disallow: disallowed;
//  2. a workflow: workflow (never published, cannot be allowed);
//  3. an allow of this check (the fingerprint) with no kind it did not record: published;
//  4. an allow otherwise: held, as "changed" (or "other-file" when the id is shared: another
//     file's check was allowed) and "new-reason:<code>" per kind the allow did not record,
//     with the kinds beside;
//  5. a kind: held, with every kind;
//  6. the source publishes what nobody decided on: published;
//  7. otherwise: held, as "new".
func Decide(r Rules, d Decision, f Facts) (state string, reasons []string) {
	kinds := Kinds(r, f)
	switch {
	case d.Kind == "disallow":
		return Disallowed, kinds
	case f.Workflow:
		return WorkflowState, kinds
	}
	if d.Kind == "allow" {
		reasons = slices.Clone(kinds)
		for _, k := range kinds {
			if !slices.Contains(d.Reasons, k) {
				reasons = append(reasons, "new-reason:"+k)
			}
		}
		if d.Fingerprint != f.Fingerprint {
			if slices.Contains(kinds, "id-shared") {
				reasons = append(reasons, "other-file")
			} else {
				reasons = append(reasons, "changed")
			}
		}
		if len(reasons) == len(kinds) {
			return Published, kinds
		}
		sort.Strings(reasons)
		return Held, reasons
	}
	if len(kinds) > 0 {
		return Held, kinds
	}
	if r.DefaultPublish {
		return Published, []string{}
	}
	return Held, []string{"new"}
}

func hasFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, s) })
}

// namesFile says whether an entry of .nuclei-ignore's files names path: the path itself, or a
// folder it is in (with or without a trailing "/").
func namesFile(entry, path string) bool {
	if entry == "" {
		return false
	}
	return path == entry || strings.HasPrefix(path, strings.TrimSuffix(entry, "/")+"/")
}

// OnlyKinds returns, sorted (never nil), the codes of a stored reasons list that are kinds:
// every code but "new", "changed", "other-file" and "new-reason:…". Since the kinds are stored
// beside every state, this is what a template's page showed as its kinds.
func OnlyKinds(reasons []string) []string {
	out := []string{}
	for _, c := range reasons {
		switch {
		case c == "new", c == "changed", c == "other-file", strings.HasPrefix(c, "new-reason:"):
		default:
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}
