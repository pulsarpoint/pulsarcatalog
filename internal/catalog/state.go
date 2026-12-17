package catalog

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// TargetState is what a location's bucket holds of one kind, compared with this database, as
// the last check saw it.
type TargetState string

const (
	StateInSync      TargetState = "in_sync"
	StateBehind      TargetState = "behind"
	StateNewer       TargetState = "newer"
	StateIncomplete  TargetState = "incomplete"
	StateDiffers     TargetState = "differs"
	StateNever       TargetState = "never"
	StateFailed      TargetState = "failed"
	StateUnchecked   TargetState = "unchecked"
	StateCheckFailed TargetState = "check_failed"
)

// KindStatus is the state of one kind of one location. Reason is the error, for failed and
// check_failed, and what differs, for differs. CheckedAt, Files and Missing are the check's
// (zero without one). Remote is nil, or the kind's summary of the pointer that was read
// (CatalogueRemote, TemplatesRemote or SecurityRemote): it is filled whenever the pointer
// parsed.
type KindStatus struct {
	State     TargetState
	Reason    string
	CheckedAt time.Time
	Files     int
	Missing   int
	Remote    any
}

// CatalogueRemote is what the catalogue's pointer on S3 says.
type CatalogueRemote struct {
	Version   int64  `json:"version"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	CreatedAt string `json:"created_at"`
}

// TemplatesRemote is what the templates' pointer on S3 says: its decisions' revision, when it
// was made, and how many archives, templates and bytes its sources name.
type TemplatesRemote struct {
	Revision  int64  `json:"revision"`
	MadeAt    string `json:"made_at"`
	Archives  int    `json:"archives"`
	Templates int    `json:"templates"`
	Bytes     int64  `json:"bytes"`
}

// SecurityRemote is what the security pointer on S3 says: its format and time, how many parts,
// bytes and rows they name, and the eight lists it was made from.
type SecurityRemote struct {
	Format string         `json:"format"`
	MadeAt string         `json:"made_at"`
	Parts  int            `json:"parts"`
	Bytes  int64          `json:"bytes"`
	Rows   int64          `json:"rows"`
	Feeds  []SecurityFeed `json:"feeds"`
}

// SecurityFeed is one of the lists a security set was made from.
type SecurityFeed struct {
	Feed       string `json:"feed"`
	Version    string `json:"version"`
	ImportedAt string `json:"imported_at"`
}

// feedsOf lists the eight lists of a security pointer in the order of secset.Feeds, by their JSON names.
func feedsOf(f secset.Feeds) []SecurityFeed {
	var out []SecurityFeed
	for _, e := range []struct {
		name string
		feed secset.Feed
	}{{"cvelist", f.CVEList}, {"nvd", f.NVD}, {"kev", f.KEV}, {"epss", f.EPSS},
		{"exploitdb", f.ExploitDB}, {"metasploit", f.Metasploit}, {"pocgithub", f.PoCGitHub}, {"eol", f.EOL}} {
		out = append(out, SecurityFeed{Feed: e.name, Version: e.feed.Version, ImportedAt: e.feed.ImportedAt})
	}
	return out
}

// TemplatesLocal is what a publish of the templates would write now: the decisions' revision and
// the number of archives, templates and bytes of the sources it would name.
type TemplatesLocal struct {
	Revision  int64 `json:"revision"`
	Archives  int   `json:"archives"`
	Templates int   `json:"templates"`
	Bytes     int64 `json:"bytes"`
}

// TemplatesLocal reads what a templates publish would write now (nucleiPointerOf of the view);
// nil when there is nothing to publish. Nothing is made and no bucket is read.
func (s *Service) TemplatesLocal(ctx context.Context) (*TemplatesLocal, error) {
	view, err := s.st.NucleiPublishView(ctx)
	if err != nil {
		return nil, err
	}
	p, _ := nucleiPointerOf(view, nil, s.clock())
	if len(p.Sources) == 0 {
		return nil, nil
	}
	l := &TemplatesLocal{Revision: p.DecisionsRevision, Archives: len(p.Sources)}
	for _, e := range p.Sources {
		l.Templates += e.Templates
		l.Bytes += e.Bytes
	}
	return l, nil
}

const (
	reasonUnreadable   = "S3 holds a pointer this database cannot read"
	reasonOlderFormat  = "S3 holds a set of the older format"
	reasonSecuritySame = "S3 holds another set made at the same time"
)

// base is the status with what every state of a check carries.
func base(c *store.TargetCheck) KindStatus {
	if c == nil {
		return KindStatus{}
	}
	return KindStatus{CheckedAt: c.CheckedAt, Files: c.Files, Missing: c.Missing}
}

// verdict is the part of the rules that is the same for the three kinds: rules 1 to 5 (done is
// true when one of them gives the status), given remote, the kind's summary of the pointer the
// check read (nil when none, or when it does not parse) and why a pointer that was read does
// not parse.
func verdict(c *store.TargetCheck, lastError string, remote any, unreadable string) (st KindStatus, done bool) {
	st = base(c)
	st.Remote = remote
	switch {
	case lastError != "": // 1
		st.State, st.Reason = StateFailed, lastError
	case c == nil: // 2
		st.State = StateUnchecked
	case c.Found == store.FoundError: // 3
		st.State, st.Reason = StateCheckFailed, c.Error
	case c.Found == store.FoundNone: // 4
		st.State = StateNever
	case c.Found == store.FoundUnreadable || remote == nil: // 5
		st.State, st.Reason = StateDiffers, unreadable
	default:
		return st, false
	}
	return st, true
}

// settled is rule 8: the pointer is the same as this database would publish.
func settled(st KindStatus) KindStatus {
	if st.Missing > 0 {
		st.State = StateIncomplete
	} else {
		st.State = StateInSync
	}
	return st
}

// pointerText is the text of the pointer a check read, when it read one.
func pointerText(c *store.TargetCheck) (string, bool) {
	if c == nil || (c.Found != store.FoundPointer && c.Found != store.FoundUnreadable) {
		return "", false
	}
	return c.Pointer, true
}

// catalogueState works out the state of the catalogue of one location: c is the last check
// (nil: none), lastError the target's error of the catalogue, local the version this database
// would publish (hasLocal false: none made).
func catalogueState(c *store.TargetCheck, lastError string, local store.PublishedFile, hasLocal bool) KindStatus {
	var remote any
	var p publish.Pointer
	if text, ok := pointerText(c); ok && c.Found == store.FoundPointer {
		if json.Unmarshal([]byte(text), &p) == nil && p.Version > 0 {
			remote = CatalogueRemote{Version: p.Version, SHA256: p.SHA256, Bytes: p.Bytes, CreatedAt: p.CreatedAt}
		}
	}
	if st, done := verdict(c, lastError, remote, reasonUnreadable); done {
		return st
	}
	st := base(c)
	st.Remote = remote
	switch {
	case !hasLocal: // 6
		st.State = StateNewer
	case p.Version == local.Version && p.SHA256 == local.SHA256: // 7
		return settled(st)
	case p.Version == local.Version:
		st.State, st.Reason = StateDiffers, fmt.Sprintf("S3 holds another file as version %d", p.Version)
	case p.Version < local.Version:
		st.State = StateBehind
	default:
		st.State = StateNewer
	}
	return st
}

// templatesState works out the state of the Nuclei templates of one location: view is what
// this database would publish, now the time a pointer built from it would carry.
func templatesState(c *store.TargetCheck, lastError string, view store.NucleiPublish, now time.Time) KindStatus {
	var remote any
	var p publish.NucleiPointer
	if text, ok := pointerText(c); ok && c.Found == store.FoundPointer {
		if json.Unmarshal([]byte(text), &p) == nil && p.Format == publish.NucleiFormat {
			r := TemplatesRemote{Revision: p.DecisionsRevision, MadeAt: p.MadeAt, Archives: len(p.Sources)}
			for _, s := range p.Sources {
				r.Templates += s.Templates
				r.Bytes += s.Bytes
			}
			remote = r
		}
	}
	if st, done := verdict(c, lastError, remote, reasonUnreadable); done {
		return st
	}
	st := base(c)
	st.Remote = remote
	if own, _ := nucleiPointerOf(view, nil, now); len(own.Sources) == 0 { // 6
		if len(p.Sources) == 0 && p.DecisionsRevision == view.Revision {
			return settled(st) // the empty pointer a publish itself wrote
		}
		st.State = StateNewer
		return st
	}
	local, _ := nucleiPointerOf(view, &p, now)
	switch { // 7
	case sameEntries(local, p) && local.DecisionsRevision == p.DecisionsRevision:
		return settled(st)
	case p.DecisionsRevision > view.Revision:
		st.State = StateNewer
	default:
		st.State = StateBehind
	}
	return st
}

// securityState works out the state of the security set of one location: set is the set this
// database holds, readable (hasSet false: none).
func securityState(c *store.TargetCheck, lastError string, set store.SecSet, hasSet bool) KindStatus {
	var remote any
	var p secset.Pointer
	unreadable := reasonUnreadable
	if text, ok := pointerText(c); ok {
		var err error
		if p, err = secset.ParsePointer([]byte(text)); err == nil {
			r := SecurityRemote{Format: p.Format, MadeAt: p.MadeAt, Parts: len(p.Parts)}
			for _, part := range p.Parts {
				r.Bytes += part.Bytes
				r.Rows += part.Rows
			}
			r.Feeds = feedsOf(p.Feeds)
			remote = r
		} else if secset.IsOlderFormat([]byte(text)) {
			unreadable = reasonOlderFormat
		}
	}
	if c != nil && c.Found == store.FoundUnreadable && secset.IsOlderFormat([]byte(c.Pointer)) {
		unreadable = reasonOlderFormat
	}
	if st, done := verdict(c, lastError, remote, unreadable); done {
		return st
	}
	st := base(c)
	st.Remote = remote
	if !hasSet { // 6
		st.State = StateNewer
		return st
	}
	if c.Pointer == set.Raw { // 7
		return settled(st)
	}
	ours, errOurs := time.Parse(secset.TimeFormat, set.Pointer.MadeAt)
	theirs, errTheirs := time.Parse(secset.TimeFormat, p.MadeAt)
	switch {
	case errOurs != nil || errTheirs != nil || ours.Equal(theirs):
		st.State, st.Reason = StateDiffers, reasonSecuritySame
	case theirs.Before(ours):
		st.State = StateBehind
	default:
		st.State = StateNewer
	}
	return st
}
