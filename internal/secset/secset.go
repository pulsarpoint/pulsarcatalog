// Package secset is the format of the published security set
// (docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md, "The published set
// (the contract)"): the pointer latest.json, the row of each part, and the writer that turns a
// part's rows into its bytes. It is the contract PulsarCatalog writes and PulsarProtect reads; it
// reads no database and imports nothing of this module but the security types and the cpe parser.
package secset

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Format is the pointer's format; a change of any part's shape is a new one.
const Format = "pulsarcatalog-security/v2"

// FormatV1 is the format before end-of-life was the eighth list: a pointer of it is not read.
const FormatV1 = "pulsarcatalog-security/v1"

// IsOlderFormat is true when raw is a JSON object whose "format" is the string FormatV1,
// whatever else it holds; false for anything else (not JSON, no "format", another text, a
// "format" that is not a string).
func IsOlderFormat(raw []byte) bool {
	var head struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(raw, &head) == nil && head.Format == FormatV1
}

// Maker is raised when the make's bytes change for the same rows (a field's form, the
// compression level), so a set made by another Maker is made again.
const Maker = 1

// TimeFormat is the form of every time of the set: RFC 3339 in UTC with milliseconds.
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// MaxPointer is the most bytes of a pointer that is read, and that is made.
const MaxPointer = 1 << 20

// level is the gzip level of a part. Its change changes the bytes: raise Maker with it.
const level = gzip.DefaultCompression

// Feed is one list as the set was made from it: sec_feeds' version and imported_at.
type Feed struct {
	Version    string `json:"version"`
	ImportedAt string `json:"imported_at"`
}

// Feeds is the eight lists of the set, exactly these keys in this order.
type Feeds struct {
	CVEList    Feed `json:"cvelist"`
	NVD        Feed `json:"nvd"`
	KEV        Feed `json:"kev"`
	EPSS       Feed `json:"epss"`
	ExploitDB  Feed `json:"exploitdb"`
	Metasploit Feed `json:"metasploit"`
	PoCGitHub  Feed `json:"pocgithub"`
	EOL        Feed `json:"eol"`
}

func (f Feeds) named() []struct {
	name string
	feed Feed
} {
	return []struct {
		name string
		feed Feed
	}{{"cvelist", f.CVEList}, {"nvd", f.NVD}, {"kev", f.KEV}, {"epss", f.EPSS},
		{"exploitdb", f.ExploitDB}, {"metasploit", f.Metasploit}, {"pocgithub", f.PoCGitHub}, {"eol", f.EOL}}
}

// PartRef is one part a pointer names: its name, the SHA-256 of its bytes (lowercase hex, also
// its key), its size in bytes and its number of rows.
type PartRef struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Rows   int64  `json:"rows"`
}

// Pointer is latest.json: what the set was made from and the parts it is made of.
type Pointer struct {
	Format       string    `json:"format"`
	MadeAt       string    `json:"made_at"`
	Feeds        Feeds     `json:"feeds"`
	NamesBuiltAt string    `json:"names_built_at"`
	Parts        []PartRef `json:"parts"`
}

// isTime says whether s is a time written in TimeFormat in UTC: parsed and written again, it is
// the same text (no offset, milliseconds always there).
func isTime(s string) bool {
	t, err := time.Parse(TimeFormat, s)
	return err == nil && t.UTC().Format(TimeFormat) == s
}

func isSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// Validate says whether p is whole: the format; each of the eight lists with a version (UTF-8) and an
// imported_at in TimeFormat; made_at and names_built_at in TimeFormat; at least one part and one
// cves-<year> part; each part a known name, once, with a SHA-256 of 64 lowercase hex digits and
// bytes and rows of at least 1. A pointer that is not whole is never read as "this data was
// removed".
func (p Pointer) Validate() error {
	if p.Format != Format {
		return fmt.Errorf("security pointer: format %q, not %q", p.Format, Format)
	}
	for _, f := range p.Feeds.named() {
		if f.feed.Version == "" {
			return fmt.Errorf("security pointer: feeds.%s has no version", f.name)
		}
		if !utf8.ValidString(f.feed.Version) { // it would be written as another text
			return fmt.Errorf("security pointer: feeds.%s.version %q is not UTF-8", f.name, f.feed.Version)
		}
		if !isTime(f.feed.ImportedAt) {
			return fmt.Errorf("security pointer: feeds.%s.imported_at %q is not a time in %s", f.name, f.feed.ImportedAt, TimeFormat)
		}
	}
	if !isTime(p.MadeAt) {
		return fmt.Errorf("security pointer: made_at %q is not a time in %s", p.MadeAt, TimeFormat)
	}
	if !isTime(p.NamesBuiltAt) {
		return fmt.Errorf("security pointer: names_built_at %q is not a time in %s", p.NamesBuiltAt, TimeFormat)
	}
	if len(p.Parts) == 0 {
		return errors.New("security pointer: no parts")
	}
	seen := make(map[string]bool, len(p.Parts))
	cves := false
	for _, part := range p.Parts {
		if !KnownPart(part.Name) {
			return fmt.Errorf("security pointer: unknown part %q", part.Name)
		}
		if seen[part.Name] {
			return fmt.Errorf("security pointer: part %q named twice", part.Name)
		}
		seen[part.Name] = true
		cves = cves || strings.HasPrefix(part.Name, "cves-")
		if !isSHA256(part.SHA256) {
			return fmt.Errorf("security pointer: part %q: sha256 %q is not 64 lowercase hex digits", part.Name, part.SHA256)
		}
		if part.Bytes < 1 || part.Rows < 1 {
			return fmt.Errorf("security pointer: part %q has %d bytes and %d rows", part.Name, part.Bytes, part.Rows)
		}
	}
	if !cves {
		return errors.New("security pointer: no cves-<year> part")
	}
	return nil
}

// Marshal writes p as latest.json: its parts sorted by name, byte by byte, on one line with no
// newline at its end, <, > and & not escaped. It refuses a pointer Validate refuses and one over
// MaxPointer, so what it writes ParsePointer reads. p is not changed.
func (p Pointer) Marshal() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	p.Parts = slices.Clone(p.Parts)
	slices.SortFunc(p.Parts, func(a, b PartRef) int { return strings.Compare(a.Name, b.Name) })
	b, err := marshalLine(p)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxPointer {
		return nil, fmt.Errorf("security pointer: %d bytes, over the cap of %d", len(b), MaxPointer)
	}
	return b, nil
}

// ParsePointer reads latest.json. It refuses a text over MaxPointer, one that is not JSON, an
// unknown field, data after the pointer, a pointer Validate refuses, and any text that is not
// byte for byte what Marshal writes for the pointer it decodes to (a missing field, a field
// written twice, a key in another case or order, white space, parts out of order).
func ParsePointer(raw []byte) (Pointer, error) {
	if len(raw) > MaxPointer {
		return Pointer{}, fmt.Errorf("security pointer: %d bytes, over the cap of %d", len(raw), MaxPointer)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p Pointer
	if err := dec.Decode(&p); err != nil {
		return Pointer{}, fmt.Errorf("security pointer: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Pointer{}, errors.New("security pointer: data after the pointer")
	}
	if err := p.Validate(); err != nil {
		return Pointer{}, err
	}
	again, err := p.Marshal()
	if err != nil {
		return Pointer{}, err
	}
	if !bytes.Equal(again, raw) {
		at := 0
		for at < len(again) && at < len(raw) && again[at] == raw[at] {
			at++
		}
		return Pointer{}, fmt.Errorf("security pointer: not written as the format writes it: it first differs at byte %d", at)
	}
	return p, nil
}

// SameInputs says whether p and q were made from the same lists and the same names build.
func (p Pointer) SameInputs(q Pointer) bool {
	return p.Feeds == q.Feeds && p.NamesBuiltAt == q.NamesBuiltAt
}

// The kinds of part: one part of a yearly kind per year that has rows, and one of each whole kind.
var (
	yearlyKinds = []string{"cves", "matches", "configurations", "affected", "cve-names"}
	wholeKinds  = []string{"kev", "epss", "exploits", "exploit-levels", "names", "refused", "vendors",
		"eol-products", "eol-cpes", "eol-releases"}
)

func fourDigits(s string) bool {
	if len(s) != 4 {
		return false
	}
	for i := range 4 {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// KnownPart says whether name is a part of the format: one of the whole kinds, or a yearly kind
// with a year of four digits ("matches-2024").
func KnownPart(name string) bool {
	if slices.Contains(wholeKinds, name) {
		return true
	}
	for _, kind := range yearlyKinds {
		if year, ok := strings.CutPrefix(name, kind+"-"); ok && fourDigits(year) {
			return true
		}
	}
	return false
}

// YearOf gives the year of a CVE id, the four digits after "CVE-". ok is false for a text that
// is not a CVE id (CVE-<4 digits>-<4 or more digits>, the form sec_cves admits).
func YearOf(cveID string) (year string, ok bool) {
	rest, found := strings.CutPrefix(cveID, "CVE-")
	if !found || len(rest) < 9 || rest[4] != '-' || !fourDigits(rest[:4]) {
		return "", false
	}
	for i := 5; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return "", false
		}
	}
	return rest[:4], true
}

// yearly is the part of a yearly kind that holds the row of cveID; "" when the id has no year.
func yearly(kind, cveID string) string {
	year, ok := YearOf(cveID)
	if !ok {
		return ""
	}
	return kind + "-" + year
}

// marshalLine is json.Marshal with <, > and & not escaped.
func marshalLine(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// PartWriter makes one part: its rows as JSON Lines, gzip-compressed, hashed as written. The
// gzip header carries no name, comment or time, so the same rows give the same bytes.
type PartWriter struct {
	name string
	buf  bytes.Buffer
	sum  hash.Hash
	gz   *gzip.Writer
	out  writeErr
	enc  *json.Encoder
	rows int64
	err  error
	done bool
}

// writeErr keeps the first error of a write, to tell it from a row that did not marshal.
type writeErr struct {
	w   io.Writer
	err error
}

func (e *writeErr) Write(p []byte) (int, error) {
	n, err := e.w.Write(p)
	if err != nil && e.err == nil {
		e.err = err
	}
	return n, err
}

// NewPartWriter starts the part name. A name that is not KnownPart gives a writer that refuses
// every row.
func NewPartWriter(name string) *PartWriter {
	w := &PartWriter{name: name, sum: sha256.New()}
	if !KnownPart(name) {
		w.err = fmt.Errorf("security part %q: not a part of the format", name)
		return w
	}
	w.gz, w.err = gzip.NewWriterLevel(io.MultiWriter(&w.buf, w.sum), level)
	if w.err == nil {
		w.out.w = w.gz
		w.enc = json.NewEncoder(&w.out)
		w.enc.SetEscapeHTML(false)
	}
	return w
}

// Add writes r as the part's next line. It refuses a row of another part (a row whose CVE id has
// no year included); a row that cannot be written leaves the part as it was.
func (w *PartWriter) Add(r Row) error {
	if w.err != nil {
		return w.err
	}
	if w.done {
		return fmt.Errorf("security part %s: a row after the part was finished", w.name)
	}
	if got := r.PartName(); got != w.name {
		return fmt.Errorf("security part %s: a row of part %q", w.name, got)
	}
	if err := w.enc.Encode(r); err != nil {
		if w.out.err == nil { // the row did not marshal: the encoder wrote nothing
			return fmt.Errorf("security part %s: %w", w.name, err)
		}
		w.err = fmt.Errorf("security part %s: %w", w.name, err)
		return w.err
	}
	w.rows++
	return nil
}

// Finish ends the part and gives its reference and bytes. A part with no rows is not made.
func (w *PartWriter) Finish() (ref PartRef, data []byte, err error) {
	if w.err != nil {
		return PartRef{}, nil, w.err
	}
	if w.done {
		return PartRef{}, nil, fmt.Errorf("security part %s: finished twice", w.name)
	}
	w.done = true
	if w.rows == 0 {
		return PartRef{}, nil, fmt.Errorf("security part %s: no rows", w.name)
	}
	if err := w.gz.Close(); err != nil {
		return PartRef{}, nil, fmt.Errorf("security part %s: %w", w.name, err)
	}
	data = w.buf.Bytes()
	return PartRef{Name: w.name, SHA256: hex.EncodeToString(w.sum.Sum(nil)), Bytes: int64(len(data)), Rows: w.rows}, data, nil
}

// ReadPart reads a part's bytes and gives each line, without its newline, to each. It reads as
// strictly as the writer writes: it refuses bytes that are not one gzip member with nothing
// after it, a line that is not one JSON object written exactly as json.Compact writes it (no
// white space, no carriage return), an empty line, a last line with no newline, and a part with
// no rows.
func ReadPart(data []byte, each func(line []byte) error) (rows int64, err error) {
	src := bytes.NewReader(data)
	zr, err := gzip.NewReader(src)
	if err != nil {
		return 0, fmt.Errorf("security part: %w", err)
	}
	zr.Multistream(false)
	br := bufio.NewReader(zr)
	var compact bytes.Buffer
	for {
		line, err := br.ReadBytes('\n')
		if err == io.EOF {
			if len(line) > 0 {
				return rows, fmt.Errorf("security part: line %d has no newline", rows+1)
			}
			break
		}
		if err != nil {
			return rows, fmt.Errorf("security part: %w", err)
		}
		line = line[:len(line)-1]
		if len(line) == 0 || line[0] != '{' || !json.Valid(line) {
			return rows, fmt.Errorf("security part: line %d is not one JSON object", rows+1)
		}
		compact.Reset()
		if err := json.Compact(&compact, line); err != nil || !bytes.Equal(compact.Bytes(), line) {
			return rows, fmt.Errorf("security part: line %d holds white space", rows+1)
		}
		rows++
		if err := each(line); err != nil {
			return rows, err
		}
	}
	if err := zr.Close(); err != nil {
		return rows, fmt.Errorf("security part: %w", err)
	}
	if src.Len() > 0 {
		return rows, fmt.Errorf("security part: %d bytes after the gzip member", src.Len())
	}
	if rows == 0 {
		return 0, errors.New("security part: no rows")
	}
	return rows, nil
}
