package nuclei

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

type member struct {
	name     string
	body     string
	typeflag byte
}

// pack writes the members as a gzipped tar in memory.
func pack(t *testing.T, members ...member) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Typeflag: m.typeflag, Mode: 0o644}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(m.body))
		}
		if h.Typeflag == tar.TypeSymlink {
			h.Linkname = "target"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(m.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// lyingArchive is a good first member and a second whose header declares size bytes and has no
// body.
func lyingArchive(t *testing.T, size int64) []byte {
	t.Helper()
	return lyingArchiveNamed(t, "root/http/b.yaml", size)
}

// lyingArchiveNamed is lyingArchive with the name of the second member given.
func lyingArchiveNamed(t *testing.T, name string, size int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "root/http/a.yaml", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(good("a")))}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(good("a")))
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}
	blk := make([]byte, 512)
	copy(blk, name)
	copy(blk[100:], "0000644\x00")
	copy(blk[108:], "0000000\x00")
	copy(blk[116:], "0000000\x00")
	blk[124] = 0x80
	for i := 0; i < 8; i++ {
		blk[135-i] = byte(size >> (8 * i))
	}
	copy(blk[136:], "00000000000\x00")
	blk[156] = '0'
	copy(blk[257:], "ustar\x0000")
	for i := 148; i < 156; i++ {
		blk[i] = ' '
	}
	sum := 0
	for _, b := range blk {
		sum += int(b)
	}
	copy(blk[148:], fmt.Sprintf("%06o\x00 ", sum))
	gz.Write(blk)
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func good(id string) string {
	return "id: " + id + "\ninfo:\n  name: n\n  severity: low\n"
}

type fakeSink struct {
	templates []Template
	batches   []int
	files     []File
	err       error
}

func (s *fakeSink) Templates(ts []Template) error {
	if s.err != nil {
		return s.err
	}
	s.batches = append(s.batches, len(ts))
	s.templates = append(s.templates, ts...)
	return nil
}

func (s *fakeSink) File(f File) error {
	if s.err != nil {
		return s.err
	}
	s.files = append(s.files, f)
	return nil
}

func readArchive(t *testing.T, data []byte, opt Options) (Report, *fakeSink, error) {
	t.Helper()
	s := &fakeSink{}
	rep, err := Read(bytes.NewReader(data), opt, s)
	return rep, s, err
}

var helperOpt = Options{HelperFolders: []string{"helpers/"}}

func TestTemplatesHelpersAndLicence(t *testing.T) {
	data := pack(t,
		member{name: "root/", typeflag: tar.TypeDir},
		member{name: "root/http/a.yaml", body: good("a")},
		member{name: "root/helpers/payloads/a.txt", body: "x\ny\n"},
		member{name: "root/LICENSE.md", body: "MIT"},
		member{name: "root/README.md", body: "hi"},
		member{name: "root/profiles/p.yml", body: "name: p\ntags: a\n"},
	)
	rep, s, err := readArchive(t, data, helperOpt)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Templates != 1 || rep.Helpers != 1 || rep.OtherYAML != 1 || rep.Skipped != 0 || len(rep.Rejected) != 0 {
		t.Fatalf("report %+v", rep)
	}
	if len(s.templates) != 1 || s.templates[0].Path != "http/a.yaml" {
		t.Fatalf("templates %+v", s.templates)
	}
	if len(s.files) != 2 {
		t.Fatalf("files %+v", s.files)
	}
	h, l := s.files[0], s.files[1]
	if h.Kind != "helper" || h.Path != "helpers/payloads/a.txt" || string(h.Content) != "x\ny\n" || len(h.SHA256) != 64 {
		t.Fatalf("helper %+v", h)
	}
	if l.Kind != "licence" || l.Path != "LICENSE.md" || string(l.Content) != "MIT" {
		t.Fatalf("licence %+v", l)
	}
}

func TestAFolder(t *testing.T) {
	data := pack(t,
		member{name: "root/nuclei-templates/2003/x.yaml", body: good("x")},
		member{name: "root/src/y.yaml", body: good("y")},
		member{name: "root/LICENSE", body: "MIT"},
	)
	rep, s, err := readArchive(t, data, Options{Folder: "nuclei-templates/"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Templates != 1 || len(s.templates) != 1 || s.templates[0].Path != "2003/x.yaml" {
		t.Fatalf("report %+v templates %+v", rep, s.templates)
	}
	if len(s.files) != 1 || s.files[0].Kind != "licence" || s.files[0].Path != "LICENSE" {
		t.Fatalf("files %+v", s.files)
	}
}

func TestATemplateInAHelperFolderIsATemplate(t *testing.T) {
	data := pack(t, member{name: "root/helpers/t.yaml", body: good("t")})
	rep, s, err := readArchive(t, data, helperOpt)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Templates != 1 || rep.Helpers != 0 || len(s.files) != 0 || len(s.templates) != 1 {
		t.Fatalf("report %+v files %+v", rep, s.files)
	}
}

func TestANonTemplateYAMLInAHelperFolderIsAHelper(t *testing.T) {
	data := pack(t,
		member{name: "root/http/a.yaml", body: good("a")},
		member{name: "root/helpers/list.yaml", body: "- a\n- b\n"},
	)
	rep, s, err := readArchive(t, data, helperOpt)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Helpers != 1 || rep.OtherYAML != 0 || len(s.files) != 1 || s.files[0].Path != "helpers/list.yaml" {
		t.Fatalf("report %+v files %+v", rep, s.files)
	}
}

func TestTheIgnoreListIsRead(t *testing.T) {
	data := pack(t,
		member{name: "root/http/a.yaml", body: good("a")},
		member{name: "root/.nuclei-ignore", body: "tags:\n  - dos\n  - fuzz\nfiles:\n  - http/a.yaml\n"},
	)
	rep, _, err := readArchive(t, data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.IgnoreTags, ",") != "dos,fuzz" || strings.Join(rep.IgnoreFiles, ",") != "http/a.yaml" {
		t.Fatalf("report %+v", rep)
	}
	// In a folder, the file at the repository root is not the folder's.
	data = pack(t,
		member{name: "root/nuclei-templates/a.yaml", body: good("a")},
		member{name: "root/.nuclei-ignore", body: "tags: [x]\n"},
		member{name: "root/nuclei-templates/.nuclei-ignore", body: "tags: [y]\n"},
	)
	rep, _, err = readArchive(t, data, Options{Folder: "nuclei-templates/"})
	if err != nil || strings.Join(rep.IgnoreTags, ",") != "y" {
		t.Fatalf("report %+v err %v", rep, err)
	}
}

func TestRejectedFilesAreNamed(t *testing.T) {
	data := pack(t,
		member{name: "root/a.yaml", body: good("a")},
		member{name: "root/broken.yaml", body: "id: [\n"},
		member{name: "root/badid.yaml", body: "id: 'bad id!'\ninfo:\n  name: x\n"},
	)
	rep, s, err := readArchive(t, data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.templates) != 1 || len(rep.Rejected) != 2 {
		t.Fatalf("report %+v", rep)
	}
	got := map[string]string{}
	for _, r := range rep.Rejected {
		if r.Why == "" {
			t.Fatalf("no reason: %+v", r)
		}
		// the report shows "path: why", so the reason does not name the path again
		if strings.Contains(r.Why, r.Path) {
			t.Errorf("the reason repeats the path: %+v", r)
		}
		got[r.Path] = r.Why
	}
	if got["broken.yaml"] == "" || got["badid.yaml"] == "" {
		t.Fatalf("rejected %+v", rep.Rejected)
	}
}

func TestLinksAndClimbingPathsAreSkipped(t *testing.T) {
	data := pack(t,
		member{name: "root/a.yaml", body: good("a")},
		member{name: "root/link.yaml", typeflag: tar.TypeSymlink},
		member{name: "root/../x.yaml", body: good("x")},
		member{name: "/abs.yaml", body: good("abs")},
	)
	rep, s, err := readArchive(t, data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Skipped != 3 || len(s.templates) != 1 || s.templates[0].Path != "a.yaml" {
		t.Fatalf("report %+v", rep)
	}
}

func TestTheSecondFileOfAPathIsSkipped(t *testing.T) {
	data := pack(t,
		member{name: "root/http/a.yaml", body: good("a")},
		member{name: "root/http/a.yaml", body: good("b")},
	)
	rep, s, err := readArchive(t, data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Skipped != 1 || len(s.templates) != 1 || s.templates[0].ID != "a" {
		t.Fatalf("report %+v", rep)
	}
}

func TestALyingSizeIsRefused(t *testing.T) {
	_, _, err := readArchive(t, lyingArchive(t, math.MaxInt64), Options{})
	if err == nil || !strings.Contains(err.Error(), "unpacked bytes") {
		t.Fatalf("err %v", err)
	}
}

func TestEachLimit(t *testing.T) {
	big := good("big") + "# " + strings.Repeat("x", 100) + "\n"
	set := func(t *testing.T, p any, v int64) {
		t.Helper()
		switch p := p.(type) {
		case *int64:
			o := *p
			*p = v
			t.Cleanup(func() { *p = o })
		case *int:
			o := *p
			*p = int(v)
			t.Cleanup(func() { *p = o })
		}
	}
	t.Run("archive", func(t *testing.T) {
		set(t, &maxArchive, 40)
		_, _, err := readArchive(t, pack(t, member{name: "root/a.yaml", body: big}), Options{})
		if err == nil || !strings.Contains(err.Error(), "40 packed bytes") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("unpacked", func(t *testing.T) {
		set(t, &maxUnpacked, 50)
		_, _, err := readArchive(t, pack(t, member{name: "root/a.yaml", body: big}), Options{})
		if err == nil || !strings.Contains(err.Error(), "50 unpacked bytes") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("files", func(t *testing.T) {
		set(t, &maxFiles, 2)
		data := pack(t,
			member{name: "root/a.yaml", body: good("a")},
			member{name: "root/README.md", body: "x"},
			member{name: "root/link", typeflag: tar.TypeSymlink},
		)
		_, _, err := readArchive(t, data, Options{})
		if err == nil || !strings.Contains(err.Error(), "more than 2 files") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("template", func(t *testing.T) {
		set(t, &maxTemplate, 60)
		rep, s, err := readArchive(t, pack(t,
			member{name: "root/a.yaml", body: good("a")},
			member{name: "root/big.yaml", body: big}), Options{})
		if err != nil || len(s.templates) != 1 || len(rep.Rejected) != 1 || rep.Rejected[0].Path != "big.yaml" {
			t.Fatalf("report %+v err %v", rep, err)
		}
	})
	t.Run("helper", func(t *testing.T) {
		set(t, &maxHelper, 5)
		rep, s, err := readArchive(t, pack(t,
			member{name: "root/a.yaml", body: good("a")},
			member{name: "root/helpers/small.txt", body: "ok"},
			member{name: "root/helpers/large.txt", body: "0123456789"}), helperOpt)
		if err != nil || len(s.files) != 1 || len(rep.Rejected) != 1 || rep.Rejected[0].Path != "helpers/large.txt" {
			t.Fatalf("report %+v err %v", rep, err)
		}
	})
}

func TestAnArchiveCutShortIsRefused(t *testing.T) {
	data := pack(t, member{name: "root/a.yaml", body: good("a")})
	if _, _, err := readArchive(t, data[:len(data)-20], Options{}); err == nil {
		t.Fatal("no error")
	}
}

func TestAnArchiveWithNoTemplateIsRefused(t *testing.T) {
	data := pack(t, member{name: "root/README.md", body: "x"})
	_, _, err := readArchive(t, data, Options{})
	if err == nil || err.Error() != "no template in the archive" {
		t.Fatalf("err %v", err)
	}
}

func TestTemplatesArriveInBatches(t *testing.T) {
	var ms []member
	for i := 0; i < 1201; i++ {
		ms = append(ms, member{name: fmt.Sprintf("root/t/%d.yaml", i), body: good(fmt.Sprintf("t%d", i))})
	}
	rep, s, err := readArchive(t, pack(t, ms...), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Templates != 1201 || fmt.Sprint(s.batches) != "[500 500 201]" {
		t.Fatalf("templates %d batches %v", rep.Templates, s.batches)
	}
}

func TestASinkErrorIsReturned(t *testing.T) {
	boom := errors.New("boom")
	data := pack(t, member{name: "root/a.yaml", body: good("a")})
	_, err := Read(bytes.NewReader(data), Options{}, &fakeSink{err: boom})
	if !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	data = pack(t, member{name: "root/a.yaml", body: good("a")}, member{name: "root/LICENSE", body: "x"})
	_, err = Read(bytes.NewReader(data), Options{}, &fakeSink{err: boom})
	if !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
}

func TestAMemberThatIsNotKeptStillCountsItsSize(t *testing.T) {
	for _, name := range []string{"root/README.md", "root/../x", "root/http/a.yaml", "root/http//b.yaml"} {
		_, _, err := readArchive(t, lyingArchiveNamed(t, name, math.MaxInt64), Options{})
		if err == nil || !strings.Contains(err.Error(), "unpacked bytes") {
			t.Errorf("%s: err %v", name, err)
		}
	}
	o := maxUnpacked
	maxUnpacked = 200
	defer func() { maxUnpacked = o }()
	data := pack(t,
		member{name: "root/a.yaml", body: good("a")},
		member{name: "root/README.md", body: strings.Repeat("0", 500)})
	_, _, err := readArchive(t, data, Options{})
	if err == nil || !strings.Contains(err.Error(), "200 unpacked bytes") {
		t.Fatalf("err %v", err)
	}
}

func TestPaddingAfterTheArchiveIsCapped(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "root/a.yaml", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(good("a")))})
	tw.Write([]byte(good("a")))
	tw.Close()
	gz.Write(make([]byte, 200_000))
	gz.Close()
	o := maxUnpacked
	maxUnpacked = 5000
	defer func() { maxUnpacked = o }()
	_, _, err := readArchive(t, buf.Bytes(), Options{})
	if err == nil || !strings.Contains(err.Error(), "5000 unpacked bytes") {
		t.Fatalf("err %v", err)
	}
	// An ordinary archive is far inside the allowance.
	maxUnpacked = 600
	if _, _, err := readArchive(t, pack(t, member{name: "root/a.yaml", body: good("a")}), Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestPathsThatAreNotCleanAreSkipped(t *testing.T) {
	data := pack(t,
		member{name: "root/http/a.yaml", body: good("a")},
		member{name: "root//a.yaml", body: good("b")},
		member{name: "root/http/./a.yaml", body: good("c")},
		member{name: "root/http//a.yaml", body: good("d")},
	)
	rep, s, err := readArchive(t, data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Skipped != 3 || len(s.templates) != 1 || s.templates[0].Path != "http/a.yaml" {
		t.Fatalf("report %+v", rep)
	}
}

func TestAPathTheDatabaseRefusesIsRejected(t *testing.T) {
	for name, why := range map[string]string{"root/a\xff.yaml": "UTF-8"} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, m := range []struct{ n, b string }{{"root/ok.yaml", good("a")}, {name, good("b")}} {
			h := &tar.Header{Name: m.n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(m.b)),
				Format: tar.FormatPAX, PAXRecords: map[string]string{"path": m.n}}
			if err := tw.WriteHeader(h); err != nil {
				t.Fatalf("%q: %v", name, err)
			}
			tw.Write([]byte(m.b))
		}
		tw.Close()
		gz.Close()
		rep, s, err := readArchive(t, buf.Bytes(), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(s.templates) != 1 || len(rep.Rejected) != 1 || !strings.Contains(rep.Rejected[0].Why, why) {
			t.Fatalf("%q: report %+v", name, rep)
		}
		if p := rep.Rejected[0].Path; strings.ContainsRune(p, 0) || !utf8.ValidString(p) || !strings.HasPrefix(rep.Rejected[0].Path, `"`) {
			t.Fatalf("%q: the path is not made safe: %q", name, rep.Rejected[0].Path)
		}
	}
}

// The tar format cannot carry a NUL in a name (a name ends at the first one, and the writer and
// reader refuse a PAX path that holds one), so the check is tried on its own.
func TestAPathWithNULIsRefusedByTheCheck(t *testing.T) {
	if why := unstorable("a\x00.yaml"); !strings.Contains(why, "U+0000") {
		t.Fatalf("why %q", why)
	}
	if why := unstorable("a\xff.yaml"); !strings.Contains(why, "UTF-8") {
		t.Fatalf("why %q", why)
	}
	if why := unstorable("a/b.yaml"); why != "" {
		t.Fatalf("why %q", why)
	}
}

func TestAnIgnoreEntryWithNULIsDropped(t *testing.T) {
	data := pack(t,
		member{name: "root/a.yaml", body: good("a")},
		member{name: "root/.nuclei-ignore", body: "tags: [dos, \"a\\0b\", fuzz]\nfiles: [\"x\\u0000\", http/a.yaml]\n"},
	)
	rep, _, err := readArchive(t, data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.IgnoreTags, ",") != "dos,fuzz" || strings.Join(rep.IgnoreFiles, ",") != "http/a.yaml" {
		t.Errorf("lists %+v", rep)
	}
	if len(rep.Rejected) != 1 || rep.Rejected[0].Path != ".nuclei-ignore" || !strings.Contains(rep.Rejected[0].Why, "dropped") {
		t.Errorf("rejected %+v", rep.Rejected)
	}
}

// A reason is built from what a file holds (its id, its keys, the parser's own text), and is
// stored, shown and kept in a stopped import's report: each value from the file is cut, and the
// whole reason is held to MaxReasonRunes, whatever the file holds.
func TestAReasonIsBoundedWhateverTheFileHolds(t *testing.T) {
	big := strings.Repeat("é x", 1<<20/4) // over 1 MB, not a valid id
	// the key is a YAML explicit key ("? "): a plain one is limited to 1,024 characters
	data := pack(t,
		member{name: "root/a.yaml", body: good("a")},
		member{name: "root/id.yaml", body: "id: '" + big + "'\ninfo:\n  name: x\n"},
		member{name: "root/key.yaml", body: "id: k\ninfo:\n  name: x\n? k" + strings.Repeat("y", 1<<20) + "\n: {1: x}\n"},
	)
	rep, _, err := readArchive(t, data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Rejected) != 2 {
		t.Fatalf("rejected %d", len(rep.Rejected))
	}
	for _, r := range rep.Rejected {
		if n := utf8.RuneCountInString(r.Why); n > MaxReasonRunes || !utf8.ValidString(r.Why) {
			t.Errorf("%s: a reason of %d runes", r.Path, n)
		}
		if !strings.Contains(r.Why, "…") {
			t.Errorf("%s: the cut is not marked: %.300s", r.Path, r.Why)
		}
	}
	got := map[string]string{}
	for _, r := range rep.Rejected {
		got[r.Path] = r.Why
	}
	if !strings.HasPrefix(got["id.yaml"], "bad template id ") || !strings.HasSuffix(got["key.yaml"], ": a map key is not a string") {
		t.Errorf("the reasons lost what they say: %.300q / %.300q", got["id.yaml"], got["key.yaml"])
	}
}

func TestCutKeepsRunesWhole(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{
		{"abc", 3, "abc"},
		{"abcd", 3, "ab…"},
		{"ééé", 2, "é…"},
		{"", 5, ""},
	} {
		if got := Cut(c.in, c.n); got != c.want {
			t.Errorf("Cut(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

// paxArchive packs regular members under PAX headers, so a name may hold any byte but NUL.
func paxArchive(t *testing.T, members ...member) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(m.body)),
			Format: tar.FormatPAX, PAXRecords: map[string]string{"path": m.name}}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatalf("%q: %v", m.name, err)
		}
		if _, err := tw.Write([]byte(m.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The path rule (F2 of the final review): a member whose stored path is not valid UTF-8, holds
// a control character or a backslash, or is over 1,024 bytes is a named rejection of that file
// alone, so nothing Pack refuses reaches the tables; its neighbours are kept. The rejection
// names the path quoted and cut, and carries the sha256 of the whole path (what a stored path
// is matched by).
func TestEveryClassOfABadPathIsRejected(t *testing.T) {
	long := "http/" + strings.Repeat("a", 1020) + ".yaml"
	for name, c := range map[string]struct{ stored, why string }{
		"backslash":               {`http\a.yaml`, "backslash"},
		"newline":                 {"http/a\nb.yaml", "control character"},
		"tab":                     {"http/a\tb.yaml", "control character"},
		"DEL":                     {"http/a\x7fb.yaml", "control character"},
		"a C1 control":            {"http/a\u0085b.yaml", "control character"},
		"over 1,024 bytes":        {long, "over the cap of 1024 bytes"},
		"not UTF-8":               {"http/a\xffb.yaml", "UTF-8"},
		"1,024 bytes is not over": {strings.Repeat("a", 1019) + ".yaml", ""},
	} {
		t.Run(name, func(t *testing.T) {
			data := paxArchive(t,
				member{name: "root/http/before.yaml", body: good("before")},
				member{name: "root/" + c.stored, body: good("bad")},
				member{name: "root/http/after.yaml", body: good("after")})
			rep, s, err := readArchive(t, data, Options{})
			if err != nil {
				t.Fatal(err)
			}
			var kept []string
			for _, tpl := range s.templates {
				kept = append(kept, tpl.Path)
			}
			if c.why == "" {
				if len(kept) != 3 || len(rep.Rejected) != 0 {
					t.Fatalf("kept %q, rejected %+v", kept, rep.Rejected)
				}
				return
			}
			if strings.Join(kept, " ") != "http/before.yaml http/after.yaml" || len(rep.Rejected) != 1 {
				t.Fatalf("kept %q, rejected %+v", kept, rep.Rejected)
			}
			r := rep.Rejected[0]
			if !strings.Contains(r.Why, c.why) || !strings.HasPrefix(r.Path, `"`) || !utf8.ValidString(r.Path) ||
				strings.ContainsAny(r.Path, "\n\t\x7f\u0085") || len(r.Path) > 4*quotedRunes+2 {
				t.Fatalf("rejected %q: %q", r.Path, r.Why)
			}
			if r.PathSHA256 != hexSHA([]byte(c.stored)) {
				t.Errorf("the sha256 of the path is %q", r.PathSHA256)
			}
		})
	}
}

// The rule holds for helper and licence files as for templates: a root file named like a
// licence with a backslash (the reviewer's LICENSE.a\b) and a helper file with a newline are
// rejected, never delivered.
func TestABadPathOfAHelperOrALicenceIsRejected(t *testing.T) {
	data := paxArchive(t,
		member{name: "root/http/a.yaml", body: good("a")},
		member{name: `root/LICENSE.a\b`, body: "MIT"},
		member{name: "root/LICENSE", body: "MIT"},
		member{name: "root/helpers/x\ny.txt", body: "x"},
		member{name: "root/helpers/ok.txt", body: "ok"})
	rep, s, err := readArchive(t, data, helperOpt)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, f := range s.files {
		files = append(files, f.Kind+" "+f.Path)
	}
	if strings.Join(files, ", ") != "licence LICENSE, helper helpers/ok.txt" || len(rep.Rejected) != 2 || rep.Helpers != 1 {
		t.Fatalf("files %q, report %+v", files, rep)
	}
}

// F3 of the final review: the fingerprint's line of a helper is "\n" + path + " " + sha256. A
// helper file whose name holds a newline could pass for two files (helpers/dir/a with the
// sha256 of other content, then helpers/dir/b); it is rejected, so the line form cannot be
// forged.
func TestAHelperNameThatForgesAFingerprintLineIsRejected(t *testing.T) {
	forged := "helpers/dir/a " + hexSHA([]byte("EVIL")) + "\nhelpers/dir/b"
	tpl := "id: t\ninfo:\n  name: x\nhttp:\n  - payloads:\n      p: helpers/dir\n"
	data := paxArchive(t,
		member{name: "root/http/t.yaml", body: tpl},
		member{name: "root/" + forged, body: "x"},
		member{name: "root/helpers/dir/b", body: "b"})
	rep, s, err := readArchive(t, data, helperOpt)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.templates) != 1 || strings.Join(s.templates[0].Helpers, ",") != "helpers/dir" {
		t.Fatalf("templates %+v", s.templates)
	}
	if len(s.files) != 1 || s.files[0].Path != "helpers/dir/b" || len(rep.Rejected) != 1 || !strings.Contains(rep.Rejected[0].Why, "control character") {
		t.Fatalf("files %+v, rejected %+v", s.files, rep.Rejected)
	}
}

// F7 of the final review: a path over the cap is not kept whole anywhere (the rejection names it
// cut; what keeps a repeat of a path apart is not the path), and a repeat of it is skipped, as a
// repeat of any path is.
func TestAPathOverTheCapIsNotKeptWhole(t *testing.T) {
	long := "root/http/" + strings.Repeat("é", 100_000) + ".yaml"
	data := paxArchive(t,
		member{name: "root/http/a.yaml", body: good("a")},
		member{name: long, body: good("b")},
		member{name: long, body: good("c")})
	rep, s, err := readArchive(t, data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.templates) != 1 || len(rep.Rejected) != 1 || rep.Skipped != 1 {
		t.Fatalf("report %+v", rep)
	}
	if n := len(rep.Rejected[0].Path); n > 4*quotedRunes+2 {
		t.Errorf("the rejection holds a path of %d bytes", n)
	}
}

// F7 of the final review: a batch of templates is bound in bytes as well as in number; a
// template over the bound comes alone.
func TestABatchIsBoundInBytes(t *testing.T) {
	o := maxBatchBytes
	maxBatchBytes = 2 * len(good("t0"))
	defer func() { maxBatchBytes = o }()
	big := good("big") + "# " + strings.Repeat("x", 100) + "\n"
	var ms []member
	for i := range 5 {
		ms = append(ms, member{name: fmt.Sprintf("root/t/%d.yaml", i), body: good(fmt.Sprintf("t%d", i))})
	}
	ms = append(ms, member{name: "root/t/big.yaml", body: big}, member{name: "root/t/z.yaml", body: good("tz")})
	rep, s, err := readArchive(t, pack(t, ms...), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Templates != 7 || fmt.Sprint(s.batches) != "[2 2 1 1 1]" {
		t.Fatalf("templates %d batches %v", rep.Templates, s.batches)
	}
}

// M10 of the final review: a .nuclei-ignore that is there and cannot be read fails the read, the
// error naming the file: the source keeps its last read and its lists (empty lists would publish
// what the file holds back).
func TestAnIgnoreFileThatCannotBeReadFailsTheRead(t *testing.T) {
	for name, c := range map[string]struct {
		body   string
		folder string
		cap    int64
	}{
		"does not parse": {body: "tags: [\n"},
		"not lists":      {body: "tags: dos\n"},
		"over the cap":   {body: "tags: [dos, fuzz]\n", cap: 5},
		"in a folder":    {body: "tags: [\n", folder: "nuclei-templates/"},
	} {
		t.Run(name, func(t *testing.T) {
			if c.cap > 0 {
				o := maxHelper
				maxHelper = c.cap
				defer func() { maxHelper = o }()
			}
			data := pack(t,
				member{name: "root/" + c.folder + "a.yaml", body: good("a")},
				member{name: "root/" + c.folder + ".nuclei-ignore", body: c.body},
			)
			_, _, err := readArchive(t, data, Options{Folder: c.folder})
			if err == nil || !strings.Contains(err.Error(), c.folder+".nuclei-ignore") {
				t.Fatalf("err %v", err)
			}
		})
	}
}

// An entry of the ignore list's files that breaks the path rule is dropped and named, as one
// with U+0000 is; the others are kept, a folder's trailing "/" included.
func TestAnIgnoreEntryThatBreaksThePathRuleIsDropped(t *testing.T) {
	data := pack(t,
		member{name: "root/a.yaml", body: good("a")},
		member{name: "root/.nuclei-ignore", body: "tags: [dos]\nfiles: [http/a.yaml, \"x\\\\y.yaml\", \"a\\nb.yaml\", http/folder/, \"../up.yaml\"]\n"},
	)
	rep, _, err := readArchive(t, data, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.IgnoreTags, ",") != "dos" || strings.Join(rep.IgnoreFiles, ",") != "http/a.yaml,http/folder/" {
		t.Errorf("lists %q %q", rep.IgnoreTags, rep.IgnoreFiles)
	}
	if len(rep.Rejected) != 1 || rep.Rejected[0].Path != ".nuclei-ignore" || !strings.Contains(rep.Rejected[0].Why, "dropped") {
		t.Errorf("rejected %+v", rep.Rejected)
	}
}
