package publish_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// readFixture reads testdata/published/<name>.json.gz and its pointer, and checks that the
// pointer names the file (its sha256 and size) and that the snapshot is the one it names.
func readFixture(t *testing.T, name string) publish.Snapshot {
	t.Helper()
	gz, err := os.ReadFile(testdata.Path("published", name+".json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(testdata.Path("published", name+".latest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p publish.Pointer
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(gz)
	if p.SHA256 != hex.EncodeToString(sum[:]) || p.Bytes != int64(len(gz)) {
		t.Fatalf("%s: the pointer names %s %d, the file is %x %d", name, p.SHA256, p.Bytes, sum, len(gz))
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	js, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var s publish.Snapshot
	if err := json.Unmarshal(js, &s); err != nil {
		t.Fatal(err)
	}
	if s.Format != publish.Format || s.Version != p.Version || s.CreatedAt != p.CreatedAt || s.ContentSHA256 != s.ContentHash() {
		t.Fatalf("%s: format %q version %d (pointer %d) at %q (pointer %q), content hash %s", name, s.Format, s.Version, p.Version,
			s.CreatedAt, p.CreatedAt, s.ContentSHA256)
	}
	return s
}

// The fixtures PulsarProtect's stage 2b copies are whole published output, and the small one
// exercises every field of the contract, among them a retired product's replaced_by.
func TestThePublishedFixtures(t *testing.T) {
	for _, name := range []string{"small", "baseline"} {
		readFixture(t, name)
	}
	s := readFixture(t, "small")
	living := map[string]bool{}
	for _, p := range s.Products {
		living[p.Key] = !p.Retired
	}
	replaced := 0
	for _, p := range s.Products {
		if p.ReplacedBy == "" {
			continue
		}
		if !p.Retired || !living[p.ReplacedBy] {
			t.Errorf("%s (retired %v) is replaced by %q, which is no living product", p.Key, p.Retired, p.ReplacedBy)
		}
		replaced++
	}
	if replaced == 0 {
		t.Fatal("small has no retired product with a replaced_by")
	}
	// every listed icon's object is in testdata/published/icons, with its sha256 and size; small
	// has product icons (one content under two names) and a vendor logo, baseline a logo
	for _, name := range []string{"small", "baseline"} {
		s := readFixture(t, name)
		kinds := map[string]int{}
		shas := map[string]bool{}
		for i, ic := range s.Icons {
			if i > 0 && (s.Icons[i-1].Kind > ic.Kind || s.Icons[i-1].Kind == ic.Kind && s.Icons[i-1].Name >= ic.Name) {
				t.Errorf("%s: the icons are not sorted at %d", name, i)
			}
			key := publish.IconKey(ic.SHA256, ic.ContentType)
			data, err := os.ReadFile(testdata.Path("published", "icons", strings.TrimPrefix(key, publish.IconsPrefix)))
			if err != nil {
				t.Errorf("%s: %s: %v", name, key, err)
				continue
			}
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != ic.SHA256 || int64(len(data)) != ic.Bytes {
				t.Errorf("%s: %s is not the file listed", name, key)
			}
			kinds[ic.Kind]++
			shas[ic.SHA256] = true
		}
		if kinds["vendor"] == 0 || name == "small" && (kinds["product"] < 2 || len(shas) == len(s.Icons)) {
			t.Errorf("%s: icons %v, %d contents for %d names", name, kinds, len(shas), len(s.Icons))
		}
	}
}

// The fixtures name the source custom (testdata/custom, at the version the reader gives for
// it) and nothing in them names the source by its old key: not the sources, not a rule, not a
// product's or vendor's sources.
func TestTheFixturesNameTheSourceCustom(t *testing.T) {
	want, err := custom.Fingerprint(os.DirFS(testdata.Path("custom")))
	if err != nil {
		t.Fatal(err)
	}
	old := "company" + "collect"
	for _, name := range []string{"small", "baseline"} {
		s := readFixture(t, name)
		if got := s.Sources["custom"]; got != want {
			t.Errorf("%s: custom %q, the reader gives %q", name, got, want)
		}
		if _, ok := s.Sources[old]; ok {
			t.Errorf("%s: the sources name the old key", name)
		}
		customRules := 0
		for _, r := range s.Rules {
			if r.Source == old {
				t.Fatalf("%s: a rule names the old key", name)
			}
			if r.Source == "custom" {
				customRules++
			}
		}
		if customRules == 0 {
			t.Errorf("%s: no rule of the source custom", name)
		}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(raw)), old) {
			t.Errorf("%s: the snapshot names the old key", name)
		}
	}
}
