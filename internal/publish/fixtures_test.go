package publish_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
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
}
