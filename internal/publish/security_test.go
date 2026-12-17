package publish_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"gocloud.dev/blob"
	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
)

func shaOf(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// securityPointer is a whole pointer as the make writes it, naming one part of data.
func securityPointer(t *testing.T, data []byte) string {
	t.Helper()
	f := secset.Feed{Version: "v1", ImportedAt: "2026-12-15T00:00:00.000Z"}
	p := secset.Pointer{Format: secset.Format, MadeAt: "2026-12-15T00:30:00.000Z",
		Feeds:        secset.Feeds{CVEList: f, NVD: f, KEV: f, EPSS: f, ExploitDB: f, Metasploit: f, PoCGitHub: f, EOL: f},
		NamesBuiltAt: "2026-12-15T00:10:00.000Z",
		Parts:        []secset.PartRef{{Name: "cves-2024", SHA256: shaOf(data), Bytes: int64(len(data)), Rows: 1}}}
	raw, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestASecurityPartIsWrittenUnderItsHash(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	ctx := t.Context()
	data := []byte("the bytes of a part")
	sha := shaOf(data)
	key := publish.SecurityPartKey(sha)
	if key != "v1/security/parts/"+sha+".jsonl.gz" || publish.SecurityPartsPrefix != "v1/security/parts/" ||
		publish.SecurityLatestKey != "v1/security/latest.json" {
		t.Fatalf("the keys: %s %s %s", key, publish.SecurityPartsPrefix, publish.SecurityLatestKey)
	}
	// a sha that is not the data's, or not a sha, is refused and writes nothing
	for _, bad := range []string{strings.Repeat("0", 64), strings.ToUpper(sha), "../x", sha[:63]} {
		if err := publish.PutSecurityPart(ctx, b, bad, data); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if n := len(listAll(t, b)); n != 0 {
		t.Fatalf("%d objects written by refused puts", n)
	}
	// an object of the key that was cut short is written over: the whole part is there after
	if err := b.WriteAll(ctx, key, data[:5], nil); err != nil {
		t.Fatal(err)
	}
	if err := publish.PutSecurityPart(ctx, b, sha, data); err != nil {
		t.Fatal(err)
	}
	if got, err := b.ReadAll(ctx, key); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%q %v", got, err)
	}
}

// listAll lists every key of b.
func listAll(t *testing.T, b *blob.Bucket) []string {
	t.Helper()
	var ks []string
	it := b.List(nil)
	for {
		o, err := it.Next(t.Context())
		if errors.Is(err, io.EOF) {
			return ks
		}
		if err != nil {
			t.Fatal(err)
		}
		ks = append(ks, o.Key)
	}
}

func TestTheListingGivesEachPartsSize(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	ctx := t.Context()
	want := map[string]int64{}
	for _, s := range []string{"one", "a second part", "x"} {
		data := []byte(s)
		if err := publish.PutSecurityPart(ctx, b, shaOf(data), data); err != nil {
			t.Fatal(err)
		}
		want[publish.SecurityPartKey(shaOf(data))] = int64(len(data))
	}
	got, err := publish.ListSecurityParts(ctx, b)
	if err != nil || !maps.Equal(got, want) {
		t.Fatalf("%v %v, want %v", got, err, want)
	}
	// none: an empty map, not an error
	empty := memblob.OpenBucket(nil)
	defer empty.Close()
	if got, err := publish.ListSecurityParts(ctx, empty); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestOnlySecurityPartsAreListedAndDeleted(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	ctx := t.Context()
	sha := strings.Repeat("c", 64)
	part := publish.SecurityPartKey(sha)
	others := []string{"v1/security/parts/x.txt", publish.SecurityLatestKey, publish.NucleiArchiveKey(sha), publish.LatestKey,
		"v1/security/parts/" + strings.Repeat("C", 64) + ".jsonl.gz", "v1/security/parts/sub/" + sha + ".jsonl.gz",
		"v1/security/parts/" + sha[:63] + ".jsonl.gz", "v1/security/parts/" + sha + ".jsonl.gz/", "/v1/security/parts/" + sha + ".jsonl.gz",
		"v1/security/parts/../latest.json"}
	for _, k := range append([]string{part}, others...) {
		if err := b.WriteAll(ctx, k, []byte("x"), nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := publish.ListSecurityParts(ctx, b)
	if err != nil || !maps.Equal(got, map[string]int64{part: 1}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, k := range others {
		if err := publish.DeleteSecurityPart(ctx, b, k); err == nil {
			t.Errorf("%q was accepted", k)
		}
	}
	for _, k := range others {
		if ok, _ := b.Exists(ctx, k); !ok {
			t.Errorf("%q is gone", k)
		}
	}
	if err := publish.DeleteSecurityPart(ctx, b, part); err != nil {
		t.Fatal(err)
	}
	if err := publish.DeleteSecurityPart(ctx, b, part); err != nil {
		t.Errorf("deleting what is gone: %v", err)
	}
	if ok, _ := b.Exists(ctx, part); ok {
		t.Error("the part is still there")
	}
}

func TestASecurityPointerIsReadStrictly(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	ctx := t.Context()
	if _, raw, ok, err := publish.ReadSecurityPointer(ctx, b); ok || err != nil || raw != "" {
		t.Fatalf("no pointer: %q %v %v", raw, ok, err)
	}
	good := securityPointer(t, []byte("part"))
	for name, s := range map[string]string{
		"a v3 format":      strings.Replace(good, secset.Format, "pulsarcatalog-security/v3", 1),
		"an unknown field": strings.Replace(good, `{"format":`, `{"extra":1,"format":`, 1),
		"over the cap":     good + strings.Repeat(" ", secset.MaxPointer),
		"white space":      good + "\n",
		"not JSON":         "<html>",
	} {
		if err := b.WriteAll(ctx, publish.SecurityLatestKey, []byte(s), nil); err != nil {
			t.Fatal(err)
		}
		_, _, ok, err := publish.ReadSecurityPointer(ctx, b)
		if err == nil || ok {
			t.Errorf("%s: %v %v", name, ok, err)
			continue
		}
		for _, place := range []string{"s3.example", "bucket", "mem://"} {
			if strings.Contains(err.Error(), place) {
				t.Errorf("%s: the error names %q: %v", name, place, err)
			}
		}
	}
	if err := b.WriteAll(ctx, publish.SecurityLatestKey, []byte(good), nil); err != nil {
		t.Fatal(err)
	}
	p, raw, ok, err := publish.ReadSecurityPointer(ctx, b)
	if err != nil || !ok || raw != good || p.Format != secset.Format || len(p.Parts) != 1 {
		t.Fatalf("%+v %q %v %v", p, raw, ok, err)
	}
}

func TestThePointerIsWrittenAsMade(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	ctx := t.Context()
	raw := securityPointer(t, []byte("part"))
	if err := publish.WriteSecurityPointer(ctx, b, raw); err != nil {
		t.Fatal(err)
	}
	if _, got, ok, err := publish.ReadSecurityPointer(ctx, b); err != nil || !ok || got != raw {
		t.Fatalf("%q %v %v", got, ok, err)
	}
	other := memblob.OpenBucket(nil)
	defer other.Close()
	for _, bad := range []string{raw + "\n", strings.Replace(raw, secset.Format, "pulsarcatalog-security/v3", 1), "{}", ""} {
		if err := publish.WriteSecurityPointer(ctx, other, bad); err == nil {
			t.Errorf("%q written", bad)
		}
	}
	if ok, _ := other.Exists(ctx, publish.SecurityLatestKey); ok {
		t.Error("a refused pointer was written")
	}
}

func TestTheTimeFormatsAreOne(t *testing.T) {
	if secset.TimeFormat != publish.TimeFormat {
		t.Fatalf("%q %q", secset.TimeFormat, publish.TimeFormat)
	}
}

// What ReadSecurityPointer says of an object that does not parse is bounded and on one line: the
// object is the target's, of any content up to the cap, and the error is stored and logged.
func TestAnUnreadablePointersErrorIsShort(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	ctx := t.Context()
	for name, s := range map[string]string{
		"large":                  `{"format":"` + strings.Repeat("é", 330_000) + `"}`,
		"an unknown large field": `{"` + strings.Repeat("y", 600_000) + `":1}`,
		"control characters":     "{\"format\":\"a\nb\x1b[31mred\r\"}",
	} {
		if err := b.WriteAll(ctx, publish.SecurityLatestKey, []byte(s), nil); err != nil {
			t.Fatal(err)
		}
		_, _, ok, err := publish.ReadSecurityPointer(ctx, b)
		if err == nil || ok {
			t.Fatalf("%s: %v %v", name, ok, err)
		}
		text := err.Error()
		if len(text) > 300 || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) ||
			!strings.HasPrefix(text, "publish: "+publish.SecurityLatestKey+" is not a pointer of "+secset.Format+": ") {
			t.Errorf("%s: %d bytes: %q", name, len(text), text)
		}
	}
}

func TestAV1PointerIsReadAsNone(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	ctx := t.Context()
	v1 := `{"format":"pulsarcatalog-security/v1","made_at":"2026-12-15T09:11:00.000Z","feeds":{"cvelist":{"version":"a","imported_at":"2026-12-15T09:00:00.000Z"},"nvd":{"version":"b","imported_at":"2026-12-15T09:01:00.000Z"},"kev":{"version":"c","imported_at":"2026-12-15T09:02:00.000Z"},"epss":{"version":"d","imported_at":"2026-12-15T09:03:00.000Z"},"exploitdb":{"version":"e","imported_at":"2026-12-15T09:04:00.000Z"},"metasploit":{"version":"f","imported_at":"2026-12-15T09:05:00.000Z"},"pocgithub":{"version":"g","imported_at":"2026-12-15T09:06:00.000Z"}},"names_built_at":"2026-12-15T09:10:00.000Z","parts":[{"name":"cves-2024","sha256":"%s","bytes":10,"rows":1}]}`
	v1 = fmt.Sprintf(v1, strings.Repeat("a", 64))
	if err := b.WriteAll(ctx, publish.SecurityLatestKey, []byte(v1), nil); err != nil {
		t.Fatal(err)
	}
	if _, raw, ok, err := publish.ReadSecurityPointer(ctx, b); ok || err != nil || raw != "" {
		t.Fatalf("a v1 pointer: %q %v %v", raw, ok, err)
	}
	if err := b.WriteAll(ctx, publish.SecurityLatestKey, []byte(`{"format":"pulsarcatalog-security/v3"}`), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := publish.ReadSecurityPointer(ctx, b); ok || err == nil {
		t.Fatalf("a v3 pointer: %v %v", ok, err)
	}
}
