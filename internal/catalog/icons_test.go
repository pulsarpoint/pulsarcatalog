package catalog_test

import (
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// withIcons is a Wappalyzer batch of version v with one technology per icon (named after the
// file, without its extension), each naming its icon, and the icons' bytes: name → content.
func withIcons(v string, icons map[string]string) source.Batch {
	b := batch(v)
	names := make([]string, 0, len(icons))
	for n := range icons {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		tech := strings.TrimSuffix(strings.TrimSuffix(n, ".svg"), ".png")
		b.Records = append(b.Records, source.Record{Kind: "technology", Key: tech,
			Document: json.RawMessage(`{"cats":[1],"icon":"` + n + `","headers":{"Server":"` + strings.ToLower(tech) + `"}}`)})
		b.Icons = append(b.Icons, source.Icon{Kind: source.IconProduct, Name: n, Data: []byte(icons[n])})
	}
	return b
}

// svgOf is an SVG file whose content is body.
func svgOf(body string) string { return `<svg xmlns="http://www.w3.org/2000/svg">` + body + `</svg>` }

// An import that changes a name's content while the newest version still lists the old one
// keeps the old blob: a push of that version still finds it. The next version replaces the
// list kept beside the file, and the old blob, which nothing names, is removed.
func TestAChangedIconKeepsTheOldBlobUntilANewerVersionIsMade(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	old, changed := svgOf("old"), svgOf("new")
	if _, _, v, err := svc.Import(t.Context(), withIcons("a", map[string]string{"Foo.svg": old, "Bar.svg": svgOf("bar")}), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	if n := e.count(`SELECT count(*) FROM published_icons WHERE version = 1`); n != 2 {
		t.Fatalf("version 1 lists %d icons", n)
	}
	e.storeImport(withIcons("b", map[string]string{"Foo.svg": changed, "Bar.svg": svgOf("bar")}))
	if n := e.count(`SELECT count(*) FROM icon_blobs WHERE sha256 = $1`, sum([]byte(old))); n != 1 {
		t.Fatal("the blob the newest version lists was removed by the import")
	}
	if v, err := svc.Make(t.Context()); err != nil || v != 2 {
		t.Fatalf("made %d: %v", v, err)
	}
	if n := e.count(`SELECT count(*) FROM published_icons WHERE version = 2 AND name = 'Foo.svg' AND sha256 = $1`, sum([]byte(changed))); n != 1 {
		t.Fatal("version 2's list is not kept")
	}
	if n := e.count(`SELECT count(*) FROM published_icons WHERE version <> 2`); n != 0 {
		t.Fatalf("%d rows of an older list are kept", n)
	}
	if n := e.count(`SELECT count(*) FROM icon_blobs WHERE sha256 = $1`, sum([]byte(old))); n != 0 {
		t.Fatal("the blob nothing names is kept after the newer version")
	}
	if n := e.count(`SELECT count(*) FROM icon_blobs`); n != 2 {
		t.Fatalf("%d blobs", n)
	}
	// the version's file lists the same icons as the table
	s := decode(t, e.kept().File)
	if len(s.Icons) != 2 || s.Icons[1].Name != "Foo.svg" || s.Icons[1].SHA256 != sum([]byte(changed)) || s.Icons[1].Bytes != int64(len(changed)) {
		t.Fatalf("%+v", s.Icons)
	}
}

var pngData = "\x89PNG\r\n\x1a\n" + "a png"

// iconKey is the object of content.
func iconKey(content string) string {
	ct := "image/svg+xml"
	if strings.HasPrefix(content, "\x89PNG") {
		ct = "image/png"
	}
	return publish.IconKey(sum([]byte(content)), ct)
}

// iconsHeld is how many icon objects target name holds as its pushes recorded them.
func (e *env) iconsHeld(name string) int {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM publish_target_icons i JOIN publish_targets t ON t.id = i.target_id WHERE t.name = $1`, name)
}

// A push uploads the icon objects the target does not hold yet (one per content), then the
// version's file, then latest.json; the next version's push uploads only what is new.
func TestAPushUploadsOnlyTheIconsTheTargetLacksBeforeTheVersionAndThePointer(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "")
	a := svgOf("a")
	if _, _, v, err := svc.Import(t.Context(), withIcons("a", map[string]string{"A.svg": a, "B.png": pngData, "C.svg": a}), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	if res, err := svc.PushAll(t.Context(), true, "test"); err != nil || outcomes(res) != "r2=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	w := e.hook("r2").written()
	if len(w) != 4 || !slices.Contains(w[:2], iconKey(a)) || !slices.Contains(w[:2], iconKey(pngData)) ||
		w[2] != publish.VersionKey(1) || w[3] != publish.LatestKey {
		t.Fatalf("written %v", w)
	}
	for _, c := range []string{a, pngData} {
		got, err := e.bucket("r2").ReadAll(t.Context(), iconKey(c))
		if err != nil || string(got) != c {
			t.Fatalf("%s: %q %v", iconKey(c), got, err)
		}
		attrs, err := e.bucket("r2").Attributes(t.Context(), iconKey(c))
		if err != nil || !strings.HasPrefix(attrs.ContentType, map[bool]string{true: "image/png", false: "image/svg+xml"}[c == pngData]) {
			t.Fatalf("%s: %+v %v", iconKey(c), attrs, err)
		}
	}
	if n := e.iconsHeld("r2"); n != 2 {
		t.Fatalf("%d icons recorded", n)
	}
	// version 2 changes one icon: only its object is new
	e.hook("r2").set(nil, nil)
	e.hook("r2").wrote = nil
	b := pngData + " 2"
	if _, _, v, err := svc.Import(t.Context(), withIcons("b", map[string]string{"A.svg": a, "B.png": b, "C.svg": a}), nil, "test"); err != nil || v != 2 {
		t.Fatalf("made %d: %v", v, err)
	}
	if res, err := svc.PushAll(t.Context(), true, "test"); err != nil || outcomes(res) != "r2=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	if w := e.hook("r2").written(); strings.Join(w, " ") != iconKey(b)+" "+publish.VersionKey(2)+" "+publish.LatestKey {
		t.Fatalf("written %v", w)
	}
}

// A push that stops while it uploads icons leaves the old pointer and records what it
// uploaded; the next push uploads only the rest, then the version and the pointer.
func TestAPushThatStopsWhileUploadingIconsResumesWhereItWas(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "")
	if _, _, _, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil {
		t.Fatal(err)
	}
	if res, err := svc.PushAll(t.Context(), true, "test"); err != nil || outcomes(res) != "r2=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	icons := map[string]string{"A.svg": svgOf("a"), "B.svg": svgOf("b"), "C.svg": svgOf("c")}
	if _, _, v, err := svc.Import(t.Context(), withIcons("b", icons), nil, "test"); err != nil || v != 2 {
		t.Fatalf("made %d: %v", v, err)
	}
	e.hook("r2").wrote = nil
	n := 0
	e.hook("r2").set(func(key string) error {
		if strings.HasPrefix(key, "v1/icons/") {
			if n++; n == 2 {
				return errors.New("the connection dropped")
			}
		}
		return nil
	}, nil)
	res, err := svc.PushAll(t.Context(), true, "test")
	if err != nil || outcomes(res) != "r2=failed" {
		t.Fatalf("%+v %v", res, err)
	}
	first := e.hook("r2").written()
	if len(first) != 1 || !strings.HasPrefix(first[0], "v1/icons/") {
		t.Fatalf("written %v", first)
	}
	if p := pointer(t, e.bucket("r2"), ""); p.Version != 1 {
		t.Fatalf("latest.json names %d", p.Version)
	}
	if v, last := e.pushed("r2"); v != 1 || !strings.Contains(last, "v1/icons/") || strings.Contains(last, "s3.example") ||
		strings.Contains(last, "secret-") || strings.Contains(last, "access-") {
		t.Fatalf("r2: %d %q", v, last)
	}
	if n := e.iconsHeld("r2"); n != 1 {
		t.Fatalf("%d icons recorded", n)
	}
	e.hook("r2").set(nil, nil)
	e.hook("r2").wrote = nil
	if res, err := svc.PushAll(t.Context(), true, "test"); err != nil || outcomes(res) != "r2=pushed" || res[0].Version != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	second := e.hook("r2").written()
	if len(second) != 4 || slices.Contains(second, first[0]) || second[2] != publish.VersionKey(2) || second[3] != publish.LatestKey {
		t.Fatalf("written %v (the first push wrote %v)", second, first)
	}
	for _, c := range icons {
		if ok, _ := e.bucket("r2").Exists(t.Context(), iconKey(c)); !ok {
			t.Fatalf("%s is missing", iconKey(c))
		}
	}
}

// A second target and a target added later get every icon.
func TestASecondTargetAndOneAddedLaterGetEveryIcon(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "")
	e.add(svc, "rustfs", "")
	icons := map[string]string{"A.svg": svgOf("a"), "B.png": pngData}
	if _, _, _, err := svc.Import(t.Context(), withIcons("a", icons), nil, "test"); err != nil {
		t.Fatal(err)
	}
	if res, err := svc.PushAll(t.Context(), true, "test"); err != nil || outcomes(res) != "r2=pushed rustfs=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	e.add(svc, "later", "")
	if res, err := svc.PushAll(t.Context(), true, "test"); err != nil || outcomes(res) != "later=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	want := []string{iconKey(icons["A.svg"]), iconKey(pngData), "v1/latest.json", "v1/versions/1.json.gz"}
	slices.Sort(want)
	for _, name := range []string{"r2", "rustfs", "later"} {
		if ks := keys(t, e.bucket(name)); !slices.Equal(ks, want) {
			t.Fatalf("%s holds %v", name, ks)
		}
		if n := e.iconsHeld(name); n != 2 {
			t.Fatalf("%s: %d icons recorded", name, n)
		}
	}
}

// A target moved to another bucket or prefix holds nothing there: it gets every icon again,
// before its pointer moves.
func TestATargetMovedToAnotherPlaceGetsEveryIconAgain(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	icons := map[string]string{"A.svg": svgOf("a"), "B.png": pngData}
	if _, _, _, err := svc.Import(t.Context(), withIcons("a", icons), nil, "test"); err != nil {
		t.Fatal(err)
	}
	if res, err := svc.PushAll(t.Context(), true, "test"); err != nil || outcomes(res) != "r2=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	for _, place := range []struct{ bucket, prefix string }{{"two", ""}, {"two", "cat"}} {
		in := catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Region: "auto", Bucket: place.bucket, Prefix: place.prefix}
		if err := svc.EditTarget(t.Context(), id, in, "owner"); err != nil {
			t.Fatal(err)
		}
		if n := e.iconsHeld("r2"); n != 0 {
			t.Fatalf("moved to %+v: %d icons still recorded", place, n)
		}
		e.hook(place.bucket).wrote = nil
		if res, err := svc.PushAll(t.Context(), true, "test"); err != nil || outcomes(res) != "r2=pushed" {
			t.Fatalf("%+v %v", res, err)
		}
		pre := ""
		if place.prefix != "" {
			pre = place.prefix + "/"
		}
		w := e.hook(place.bucket).written()
		if len(w) != 4 || !slices.Contains(w[:2], pre+iconKey(icons["A.svg"])) || !slices.Contains(w[:2], pre+iconKey(pngData)) ||
			w[3] != pre+publish.LatestKey {
			t.Fatalf("moved to %+v: written %v", place, w)
		}
	}
	// an edit that keeps the place keeps the record
	in := catalog.TargetInput{Name: "renamed", Endpoint: "https://s3.example", Region: "auto", Bucket: "two", Prefix: "cat"}
	if err := svc.EditTarget(t.Context(), id, in, "owner"); err != nil {
		t.Fatal(err)
	}
	if n := e.iconsHeld("renamed"); n != 2 {
		t.Fatalf("a rename cleared the record: %d", n)
	}
}

// "Publish" lists the target's icons and uploads what is missing, also when the pointer
// already names the newest version; a background push trusts the record.
func TestPushNowRepairsADeletedIconOnATargetThatIsUpToDate(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	icons := map[string]string{"A.svg": svgOf("a"), "B.png": pngData}
	if _, _, _, err := svc.Import(t.Context(), withIcons("a", icons), nil, "test"); err != nil {
		t.Fatal(err)
	}
	if r := svc.Push(t.Context(), id, "test"); r.Outcome != catalog.Pushed {
		t.Fatalf("%+v", r)
	}
	if err := e.bucket("r2").Delete(t.Context(), iconKey(pngData)); err != nil {
		t.Fatal(err)
	}
	e.hook("r2").wrote = nil
	if r := svc.Push(t.Context(), id, "test"); r.Outcome != catalog.UpToDate {
		t.Fatalf("%+v", r)
	}
	if r := svc.PushNow(t.Context(), id, "test"); r.Outcome != catalog.Pushed || r.Version != 1 {
		t.Fatalf("%+v", r)
	}
	if w := e.hook("r2").written(); strings.Join(w, " ") != iconKey(pngData) {
		t.Fatalf("written %v", w)
	}
	if got, err := e.bucket("r2").ReadAll(t.Context(), iconKey(pngData)); err != nil || string(got) != pngData {
		t.Fatalf("%q %v", got, err)
	}
	e.hook("r2").wrote = nil
	if r := svc.PushNow(t.Context(), id, "test"); r.Outcome != catalog.UpToDate {
		t.Fatalf("%+v", r)
	}
	if w := e.hook("r2").written(); len(w) != 0 {
		t.Fatalf("written %v", w)
	}
}

// A push of a version that is replaced while it uploads icons, one of which only it listed and
// is removed meanwhile, goes on to the newer version and ends pushed.
func TestAPushWhoseVersionIsReplacedWhileItUploadsIconsGoesOnToTheNewer(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	x, y, z := svgOf("x"), svgOf("y"), svgOf("z")
	// the objects are uploaded in the order of their sha256: the change replaces the second one
	firstName, secondName := "A.svg", "B.svg"
	first, second := x, y
	if sum([]byte(y)) < sum([]byte(x)) {
		first, second = y, x
	}
	if _, _, v, err := svc.Import(t.Context(), withIcons("a", map[string]string{firstName: first, secondName: second}), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	var once bool
	e.hook("r2").set(func(key string) error {
		if key == iconKey(first) && !once {
			once = true
			e.storeImport(withIcons("b", map[string]string{firstName: first, secondName: z}))
			if v, err := svc.Make(t.Context()); err != nil || v != 2 {
				t.Errorf("made %d: %v", v, err)
			}
			if n := e.count(`SELECT count(*) FROM icon_blobs WHERE sha256 = $1`, sum([]byte(second))); n != 0 {
				t.Error("the blob only version 1 listed is still there")
			}
		}
		return nil
	}, nil)
	r := svc.Push(t.Context(), id, "test")
	if r.Outcome != catalog.Pushed || r.Version != 2 {
		t.Fatalf("%+v", r)
	}
	if p := pointer(t, e.bucket("r2"), ""); p.Version != 2 {
		t.Fatalf("latest.json names %d", p.Version)
	}
	for _, c := range []string{first, z} {
		if ok, _ := e.bucket("r2").Exists(t.Context(), iconKey(c)); !ok {
			t.Fatalf("%s is missing", iconKey(c))
		}
	}
	if v, last := e.pushed("r2"); v != 2 || last != "" {
		t.Fatalf("%d %q", v, last)
	}
}

// An icon of 1,419,324 bytes (the largest measured) and a larger one go through whole, from
// the import to the target.
func TestALargeIconGoesThroughWholeEndToEnd(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "")
	measured := svgOf(strings.Repeat("m", 1_419_324-len(svgOf(""))))
	larger := "\x89PNG\r\n\x1a\n" + strings.Repeat("\x00\xff", 2<<20)
	if len(measured) != 1_419_324 {
		t.Fatal(len(measured))
	}
	if _, _, _, err := svc.Import(t.Context(), withIcons("a", map[string]string{"CopilotLive.svg": measured, "Larger.png": larger}), nil, "test"); err != nil {
		t.Fatal(err)
	}
	if res, err := svc.PushAll(t.Context(), true, "test"); err != nil || outcomes(res) != "r2=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	for _, c := range []string{measured, larger} {
		got, err := e.bucket("r2").ReadAll(t.Context(), iconKey(c))
		if err != nil || string(got) != c {
			t.Fatalf("%s: %d bytes of %d (%v)", iconKey(c), len(got), len(c), err)
		}
	}
	s := decode(t, e.kept().File)
	if len(s.Icons) != 2 || s.Icons[0].Bytes != 1_419_324 || s.Icons[1].Bytes != int64(len(larger)) {
		t.Fatalf("%+v", s.Icons)
	}
}

// A target moved while its icons are uploaded records nothing at the old place: the push starts
// again where the target is now and uploads every icon there before the pointer.
func TestATargetMovedWhileItsIconsAreUploadedGetsThemAtItsNewPlace(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	icons := map[string]string{"A.svg": svgOf("a"), "B.png": pngData}
	if _, _, _, err := svc.Import(t.Context(), withIcons("a", icons), nil, "test"); err != nil {
		t.Fatal(err)
	}
	var once bool
	e.hook("r2").set(func(key string) error {
		if strings.HasPrefix(key, "v1/icons/") && !once {
			once = true
			if err := svc.EditTarget(t.Context(), id, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "r2-new"}, "owner"); err != nil {
				t.Error(err)
			}
		}
		return nil
	}, nil)
	if r := svc.Push(t.Context(), id, "test"); r.Outcome != catalog.Pushed || r.Version != 1 {
		t.Fatalf("%+v", r)
	}
	w := e.hook("r2-new").written()
	if len(w) != 4 || w[3] != publish.LatestKey {
		t.Fatalf("written at the new place %v", w)
	}
	if n := e.iconsHeld("r2"); n != 2 {
		t.Fatalf("%d icons recorded", n)
	}
	if ks := keys(t, e.bucket("r2")); slices.Contains(ks, publish.LatestKey) {
		t.Fatalf("the old place got a pointer: %v", ks)
	}
}

// A listing refused for its permission says the key may lack the list permission, and names
// neither the endpoint, the bucket nor a key.
func TestAListingRefusedSaysTheKeyMayLackTheListPermission(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	if _, _, _, err := svc.Import(t.Context(), withIcons("a", map[string]string{"A.svg": svgOf("a")}), nil, "test"); err != nil {
		t.Fatal(err)
	}
	e.hook("r2").mu.Lock()
	e.hook("r2").list = func() error { return errDenied }
	e.hook("r2").mu.Unlock()
	r := svc.PushNow(t.Context(), id, "test")
	if r.Outcome != catalog.Failed || !strings.Contains(r.Err.Error(), "list permission") {
		t.Fatalf("%+v", r)
	}
	_, last := e.pushed("r2")
	for _, secret := range []string{"s3.example", "access-r2", "secret-r2", "r2/"} {
		if strings.Contains(last, secret) {
			t.Fatalf("%q in %q", secret, last)
		}
	}
	if !strings.Contains(last, "list permission") {
		t.Fatalf("%q", last)
	}
}

// A background push of a target whose bucket was emptied in place (no latest.json, while the
// record says it holds the icons) lists it and uploads the icons again before the pointer.
func TestABackgroundPushOfAnEmptiedTargetUploadsTheIconsAgain(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	icons := map[string]string{"A.svg": svgOf("a"), "B.png": pngData}
	if _, _, _, err := svc.Import(t.Context(), withIcons("a", icons), nil, "test"); err != nil {
		t.Fatal(err)
	}
	if r := svc.Push(t.Context(), id, "test"); r.Outcome != catalog.Pushed {
		t.Fatalf("%+v", r)
	}
	for _, missing := range []bool{true, false} { // the pointer gone, then only the version's file
		for _, k := range keys(t, e.bucket("r2")) {
			if missing || strings.HasPrefix(k, "v1/icons/") || k == publish.VersionKey(1) {
				if err := e.bucket("r2").Delete(t.Context(), k); err != nil {
					t.Fatal(err)
				}
			}
		}
		e.hook("r2").wrote = nil
		if r := svc.Push(t.Context(), id, "test"); r.Outcome != catalog.Pushed {
			t.Fatalf("%+v", r)
		}
		w := e.hook("r2").written()
		if !slices.Contains(w, iconKey(icons["A.svg"])) || !slices.Contains(w, iconKey(pngData)) {
			t.Fatalf("pointer gone %v: written %v", missing, w)
		}
		if ks := keys(t, e.bucket("r2")); len(ks) != 4 {
			t.Fatalf("holds %v", ks)
		}
	}
}
