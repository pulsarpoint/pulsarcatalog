package store_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var t0 = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)

func un(name, norm string, places []string, domains int, last time.Time, sample string) store.UnknownName {
	return store.UnknownName{Name: name, Normalized: norm, Places: places, Domains: domains, FirstSeen: t0.Add(-time.Hour), LastSeen: last, Sample: sample}
}

func TestAListReplacesOnlyItsClientsNames(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.ReplaceUnknownNames(ctx, "a", []store.UnknownName{un("Foo", "foo", []string{"server_header"}, 3, t0, "s"), un("Bar", "bar", []string{"generator"}, 1, t0, "s")}, t0); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceUnknownNames(ctx, "b", []store.UnknownName{un("Foo", "foo", []string{"powered_by"}, 2, t0, "s")}, t0); err != nil {
		t.Fatal(err)
	}
	// a sends again: Bar is gone, Baz is new; b's rows stay
	if err := st.ReplaceUnknownNames(ctx, "a", []store.UnknownName{un("Foo", "foo", []string{"server_header"}, 4, t0, "s2"), un("Baz", "baz", []string{"generator"}, 1, t0, "s")}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	rows, _, err := st.UnknownNames(ctx, store.UnknownFilter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, fmt.Sprintf("%s:%d:%v", r.Normalized, r.Domains, r.Clients))
	}
	want := []string{"foo:6:[a b]", "baz:1:[a]"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	// an empty list clears the client
	if err := st.ReplaceUnknownNames(ctx, "a", nil, t0); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.CountUnknownNames(ctx, store.UnknownFilter{}); n != 1 {
		t.Fatalf("after clearing a: %d names, want 1", n)
	}
	// a failing list changes nothing: the second entry repeats a normalized name
	err = st.ReplaceUnknownNames(ctx, "b", []store.UnknownName{un("X", "x", nil, 1, t0, ""), un("X", "x", nil, 1, t0, "")}, t0)
	if err == nil {
		t.Fatal("a repeated name was stored")
	}
	d, err := st.UnknownName(ctx, "foo")
	if err != nil || len(d.Clients) != 1 || d.Clients[0].Client != "b" {
		t.Fatalf("b's rows after a failed replace: %+v %v", d, err)
	}
}

func TestUnknownNamesListSearchFilterSortPage(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	var list []store.UnknownName
	for i := 0; i < 60; i++ {
		list = append(list, un(fmt.Sprintf("Item %02d", i), fmt.Sprintf("item %02d", i), []string{"generator"}, i+1, t0.Add(time.Duration(i)*time.Minute), "s"))
	}
	list = append(list, un("Zed Server", "zed server", []string{"server_header", "mail_greeting"}, 1, t0.Add(-time.Hour), "s"))
	list = append(list, un("a_b%", "a_b%", []string{"browser_page"}, 1, t0.Add(-2*time.Hour), "s"))
	if err := st.ReplaceUnknownNames(ctx, "a", list, t0); err != nil {
		t.Fatal(err)
	}
	rows, more, err := st.UnknownNames(ctx, store.UnknownFilter{}, 1)
	if err != nil || len(rows) != 50 || !more {
		t.Fatalf("page 1: %d rows more=%v %v", len(rows), more, err)
	}
	if rows[0].Normalized != "item 59" { // most domains first
		t.Errorf("default sort first: %s", rows[0].Normalized)
	}
	rows, more, _ = st.UnknownNames(ctx, store.UnknownFilter{}, 2)
	if len(rows) != 12 || more {
		t.Fatalf("page 2: %d rows more=%v", len(rows), more)
	}
	if n, _ := st.CountUnknownNames(ctx, store.UnknownFilter{}); n != 62 {
		t.Errorf("count %d", n)
	}
	// search is literal and case-insensitive
	rows, _, _ = st.UnknownNames(ctx, store.UnknownFilter{Search: "ZED"}, 1)
	if len(rows) != 1 || rows[0].Normalized != "zed server" || !slices.Equal(rows[0].Places, []string{"mail_greeting", "server_header"}) {
		t.Errorf("search ZED: %+v", rows)
	}
	rows, _, _ = st.UnknownNames(ctx, store.UnknownFilter{Search: "_b%"}, 1)
	if len(rows) != 1 || rows[0].Normalized != "a_b%" {
		t.Errorf("literal search: %+v", rows)
	}
	rows, _, _ = st.UnknownNames(ctx, store.UnknownFilter{Place: "mail_greeting"}, 1)
	if len(rows) != 1 || rows[0].Normalized != "zed server" {
		t.Errorf("place: %+v", rows)
	}
	if n, _ := st.CountUnknownNames(ctx, store.UnknownFilter{Place: "browser_page"}); n != 1 {
		t.Errorf("count with place: %d", n)
	}
	// sorts
	rows, _, _ = st.UnknownNames(ctx, store.UnknownFilter{Sort: "name"}, 1)
	if rows[0].Normalized != "a_b%" || rows[1].Normalized != "item 00" {
		t.Errorf("name sort: %s %s", rows[0].Normalized, rows[1].Normalized)
	}
	rows, _, _ = st.UnknownNames(ctx, store.UnknownFilter{Sort: "last_seen"}, 1)
	if rows[0].Normalized != "item 59" || rows[61-12].Normalized == "" {
		t.Errorf("last_seen sort: %s", rows[0].Normalized)
	}
	rows, _, _ = st.UnknownNames(ctx, store.UnknownFilter{Sort: "last_seen"}, 2)
	if rows[len(rows)-1].Normalized != "a_b%" {
		t.Errorf("oldest last: %s", rows[len(rows)-1].Normalized)
	}
	// bad filters
	for _, f := range []store.UnknownFilter{{Sort: "nope"}, {Place: "elsewhere"}} {
		if _, _, err := st.UnknownNames(ctx, f, 1); !errors.Is(err, store.ErrBadFilter) {
			t.Errorf("%+v: %v", f, err)
		}
	}
}

func TestTwoClientsOneRow(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	_ = st.ReplaceUnknownNames(ctx, "a", []store.UnknownName{un("FooBar", "foobar", []string{"server_header"}, 3, t0, "Server: FooBar/1")}, t0)
	_ = st.ReplaceUnknownNames(ctx, "b", []store.UnknownName{un("Foobar", "foobar", []string{"powered_by"}, 2, t0.Add(time.Hour), "X-Powered-By: Foobar")}, t0)
	rows, _, err := st.UnknownNames(ctx, store.UnknownFilter{}, 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%+v %v", rows, err)
	}
	r := rows[0]
	if r.Domains != 5 || !slices.Equal(r.Clients, []string{"a", "b"}) || !slices.Equal(r.Places, []string{"powered_by", "server_header"}) ||
		r.Name != "Foobar" || !r.LastSeen.Equal(t0.Add(time.Hour)) || !r.FirstSeen.Equal(t0.Add(-time.Hour)) {
		t.Errorf("row: %+v", r)
	}
	d, err := st.UnknownName(ctx, "foobar")
	if err != nil || len(d.Clients) != 2 || d.Clients[0].Client != "a" || d.Clients[0].Sample != "Server: FooBar/1" || d.Clients[1].Domains != 2 {
		t.Fatalf("detail: %+v %v", d, err)
	}
	if _, err := st.UnknownName(ctx, "nothing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}
