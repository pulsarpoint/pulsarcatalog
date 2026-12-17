package store_test

import "testing"

// The list the three pushes go through holds every location, by name.
func TestTheListOfThePushesHoldsEveryLocation(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	for _, name := range []string{"b", "c", "a"} {
		if _, err := st.InsertPublishTarget(ctx, target(name, "https://s3.example", name, "")); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.PublishTargetRefs(ctx)
	if err != nil || len(got) != 3 || got[0].Name != "a" || got[1].Name != "b" || got[2].Name != "c" {
		t.Errorf("the list: %+v %v", got, err)
	}
}
