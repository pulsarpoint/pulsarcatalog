package secret_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
)

const hexKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func key(t *testing.T, h string) *secret.Key {
	t.Helper()
	k, err := secret.ParseKey(h)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestASealedValueOpensWithItsKeyAndPurpose(t *testing.T) {
	k := key(t, hexKey)
	sealed, err := k.Seal("access_key", "AKIA-plain-value")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("AKIA-plain-value")) {
		t.Fatal("the sealed value holds the plain value")
	}
	got, err := k.Open("access_key", sealed)
	if err != nil || got != "AKIA-plain-value" {
		t.Fatalf("%q %v", got, err)
	}
	// a random nonce per value: the same value seals to other bytes
	again, err := k.Seal("access_key", "AKIA-plain-value")
	if err != nil || bytes.Equal(again, sealed) {
		t.Fatalf("sealed twice to the same bytes (%v)", err)
	}
	// sealed for another purpose (another column) it does not open
	if _, err := k.Open("secret_key", sealed); !errors.Is(err, secret.ErrUnreadable) {
		t.Fatalf("opened for another purpose: %v", err)
	}
}

func TestAValueOfAnotherKeyIsUnreadable(t *testing.T) {
	sealed, err := key(t, hexKey).Seal("secret_key", "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	other := key(t, strings.Repeat("ab", 32))
	if _, err := other.Open("secret_key", sealed); !errors.Is(err, secret.ErrUnreadable) {
		t.Fatalf("%v", err)
	}
	for _, bad := range [][]byte{nil, {1, 2, 3}, bytes.Repeat([]byte{7}, 40)} {
		if _, err := key(t, hexKey).Open("secret_key", bad); !errors.Is(err, secret.ErrUnreadable) {
			t.Fatalf("%v opened: %v", bad, err)
		}
	}
}

func TestAKeyIs32BytesOfHexAndIsNeverRepeated(t *testing.T) {
	for _, bad := range []string{"", "00", hexKey[:62], hexKey + "00", strings.Repeat("zz", 32), " " + hexKey[1:]} {
		_, err := secret.ParseKey(bad)
		if err == nil {
			t.Fatalf("%q accepted", bad)
		}
		if bad != "" && strings.Contains(err.Error(), bad) {
			t.Fatalf("the error repeats the value: %v", err)
		}
	}
	if k := key(t, strings.ToUpper(hexKey)); k == nil {
		t.Fatal("upper case refused")
	}
}
