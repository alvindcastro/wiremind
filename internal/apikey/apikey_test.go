package apikey

import (
	"reflect"
	"testing"
)

func TestNewKeysAreUniqueAndRecognized(t *testing.T) {
	id, key := New()
	otherID, other := New()
	if key == other || id == otherID {
		t.Fatal("two keys must differ")
	}
	if got, ok := ID(key); !ok || got != id {
		t.Errorf("expected ID %s from the key, got %q", id, got)
	}
	for _, bad := range []string{"", "wm_", id, "wm_" + id, key + "0", key[:len(key)-1], " " + key, "Bearer " + key} {
		if _, ok := ID(bad); ok {
			t.Errorf("%q must not count as a key", bad)
		}
	}
	if !InText("limit=5&key=" + key) {
		t.Error("expected to find the key inside a query string")
	}
}

func TestParsePermissions(t *testing.T) {
	got, err := ParsePermissions("write, read,read")
	if err != nil || !reflect.DeepEqual(got, []Permission{Write, Read}) {
		t.Errorf("got %v, err %v", got, err)
	}
	for _, bad := range []string{"", ",", "read,everything", "READ"} {
		if got, err := ParsePermissions(bad); err == nil {
			t.Errorf("%q: expected an error, got %v", bad, got)
		}
	}
}
