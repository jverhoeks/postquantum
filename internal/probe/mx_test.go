package probe

import (
	"context"
	"net"
	"reflect"
	"testing"
)

func TestExpandMX(t *testing.T) {
	old := LookupMX
	t.Cleanup(func() { LookupMX = old })
	answers := map[string][]*net.MX{
		"example.com": {{Host: "mx2.example.com.", Pref: 20}, {Host: "MX1.example.com.", Pref: 10}, {Host: "mx1.example.com.", Pref: 30}},
		"null.test":   {{Host: ".", Pref: 0}},
	}
	LookupMX = func(_ context.Context, name string) ([]*net.MX, error) {
		if r, ok := answers[name]; ok {
			return r, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}

	got, _, ok, err := ExpandMX(context.Background(), "mx://example.com")
	want := []string{"smtp://mx1.example.com:25", "smtp://mx2.example.com:25"}
	if !ok || err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v ok=%v err=%v", got, ok, err)
	}
	got, note, _, err := ExpandMX(context.Background(), "mx://nomx.test")
	if err != nil || !reflect.DeepEqual(got, []string{"smtp://nomx.test:25"}) || note == "" {
		t.Fatalf("implicit MX: %v %q %v", got, note, err)
	}
	got, note, _, err = ExpandMX(context.Background(), "mx://null.test")
	if err != nil || len(got) != 0 || note == "" {
		t.Fatalf("null MX: %v %q %v", got, note, err)
	}
	for _, bad := range []string{"mx://", "mx://-x.test", "mx://a.test:25", "mx://u@a.test"} {
		if _, _, _, err := ExpandMX(context.Background(), bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, _, ok, _ := ExpandMX(context.Background(), "smtp://example.com"); ok {
		t.Error("smtp:// treated as mx://")
	}
}
