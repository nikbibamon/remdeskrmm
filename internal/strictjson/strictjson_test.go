package strictjson

import (
	"strings"
	"testing"
)

func TestDecodeRejectsAmbiguousJSON(t *testing.T) {
	var dst struct {
		Name string `json:"name"`
	}
	if err := Decode([]byte(`{"name":"ok"}`), &dst); err != nil || dst.Name != "ok" {
		t.Fatalf("valid decode: name=%q err=%v", dst.Name, err)
	}
	cases := map[string]string{
		`{"name":"a","name":"b"}`:   "duplicate key",
		`{"name":"a","extra":1}`:    "unknown field",
		`{"name":"a"} {"name":"b"}`: "trailing JSON value",
		`{"name":}`:                 "invalid character",
	}
	for raw, want := range cases {
		err := Decode([]byte(raw), &dst)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Decode(%s) err=%v, want %q", raw, err, want)
		}
	}
}
