package token

import (
	"bytes"
	"strings"
	"testing"
)

func TestNew(t *testing.T) {
	raw, hash := New(UploadPrefix)
	if !strings.HasPrefix(raw, "skat_") || len(raw) != len("skat_")+32 {
		t.Fatalf("형식이 다름: %q", raw)
	}
	if !bytes.Equal(hash, Hash(raw)) {
		t.Fatal("해시가 원문과 맞지 않음")
	}
	raw2, _ := New(UploadPrefix)
	if raw == raw2 {
		t.Fatal("두 번 만든 토큰이 같음")
	}
	if Last4(raw) != raw[len(raw)-4:] {
		t.Fatal("끝 4자리가 다름")
	}
}
