// Package token 은 업로드 토큰과 일회용 링크 토큰을 만든다.
// 원문은 발급할 때 한 번만 보여 주고, DB 에는 sha256 해시만 저장한다.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"strings"
)

// UploadPrefix 는 업로드 토큰 앞머리. 로그나 코드에 섞여 있어도 알아보기 쉽게 붙인다.
const UploadPrefix = "skat_"

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// New 는 prefix 뒤에 160비트 난수를 붙인 토큰 원문과 그 해시를 만든다.
func New(prefix string) (raw string, hash []byte) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand 는 실패하지 않는다(Go 1.24 부터 실패 시 프로그램을 멈춤)
	}
	raw = prefix + strings.ToLower(enc.EncodeToString(b))
	return raw, Hash(raw)
}

// Hash 는 토큰 원문의 sha256. DB 조회는 이 값으로 한다.
func Hash(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}

// Last4 는 화면에 보여 줄 끝 4자리.
func Last4(raw string) string {
	if len(raw) < 4 {
		return raw
	}
	return raw[len(raw)-4:]
}
