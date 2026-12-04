package web

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/gin-gonic/gin"
)

// securePage 는 HTML 화면에 보안 헤더를 붙이고 이 요청에서만 쓰는 스크립트 nonce 를 돌려준다.
// 화면의 <script> 는 모두 nonce="{{.Nonce}}" 를 달아야 실행된다. 그 밖의 스크립트(끼워 넣은 것, 외부 파일, onclick 같은 속성)는
// 브라우저가 실행하지 않는다. 스타일은 화면 곳곳의 style 속성 때문에 인라인을 허용한다.
func securePage(c *gin.Context) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	nonce := hex.EncodeToString(b)
	c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-"+nonce+"'; style-src 'self' 'unsafe-inline'; "+
		"img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	c.Header("X-Frame-Options", "DENY")
	c.Header("Referrer-Policy", "same-origin")
	return nonce
}
