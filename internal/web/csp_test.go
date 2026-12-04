package web

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// 로그인 화면의 시간대 스크립트에 이번 요청의 nonce 가 달려야 한다(아니면 CSP 에 막힘).
func TestCSP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{BaseURL: "https://sentkat.example"}
	s.loadTemplates()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "/ko/login", nil)
	c.Set("lang", "ko")
	s.render(c, 200, "login.html", gin.H{})
	m := regexp.MustCompile(`'nonce-([A-Za-z0-9+/=]+)'`).FindStringSubmatch(w.Header().Get("Content-Security-Policy"))
	if m == nil {
		t.Fatalf("CSP %q", w.Header().Get("Content-Security-Policy"))
	}
	tags := regexp.MustCompile(`<script\b[^>]*>`).FindAllString(w.Body.String(), -1)
	if len(tags) == 0 {
		t.Fatal("로그인 화면에 스크립트가 없음(시간대)")
	}
	for _, tag := range tags {
		if !strings.Contains(tag, `nonce="`+m[1]+`"`) {
			t.Errorf("nonce 없는 스크립트 %s", tag)
		}
	}
}
