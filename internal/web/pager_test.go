package web

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sentkat/sentkat/internal/osv"
)

func TestPaginate(t *testing.T) {
	cases := []struct {
		raw         string
		total       int
		page, pages int
		from, to    int
		nums        string
	}{
		{"", 0, 1, 1, 0, 0, "[1]"},
		{"", 182, 1, 10, 0, 20, "[1 2 3 0 10]"},
		{"5", 182, 5, 10, 80, 100, "[1 0 3 4 5 6 7 0 10]"},
		{"10", 182, 10, 10, 180, 182, "[1 0 8 9 10]"},
		{"99", 182, 10, 10, 180, 182, "[1 0 8 9 10]"}, // 범위 밖은 마지막 쪽
		{"abc", 40, 1, 2, 0, 20, "[1 2]"},             // 잘못된 값은 첫 쪽
		{"-3", 40, 1, 2, 0, 20, "[1 2]"},
	}
	for _, c := range cases {
		p := paginate(c.raw, c.total, 20)
		if p.Page != c.page || p.Pages != c.pages || p.From != c.from || p.To != c.to || fmt.Sprint(p.Nums) != c.nums {
			t.Errorf("paginate(%q, %d) = %+v", c.raw, c.total, p)
		}
	}
	if pageQuery("3") != "?page=3" || pageQuery("1") != "" || pageQuery("x") != "" {
		t.Error("pageQuery")
	}
}

func TestPickRefs(t *testing.T) {
	got := pickRefs([]osv.Ref{
		{Type: "WEB", URL: "https://www.example.com/x"},
		{Type: "ADVISORY", URL: "https://github.com/advisories/GHSA-1"},
		{Type: "WEB", URL: "javascript:alert(1)"},
		{Type: "FIX", URL: "https://github.com/o/r/commit/1"}, // 같은 사이트는 하나만
		{Type: "REPORT", URL: "https://nvd.nist.gov/vuln/detail/CVE-1"},
	})
	if fmt.Sprint(got) != "[{https://github.com/advisories/GHSA-1 github.com} {https://nvd.nist.gov/vuln/detail/CVE-1 nvd.nist.gov} {https://www.example.com/x example.com}]" {
		t.Fatalf("pickRefs: %v", got)
	}
}

func TestMarkdown(t *testing.T) {
	got := string(markdown("### Impact\n\nSee [advisory](https://github.com/a) and [x](javascript:alert(1)).\n\n<script>alert(1)</script>\n\n![logo](https://evil.example/t.png) `code`"))
	for _, want := range []string{"<h3>Impact</h3>", `<a href="https://github.com/a">advisory</a>`, `<a href="https://evil.example/t.png">logo</a>`, "<code>code</code>"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q 없음:\n%s", want, got)
		}
	}
	for _, bad := range []string{"<script", "javascript:", "<img"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q 가 남음:\n%s", bad, got)
		}
	}
}
