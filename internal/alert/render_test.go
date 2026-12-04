package alert

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestListedGroupsByPackage(t *testing.T) {
	s := Section{Kind: "new", Items: []Item{
		{Eco: "Maven", Package: "log4j-core", Version: "2.14.1", ID: "CVE-2021-44228", Severity: "critical", KEV: true, Fix: "2.15.0"},
		{Eco: "Maven", Package: "log4j-core", Version: "2.14.1", ID: "CVE-2021-45046", Severity: "critical", Fix: "2.16.0"},
		{Eco: "Maven", Package: "report-lib", Version: "3.2.0", ID: "GHSA-a", Severity: "high", Fix: "3.2.1"},
		{Eco: "Maven", Package: "report-lib", Version: "3.2.0", ID: "GHSA-b", Severity: "high"},
	}}
	items, more := listed(s)
	if len(items) != 2 || more != 0 {
		t.Fatalf("패키지 2줄이어야 함: %+v", items)
	}
	l := items[0]
	if l.Fix != "2.16.0" || l.Count != 2 || !l.KEV || idText(ko, l) != "CVE-2021-44228 외 1건" {
		t.Fatalf("log4j 줄: %+v %q", l, idText(ko, l))
	}
	if r := items[1]; r.Fix != "3.2.1" || noFixText(ko, r) != " (1건은 수정 버전 없음)" {
		t.Fatalf("report-lib 줄: %+v", r)
	}

	// 첫 대조는 긴급만 이름을 적지만, 올릴 버전은 같은 패키지의 높음까지 고치는 버전
	items, _ = listed(Section{Kind: "first", Items: []Item{
		{Eco: "Maven", Package: "log4j-core", Version: "2.14.1", ID: "CVE-2021-44228", Severity: "critical", Fix: "2.15.0"},
		{Eco: "Maven", Package: "log4j-core", Version: "2.14.1", ID: "CVE-2021-45105", Severity: "high", Fix: "2.17.0"},
	}})
	if len(items) != 1 || items[0].Fix != "2.17.0" || items[0].Count != 1 {
		t.Fatalf("첫 대조 log4j 줄: %+v", items)
	}

	// 첫 대조는 긴급만 이름을 적고, 10개 패키지가 넘으면 '외 N개'
	var many []Item
	for i := 0; i < 13; i++ {
		many = append(many, Item{Eco: "npm", Package: fmt.Sprintf("p%02d", i), Version: "1.0.0", ID: "x", Severity: "critical"})
	}
	many = append(many, Item{Eco: "npm", Package: "h", Version: "1.0.0", Severity: "high"})
	items, more = listed(Section{Kind: "first", Items: many})
	if len(items) != MaxListed || more != 3 {
		t.Fatalf("%d줄, 외 %d", len(items), more)
	}
	v := buildView(ko, []Section{{Kind: "first", Alias: "p", CreatedAt: time.Now(), Items: many}}, time.UTC, "u")
	if !strings.Contains(renderText(v), "외 3개 패키지") {
		t.Fatal("'외 3개 패키지' 문구 없음")
	}
}
