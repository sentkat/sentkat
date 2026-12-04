package osv

import (
	"reflect"
	"testing"
)

func TestGroupByAlias(t *testing.T) {
	gs := GroupByAlias([]GroupMember{
		{Key: "1", Package: "pypi:django@3.2", ID: "GHSA-aaaa", Aliases: []string{"CVE-2023-1", "PYSEC-2023-9"}},
		{Key: "2", Package: "pypi:django@3.2", ID: "PYSEC-2023-9", Aliases: []string{"CVE-2023-1"}},
		{Key: "3", Package: "pypi:django@3.2", ID: "PYSEC-2023-10"},                             // 다른 취약점
		{Key: "4", Package: "pypi:other@1.0", ID: "GHSA-bbbb", Aliases: []string{"CVE-2023-1"}}, // 같은 CVE 라도 패키지가 다르면 따로
		{Key: "5", Package: "pypi:django@3.2", ID: "GO-2023-1", Aliases: []string{"GHSA-aaaa"}}, // 별칭으로 이어짐
	})
	if len(gs) != 3 {
		t.Fatalf("묶음 %d개, 기대 3개: %+v", len(gs), gs)
	}
	if !reflect.DeepEqual(gs[0].Keys, []string{"1", "2", "5"}) || gs[0].IDs[0] != "CVE-2023-1" {
		t.Fatalf("첫 묶음이 다름: %+v", gs[0])
	}
	if gs[1].Keys[0] != "3" || gs[2].Keys[0] != "4" {
		t.Fatalf("나머지 묶음이 다름: %+v", gs)
	}
}

func TestLowestFixAbove(t *testing.T) {
	// log4j 처럼 갈래마다 수정 버전이 있을 때, 지금 버전보다 큰 것 중 가장 낮은 것
	fixes := []string{"2.12.2", "2.3.1", "2.15.0", "2.16.0"}
	if got := LowestFixAbove(Maven, "2.14.1", fixes); got != "2.15.0" {
		t.Fatalf("got %q", got)
	}
	if got := LowestFixAbove(Maven, "2.16.0", fixes); got != "" {
		t.Fatalf("이미 최신이면 빈 값: %q", got)
	}
	if got := LowestFixAbove(Go, "v0.1.0", []string{"0.2.0"}); got != "0.2.0" {
		t.Fatalf("Go v 접두어: %q", got)
	}
}
