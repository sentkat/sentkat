package history

import "testing"

func TestNewUpload(t *testing.T) {
	if d, ok := NewUpload(nil, []Pkg{{"npm", "a", "1"}}, "github-actions", true); !ok || !d.First || d.Count != 1 || len(d.Added) != 0 {
		t.Fatalf("첫 목록 %+v %v", d, ok)
	}
	old := []Pkg{{"npm", "a", "1"}, {"npm", "b", "1"}, {"Maven", "c", "2"}, {"Maven", "c", "3"}}
	cur := []Pkg{{"npm", "a", "2"}, {"Maven", "c", "3"}, {"Maven", "c", "2"}, {"PyPI", "d", "0.1"}}
	d, ok := NewUpload(old, cur, "other", false)
	if !ok || d.First || d.NAdded != 1 || d.NRemoved != 1 || d.NChanged != 1 {
		t.Fatalf("차이 %+v", d)
	}
	if d.Added[0] != (Pkg{"PyPI", "d", "0.1"}) || d.Removed[0] != (Pkg{"npm", "b", "1"}) || d.Changed[0] != (Change{"npm", "a", "1", "2"}) {
		t.Fatalf("내용 %+v", d)
	}
	// 순서만 다르면 바뀐 것 없음(같은 이름의 여러 버전 포함)
	if _, ok := NewUpload(old, []Pkg{old[3], old[2], old[1], old[0]}, "other", false); ok {
		t.Fatal("순서만 바뀐 목록을 기록함")
	}
	// 비었던 목록에 다시 올리면 첫 목록이 아니라 전부 추가
	if d, ok := NewUpload(nil, old[:2], "other", false); !ok || d.First || d.NAdded != 2 {
		t.Fatalf("비었다가 다시 %+v", d)
	}
	var many []Pkg
	for i := 0; i < MaxList+5; i++ {
		many = append(many, Pkg{"npm", "p" + string(rune('a'+i%26)) + string(rune('a'+i/26)), "1"})
	}
	if d, _ := NewUpload(old[:1], append(many, old[0]), "other", false); d.NAdded != MaxList+5 || len(d.Added) != MaxList {
		t.Fatalf("많을 때 %d %d", d.NAdded, len(d.Added))
	}
}

func TestRank(t *testing.T) {
	for it, want := range map[Item]int{{Sev: "critical"}: 0, {Sev: "low", KEV: true}: 0, {Mal: true}: 0, {Sev: "high"}: 1, {Sev: "unknown"}: 2, {Sev: "medium"}: 3} {
		if it.Rank() != want {
			t.Errorf("%+v → %d", it, it.Rank())
		}
	}
}
