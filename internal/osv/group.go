package osv

import (
	"sort"
	"strings"
)

// 같은 취약점이 여러 번호로 올라오는 경우가 있다(GHSA-…, PYSEC-…, GO-… 가 같은 CVE 를 가리킴).
// 메일과 화면에서는 한 건으로 보여 주려고, 같은 패키지에서 번호나 별칭이 겹치는 항목을 묶는다.

// GroupMember 는 묶을 항목 하나.
type GroupMember struct {
	Key     string   // 부르는 쪽이 쓰는 식별값(예: project_vulns.id)
	Package string   // 같은 패키지끼리만 묶는다
	ID      string   // OSV ID
	Aliases []string // CVE 등
}

// Group 은 서로 같은 취약점으로 본 항목들.
type Group struct {
	Package string
	Keys    []string
	IDs     []string // 대표 번호가 맨 앞
}

// GroupByAlias 는 같은 패키지 안에서 ID·별칭이 하나라도 겹치는 항목을 한 묶음으로 만든다.
func GroupByAlias(ms []GroupMember) []Group {
	parent := make([]int, len(ms))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	owner := map[string]int{} // 패키지|식별자 → 처음 본 항목
	for i, m := range ms {
		for _, id := range append([]string{m.ID}, m.Aliases...) {
			k := m.Package + "|" + id
			if j, ok := owner[k]; ok {
				parent[find(i)] = find(j)
			} else {
				owner[k] = i
			}
		}
	}
	byRoot := map[int]*Group{}
	var order []int
	for i, m := range ms {
		r := find(i)
		g, ok := byRoot[r]
		if !ok {
			g = &Group{Package: m.Package}
			byRoot[r] = g
			order = append(order, r)
		}
		g.Keys = append(g.Keys, m.Key)
		g.IDs = append(g.IDs, m.ID)
		g.IDs = append(g.IDs, m.Aliases...)
	}
	out := make([]Group, 0, len(order))
	for _, r := range order {
		g := byRoot[r]
		g.IDs = rankIDs(g.IDs)
		out = append(out, *g)
	}
	return out
}

// rankIDs 는 중복을 지우고 대표로 보여 줄 번호를 맨 앞에 둔다: CVE > GHSA > 나머지.
func rankIDs(ids []string) []string {
	seen := map[string]bool{}
	var u []string
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			u = append(u, id)
		}
	}
	rank := func(id string) int {
		switch {
		case strings.HasPrefix(id, "CVE-"):
			return 0
		case strings.HasPrefix(id, "GHSA-"):
			return 1
		case strings.HasPrefix(id, "MAL-"):
			return 2
		}
		return 3
	}
	sort.SliceStable(u, func(i, j int) bool {
		if rank(u[i]) != rank(u[j]) {
			return rank(u[i]) < rank(u[j])
		}
		return u[i] < u[j]
	})
	return u
}

// LowestFixAbove 는 지금 버전보다 큰 수정 버전 중 가장 낮은 것을 고른다. 없으면 "".
func LowestFixAbove(eco, current string, fixes []string) string {
	cur, err := parseVersion(eco, current)
	if err != nil {
		return ""
	}
	best := ""
	for _, f := range fixes {
		if c, err := cur.CompareStr(f); err != nil || c >= 0 {
			continue
		}
		if best == "" || less(eco, f, best) {
			best = f
		}
	}
	return best
}

// Less 는 생태계 규칙으로 a < b 인지 본다. 해석하지 못하면 false.
func Less(eco, a, b string) bool { return less(eco, a, b) }
