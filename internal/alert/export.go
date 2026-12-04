package alert

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sentkat/sentkat/internal/osv"
)

// 화면(web 패키지)에서 쓰는 함수들.

// LoadSection 은 알림 하나의 내용을 읽는다(메일 속 상세 보기 화면).
func LoadSection(ctx context.Context, db *sql.DB, alertID int64) (Section, error) {
	return loadSection(ctx, db, alertID, "")
}

// Lines 는 메일과 같은 규칙으로 패키지당 한 줄로 묶는다. 화면에서는 등급·개수 제한 없이 전부 보여 준다.
func Lines(s Section) []Item {
	var out []Item
	seen := map[string]int{}
	for _, it := range s.Items {
		k := it.Package + "@" + it.Version
		if i, ok := seen[k]; ok {
			p := &out[i]
			p.Count++
			p.KEV, p.Malicious = p.KEV || it.KEV, p.Malicious || it.Malicious
			p.Severity = maxSeverity(p.Severity, it.Severity)
			if it.Fix == "" {
				p.NoFixSome++
			} else if p.Fix == "" || osv.Less(it.Eco, p.Fix, it.Fix) {
				p.Fix = it.Fix
			}
			continue
		}
		it.Count = 1
		if it.Fix == "" {
			it.NoFixSome = 1
		}
		seen[k] = len(out)
		out = append(out, it)
	}
	return out
}

// SeverityLabel 은 화면에 쓰는 등급 이름.
func SeverityLabel(lang string, it Item) string { return sevLabel(textsFor(lang), it) }

// IDText 는 "CVE-… 외 N건".
func IDText(lang string, it Item) string { return idText(textsFor(lang), it) }

// ProjectVuln 은 프로젝트 화면의 취약점 한 줄(같은 취약점 번호는 묶음).
type ProjectVuln struct {
	Item
	IDs        []string
	VulnIDs    []string // 묶인 OSV 항목 번호(vulnerabilities.id). 설명문을 받을 때 쓴다
	Summary    string   // OSV 한 줄 요약(영어). GHSA 쪽을 먼저 쓴다
	PVIDs      []int64  // 묶인 project_vulns.id (보류는 이것 전부에 적용)
	Held       bool
	HoldReason string
	HoldUntil  time.Time
	FirstSeen  time.Time
}

// LoadProjectVulns 는 프로젝트의 열린·보류 취약점을 같은 취약점끼리 묶어 급한 순으로 돌려준다.
func LoadProjectVulns(ctx context.Context, db *sql.DB, projectID int64) ([]ProjectVuln, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT pv.id, pv.status, COALESCE(pv.hold_reason, ''), pv.hold_until, pv.first_seen_at,
		       p.ecosystem, p.name, p.version, v.id, v.severity, to_jsonb(v.aliases), v.kev, v.malicious, COALESCE(v.summary, ''),
		       COALESCE((SELECT jsonb_agg(f) FROM vulnerability_affected a, unnest(a.fixed_versions) f
		                 WHERE a.vuln_id = v.id AND a.ecosystem = p.ecosystem AND a.name = p.name), '[]'::jsonb)
		FROM project_vulns pv
		JOIN packages p ON p.id = pv.package_id
		JOIN vulnerabilities v ON v.id = pv.vuln_id
		WHERE pv.project_id = $1 AND pv.status IN ('open', 'held')`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type row struct {
		id                  int64
		status, reason      string
		until               sql.NullTime
		seen                time.Time
		eco, name, ver, vid string
		sev                 string
		aliases, fixes      []string
		kev, mal            bool
		summary             string
	}
	byKey := map[string]row{}
	var ms []osv.GroupMember
	for rows.Next() {
		var r row
		var aj, fj []byte
		if err := rows.Scan(&r.id, &r.status, &r.reason, &r.until, &r.seen, &r.eco, &r.name, &r.ver, &r.vid, &r.sev, &aj, &r.kev, &r.mal, &r.summary, &fj); err != nil {
			return nil, err
		}
		json.Unmarshal(aj, &r.aliases)
		json.Unmarshal(fj, &r.fixes)
		k := fmt.Sprint(r.id)
		byKey[k] = r
		ms = append(ms, osv.GroupMember{Key: k, Package: r.eco + "|" + r.name + "|" + r.ver, ID: r.vid, Aliases: r.aliases})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []ProjectVuln
	for _, g := range osv.GroupByAlias(ms) {
		var pv ProjectVuln
		pv.Severity = "unknown"
		var fixes []string
		held := true
		var eco string
		for _, k := range g.Keys {
			r := byKey[k]
			eco, pv.Package, pv.Version = r.eco, r.name, r.ver
			pv.PVIDs = append(pv.PVIDs, r.id)
			pv.VulnIDs = append(pv.VulnIDs, r.vid)
			if r.summary != "" && (pv.Summary == "" || strings.HasPrefix(r.vid, "GHSA-")) {
				pv.Summary = r.summary
			}
			pv.KEV, pv.Malicious = pv.KEV || r.kev, pv.Malicious || r.mal
			pv.Severity = maxSeverity(pv.Severity, r.sev)
			fixes = append(fixes, r.fixes...)
			held = held && r.status == "held"
			if r.reason != "" {
				pv.HoldReason = r.reason
			}
			if r.until.Valid {
				pv.HoldUntil = r.until.Time
			}
			if pv.FirstSeen.IsZero() || r.seen.Before(pv.FirstSeen) {
				pv.FirstSeen = r.seen
			}
		}
		pv.Held = held
		pv.Eco = eco
		pv.IDs = g.IDs
		pv.ID = g.IDs[0]
		pv.Fix = osv.LowestFixAbove(eco, pv.Version, fixes)
		pv.Version = osv.NormalizeVersion(eco, pv.Version)
		out = append(out, pv)
	}
	rank := func(p ProjectVuln) int {
		switch {
		case p.Held:
			return 9
		case p.Malicious:
			return 0
		case p.KEV:
			return 1
		case p.Severity == "critical":
			return 2
		case p.Severity == "high":
			return 3
		case p.Severity == "unknown":
			return 4
		case p.Severity == "medium":
			return 5
		}
		return 6
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank(out[i]) != rank(out[j]) {
			return rank(out[i]) < rank(out[j])
		}
		return strings.Compare(out[i].Package, out[j].Package) < 0
	})
	return out, nil
}
