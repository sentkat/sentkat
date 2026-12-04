// Package scan 은 프로젝트의 패키지 목록을 우리 DB 의 취약점과 대조해 project_vulns 를 맞춘다.
//
//   - 새로 걸린 것은 열림으로 넣는다. 그 프로젝트의 첫 대조면 found_by = first, 아니면 new.
//   - 목록에서 빠졌거나 고친 버전으로 올렸거나 철회된 취약점은 해결로 바꾼다.
//   - 해결됐던 것이 다시 걸리면(버전을 내린 경우) 다시 연다.
//   - 긴급·KEV·악성 패키지는 7일 뒤 재알림 시각을 넣는다.
//
// 알림 메일 만들기는 다음 단계에서 이 결과를 읽어 처리한다.
package scan

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/sentkat/sentkat/internal/history"
	"github.com/sentkat/sentkat/internal/osv"
)

const RemindAfter = 7 * 24 * time.Hour

type Scanner struct {
	DB  *sql.DB
	Now func() time.Time
	Log *slog.Logger
}

func (s *Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Result 는 프로젝트 하나를 대조한 결과.
type Result struct {
	First    bool // 이 프로젝트의 첫 대조였는지
	Matched  int  // 지금 걸려 있는 (취약점, 패키지) 수
	New      int  // 새로 걸린 것
	Reopened int
	Resolved int
	BadVers  int // 버전을 해석하지 못한 패키지
}

type match struct {
	vulnID    string
	packageID int64
	urgent    bool
	fix       bool // 지금 버전보다 높은 수정 버전이 있음
}

// ScanProject 는 프로젝트 하나를 대조한다. 업로드와 겹치지 않게 프로젝트 행을 잠그고 한 트랜잭션에서 처리한다.
func (s *Scanner) ScanProject(ctx context.Context, projectID int64) (Result, error) {
	var res Result
	now := s.now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()

	var firstChecked sql.NullTime
	if err := tx.QueryRowContext(ctx,
		`SELECT first_checked_at FROM projects WHERE id = $1 FOR UPDATE`, projectID).Scan(&firstChecked); err != nil {
		return res, err
	}
	res.First = !firstChecked.Valid

	matches, bad, err := s.findMatches(ctx, tx, projectID)
	if err != nil {
		return res, err
	}
	res.Matched, res.BadVers = len(matches), bad

	type existing struct {
		id     int64
		status string
		fix    bool
	}
	cur := map[[2]string]existing{}
	rows, err := tx.QueryContext(ctx,
		`SELECT id, vuln_id, package_id, status, fix_available FROM project_vulns WHERE project_id = $1`, projectID)
	if err != nil {
		return res, err
	}
	for rows.Next() {
		var e existing
		var vid string
		var pid int64
		if err := rows.Scan(&e.id, &vid, &pid, &e.status, &e.fix); err != nil {
			rows.Close()
			return res, err
		}
		cur[[2]string{vid, fmt.Sprint(pid)}] = e
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}

	foundBy := "new"
	if res.First {
		foundBy = "first"
	}
	hit := map[[2]string]bool{}
	var newIDs, reopenedIDs, resolvedIDs []int64 // 프로젝트 기록용
	for _, m := range matches {
		k := [2]string{m.vulnID, fmt.Sprint(m.packageID)}
		hit[k] = true
		var remind any
		if m.urgent {
			remind = now.Add(RemindAfter)
		}
		e, ok := cur[k]
		switch {
		case !ok:
			var id int64
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO project_vulns (project_id, vuln_id, package_id, status, found_by, first_seen_at, next_remind_at, fix_available)
				VALUES ($1, $2, $3, 'open', $4, $5, $6, $7) RETURNING id`,
				projectID, m.vulnID, m.packageID, foundBy, now, remind, m.fix).Scan(&id); err != nil {
				return res, err
			}
			newIDs = append(newIDs, id)
			res.New++
		case e.status == "resolved":
			if _, err := tx.ExecContext(ctx, `
				UPDATE project_vulns SET status = 'open', resolved_at = NULL, next_remind_at = $2, fix_available = $3,
					alerted_at = NULL, fix_notified_at = NULL -- 다시 열린 것은 다시 알린다
				WHERE id = $1`,
				e.id, remind, m.fix); err != nil {
				return res, err
			}
			reopenedIDs = append(reopenedIDs, e.id)
			res.Reopened++
		case e.fix != m.fix:
			// 수정 버전이 새로 나왔으면 '수정 버전 출시' 알림 대상이 된다(알림 쪽에서 처리).
			if _, err := tx.ExecContext(ctx,
				`UPDATE project_vulns SET fix_available = $2 WHERE id = $1`, e.id, m.fix); err != nil {
				return res, err
			}
		}
	}
	for k, e := range cur {
		if e.status != "resolved" && !hit[k] {
			if _, err := tx.ExecContext(ctx, `
				UPDATE project_vulns SET status = 'resolved', resolved_at = $2, next_remind_at = NULL WHERE id = $1`,
				e.id, now); err != nil {
				return res, err
			}
			resolvedIDs = append(resolvedIDs, e.id)
			res.Resolved++
		}
	}
	for _, ev := range []struct {
		kind string
		ids  []int64
	}{{history.Found, newIDs}, {history.Reopened, reopenedIDs}, {history.Resolved, resolvedIDs}} {
		if err := history.RecordVulns(ctx, tx, projectID, now, ev.kind, ev.ids, map[string]any{"first": res.First && ev.kind == history.Found}); err != nil {
			return res, err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE projects SET needs_scan = false, first_checked_at = COALESCE(first_checked_at, $2) WHERE id = $1`,
		projectID, now); err != nil {
		return res, err
	}
	return res, tx.Commit()
}

func (s *Scanner) findMatches(ctx context.Context, tx *sql.Tx, projectID int64) ([]match, int, error) {
	type pkgRow struct {
		id                 int64
		eco, name, version string
	}
	var pkgs []pkgRow
	rows, err := tx.QueryContext(ctx, `
		SELECT p.id, p.ecosystem, p.name, p.version
		FROM project_packages pp JOIN packages p ON p.id = pp.package_id
		WHERE pp.project_id = $1`, projectID)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var p pkgRow
		if err := rows.Scan(&p.id, &p.eco, &p.name, &p.version); err != nil {
			rows.Close()
			return nil, 0, err
		}
		pkgs = append(pkgs, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	type aff struct {
		vulnID string
		urgent bool
		fixes  []string
		a      osv.Affected
	}
	byKey := map[string][]aff{}
	rows, err = tx.QueryContext(ctx, `
		SELECT a.vuln_id, a.ecosystem, a.name, a.ranges, to_jsonb(a.versions), to_jsonb(a.fixed_versions),
		       (v.severity = 'critical' OR v.kev OR v.malicious) AS urgent
		FROM vulnerability_affected a
		JOIN vulnerabilities v ON v.id = a.vuln_id AND v.withdrawn IS NULL
		WHERE (a.ecosystem, a.name) IN (
			SELECT DISTINCT p.ecosystem, p.name
			FROM project_packages pp JOIN packages p ON p.id = pp.package_id
			WHERE pp.project_id = $1)`, projectID)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var (
			x        aff
			rangesJS []byte
			versJS   []byte
			fixJS    []byte
		)
		if err := rows.Scan(&x.vulnID, &x.a.Ecosystem, &x.a.Name, &rangesJS, &versJS, &fixJS, &x.urgent); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if err := json.Unmarshal(rangesJS, &x.a.Ranges); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if err := json.Unmarshal(versJS, &x.a.Versions); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if err := json.Unmarshal(fixJS, &x.fixes); err != nil {
			rows.Close()
			return nil, 0, err
		}
		byKey[x.a.Ecosystem+"|"+x.a.Name] = append(byKey[x.a.Ecosystem+"|"+x.a.Name], x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	var out []match
	bad := 0
	seen := map[[2]string]bool{}
	for _, p := range pkgs {
		for _, x := range byKey[p.eco+"|"+p.name] {
			ok, err := osv.IsAffected(p.eco, p.version, x.a)
			if err != nil {
				bad++
				break // 이 패키지 버전은 해석할 수 없음
			}
			k := [2]string{x.vulnID, fmt.Sprint(p.id)}
			if ok && !seen[k] {
				seen[k] = true
				fix := osv.LowestFixAbove(p.eco, p.version, x.fixes) != ""
				out = append(out, match{x.vulnID, p.id, x.urgent, fix})
			} else if ok {
				// 같은 취약점의 다른 affected 줄에서 수정 버전이 있으면 반영
				for i := range out {
					if out[i].vulnID == x.vulnID && out[i].packageID == p.id && !out[i].fix {
						out[i].fix = osv.LowestFixAbove(p.eco, p.version, x.fixes) != ""
					}
				}
			}
		}
	}
	return out, bad, nil
}

// RunPending 은 다시 대조하라고 표시된 프로젝트를 차례로 대조한다.
func (s *Scanner) RunPending(ctx context.Context) (int, error) {
	n := 0
	for {
		rows, err := s.DB.QueryContext(ctx, `SELECT id FROM projects WHERE needs_scan ORDER BY id LIMIT 100`)
		if err != nil {
			return n, err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return n, err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if len(ids) == 0 {
			return n, rows.Err()
		}
		for _, id := range ids {
			res, err := s.ScanProject(ctx, id)
			if err != nil {
				return n, fmt.Errorf("프로젝트 %d 대조: %w", id, err)
			}
			n++
			if s.Log != nil {
				s.Log.Info("대조", "project", id, "first", res.First, "matched", res.Matched,
					"new", res.New, "resolved", res.Resolved, "reopened", res.Reopened, "bad_versions", res.BadVers)
			}
		}
	}
}
