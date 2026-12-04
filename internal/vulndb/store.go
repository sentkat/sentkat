// Package vulndb 는 OSV 데이터를 우리 DB 에 적재하고 변경분을 받아 갱신한다.
package vulndb

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/sentkat/sentkat/internal/osv"
)

type vulnRow struct {
	ID        string     `json:"id"`
	Aliases   []string   `json:"aliases"`
	Summary   string     `json:"summary"`
	Severity  string     `json:"severity"`
	Malicious bool       `json:"malicious"`
	Published *time.Time `json:"published"`
	Modified  time.Time  `json:"modified"`
	Withdrawn *time.Time `json:"withdrawn"`
}

type affRow struct {
	VulnID        string      `json:"vuln_id"`
	Ecosystem     string      `json:"ecosystem"`
	Name          string      `json:"name"`
	Ranges        []osv.Range `json:"ranges"`
	Versions      []string    `json:"versions"`
	FixedVersions []string    `json:"fixed_versions"`
}

// PkgKey 는 생태계와 정리된 패키지 이름.
type PkgKey struct{ Ecosystem, Name string }

// Upsert 는 OSV 항목을 한 트랜잭션에 저장하고, 영향받는 패키지(바뀌기 전과 후 모두)를 돌려준다.
// 같은 ID 가 여러 번 오면 마지막 것만 쓴다.
func Upsert(ctx context.Context, db *sql.DB, recs []osv.Record) (map[PkgKey]bool, error) {
	byID := make(map[string]osv.Record, len(recs))
	order := make([]string, 0, len(recs))
	for _, r := range recs {
		if _, ok := byID[r.ID]; !ok {
			order = append(order, r.ID)
		}
		byID[r.ID] = r
	}
	vulns := make([]vulnRow, 0, len(order))
	var affs []affRow
	touched := map[PkgKey]bool{}
	for _, id := range order {
		r := byID[id]
		vulns = append(vulns, vulnRow{r.ID, r.Aliases, r.Summary, r.Severity, r.Malicious, r.Published, r.Modified, r.Withdrawn})
		for _, a := range r.Affected {
			affs = append(affs, affRow{r.ID, a.Ecosystem, a.Name, a.Ranges, a.Versions, a.FixedVersions})
			touched[PkgKey{a.Ecosystem, a.Name}] = true
		}
	}
	vj, err := json.Marshal(vulns)
	if err != nil {
		return nil, err
	}
	aj, err := json.Marshal(affs)
	if err != nil {
		return nil, err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// 바뀌기 전의 영향 패키지도 다시 대조해야 해결 처리가 된다.
	rows, err := tx.QueryContext(ctx,
		`SELECT DISTINCT ecosystem, name FROM vulnerability_affected WHERE vuln_id = ANY($1::text[])`, order)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k PkgKey
		if err := rows.Scan(&k.Ecosystem, &k.Name); err != nil {
			rows.Close()
			return nil, err
		}
		touched[k] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vulnerabilities (id, aliases, summary, severity, malicious, published, modified, withdrawn)
		SELECT id, aliases, summary, severity, malicious, published, modified, withdrawn
		FROM jsonb_to_recordset($1::jsonb) AS x(id text, aliases text[], summary text, severity text,
			malicious boolean, published timestamptz, modified timestamptz, withdrawn timestamptz)
		ON CONFLICT (id) DO UPDATE SET
			aliases = EXCLUDED.aliases, summary = EXCLUDED.summary, severity = EXCLUDED.severity,
			malicious = EXCLUDED.malicious, published = EXCLUDED.published,
			modified = EXCLUDED.modified, withdrawn = EXCLUDED.withdrawn`, string(vj)); err != nil {
		return nil, fmt.Errorf("vulnerabilities: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM vulnerability_affected WHERE vuln_id = ANY($1::text[])`, order); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vulnerability_affected (vuln_id, ecosystem, name, ranges, versions, fixed_versions)
		SELECT vuln_id, ecosystem, name, ranges, versions, fixed_versions
		FROM jsonb_to_recordset($1::jsonb) AS x(vuln_id text, ecosystem text, name text,
			ranges jsonb, versions text[], fixed_versions text[])`, string(aj)); err != nil {
		return nil, fmt.Errorf("vulnerability_affected: %w", err)
	}
	return touched, tx.Commit()
}

// MarkProjects 는 해당 패키지를 쓰는 프로젝트에 다시 대조하라는 표시를 붙인다.
func MarkProjects(ctx context.Context, db *sql.DB, keys map[PkgKey]bool) (int64, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	ecos := make([]string, 0, len(keys))
	names := make([]string, 0, len(keys))
	for k := range keys {
		ecos = append(ecos, k.Ecosystem)
		names = append(names, k.Name)
	}
	res, err := db.ExecContext(ctx, `
		UPDATE projects SET needs_scan = true
		WHERE NOT needs_scan AND id IN (
			SELECT DISTINCT pp.project_id
			FROM project_packages pp
			JOIN packages p ON p.id = pp.package_id
			JOIN unnest($1::text[], $2::text[]) AS k(eco, name) ON p.ecosystem = k.eco AND p.name = k.name)`,
		ecos, names)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
