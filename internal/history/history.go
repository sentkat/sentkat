// Package history 는 프로젝트 기록(목록 변경, 취약점 발견·해결, 알림, 보류)을 남기고 읽는다.
//
// 기록은 일이 생긴 때의 모습을 그대로 적어 둔다(project_vulns 는 다시 열리면 날짜가 지워지므로 거기서 되살리지 않는다).
// 보관은 Keep(1년). 프로젝트를 지우면 함께 지워진다(ON DELETE CASCADE).
package history

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Keep 은 기록을 두는 기간. cleanup 이 이보다 오래된 것을 지운다.
const Keep = 365 * 24 * time.Hour

// MaxList 는 한 기록에 적어 두는 패키지·취약점 수. 넘으면 개수만 남는다.
const MaxList = 200

const (
	Upload   = "upload"   // 목록 올림(바뀐 것만)
	Found    = "found"    // 취약점 발견
	Reopened = "reopened" // 해결됐던 취약점이 다시 걸림
	Resolved = "resolved" // 해결됨(목록에서 그 버전이 빠졌거나 더는 해당하지 않음)
	Alert    = "alert"    // 알림 보냄
	Hold     = "hold"     // 보류
	Unhold   = "unhold"   // 보류 직접 해제
	HoldEnd  = "hold_end" // 보류 기간 끝
)

type execer interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

// Record 는 기록 하나를 남긴다.
func Record(ctx context.Context, ex execer, projectID int64, at time.Time, kind string, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = ex.ExecContext(ctx, `INSERT INTO project_events (project_id, at, kind, data) VALUES ($1, $2, $3, $4)`,
		projectID, at, kind, string(b))
	return err
}

// RecordVulns 는 project_vulns 행들을 그 시점 모습(패키지, 번호, 등급)으로 적는다. extra 는 같이 둘 값(보류 기간 등).
// 행이 없으면 아무것도 남기지 않는다.
func RecordVulns(ctx context.Context, ex execer, projectID int64, at time.Time, kind string, pvIDs []int64, extra map[string]any) error {
	if len(pvIDs) == 0 {
		return nil
	}
	if extra == nil {
		extra = map[string]any{}
	}
	eb, _ := json.Marshal(extra)
	_, err := ex.ExecContext(ctx, `
		INSERT INTO project_events (project_id, at, kind, data)
		SELECT $1, $2, $3, $5::jsonb || jsonb_build_object('n', count(*), 'items', (array_agg(jsonb_build_object(
			'id', COALESCE((SELECT a FROM unnest(v.aliases) a WHERE a LIKE 'CVE-%' ORDER BY a LIMIT 1), v.id),
			'eco', p.ecosystem, 'pkg', p.name, 'ver', p.version, 'sev', v.severity, 'kev', v.kev, 'mal', v.malicious)
			ORDER BY pv.id))[1:`+strconv.Itoa(MaxList)+`])
		FROM project_vulns pv JOIN packages p ON p.id = pv.package_id JOIN vulnerabilities v ON v.id = pv.vuln_id
		WHERE pv.project_id = $1 AND pv.id = ANY($4::bigint[])
		HAVING count(*) > 0`, projectID, at, kind, ids(pvIDs), string(eb))
	return err
}

type ids []int64

func (a ids) Value() (driver.Value, error) {
	parts := make([]string, len(a))
	for i, v := range a {
		parts[i] = strconv.FormatInt(v, 10)
	}
	return "{" + strings.Join(parts, ",") + "}", nil
}

// Pkg 는 목록의 한 줄.
type Pkg struct {
	Eco  string `json:"eco"`
	Name string `json:"pkg"`
	Ver  string `json:"ver"`
}

// Change 는 버전이 바뀐 패키지(같은 이름에 버전이 여러 개면 쉼표로 묶음).
type Change struct {
	Eco  string `json:"eco"`
	Name string `json:"pkg"`
	From string `json:"from"`
	To   string `json:"to"`
}

// UploadData 는 목록 올림 기록. 처음 올린 목록은 개수만 둔다.
type UploadData struct {
	Count    int      `json:"count"`
	Source   string   `json:"source,omitempty"`
	First    bool     `json:"first,omitempty"`
	Added    []Pkg    `json:"added,omitempty"`
	Removed  []Pkg    `json:"removed,omitempty"`
	Changed  []Change `json:"changed,omitempty"`
	NAdded   int      `json:"n_added,omitempty"`
	NRemoved int      `json:"n_removed,omitempty"`
	NChanged int      `json:"n_changed,omitempty"`
}

// Diff 는 이전 목록과 새 목록을 패키지 이름 단위로 비교한다.
func Diff(old, cur []Pkg) (added, removed []Pkg, changed []Change) {
	group := func(ps []Pkg) map[[2]string][]string {
		m := map[[2]string][]string{}
		for _, p := range ps {
			k := [2]string{p.Eco, p.Name}
			m[k] = append(m[k], p.Ver)
		}
		for k := range m {
			sort.Strings(m[k])
		}
		return m
	}
	o, n := group(old), group(cur)
	for k, nv := range n {
		ov, ok := o[k]
		switch {
		case !ok:
			for _, v := range nv {
				added = append(added, Pkg{k[0], k[1], v})
			}
		case strings.Join(ov, ",") != strings.Join(nv, ","):
			changed = append(changed, Change{k[0], k[1], strings.Join(ov, ", "), strings.Join(nv, ", ")})
		}
	}
	for k, ov := range o {
		if _, ok := n[k]; !ok {
			for _, v := range ov {
				removed = append(removed, Pkg{k[0], k[1], v})
			}
		}
	}
	sort.Slice(added, func(i, j int) bool { return added[i].Name+added[i].Ver < added[j].Name+added[j].Ver })
	sort.Slice(removed, func(i, j int) bool { return removed[i].Name+removed[i].Ver < removed[j].Name+removed[j].Ver })
	sort.Slice(changed, func(i, j int) bool { return changed[i].Name < changed[j].Name })
	return added, removed, changed
}

// NewUpload 는 목록 올림 기록을 만든다. first 는 이 프로젝트에 처음 올린 것(개수만 남김). 바뀐 게 없으면 ok=false.
func NewUpload(old, cur []Pkg, source string, first bool) (d UploadData, ok bool) {
	d = UploadData{Count: len(cur), Source: source}
	if first {
		d.First = true
		return d, len(cur) > 0
	}
	a, r, c := Diff(old, cur)
	d.NAdded, d.NRemoved, d.NChanged = len(a), len(r), len(c)
	d.Added, d.Removed, d.Changed = a[:min(len(a), MaxList)], r[:min(len(r), MaxList)], c[:min(len(c), MaxList)]
	return d, len(a)+len(r)+len(c) > 0
}

// Item 은 기록에 적힌 취약점 하나.
type Item struct {
	ID  string `json:"id"`
	Eco string `json:"eco"`
	Pkg string `json:"pkg"`
	Ver string `json:"ver"`
	Sev string `json:"sev"`
	KEV bool   `json:"kev"`
	Mal bool   `json:"mal"`
}

// Rank 는 급한 순서(0 긴급·KEV·악성, 1 높음, 2 등급 미지정, 3 그 밖).
func (it Item) Rank() int {
	switch {
	case it.Mal || it.KEV || it.Sev == "critical":
		return 0
	case it.Sev == "high":
		return 1
	case it.Sev == "unknown":
		return 2
	}
	return 3
}

// Event 는 읽어 온 기록 하나. Data 는 종류에 따라 채워지는 칸이 다르다(First 는 upload·found 둘 다 씀).
type Event struct {
	At   time.Time
	Kind string
	Data struct {
		UploadData
		N       int    `json:"n"`
		Items   []Item `json:"items"`
		Alert   string `json:"alert"`  // first, new, remind, fixed
		Days    int    `json:"days"`   // hold
		Reason  string `json:"reason"` // hold
		Email   int    `json:"email"`  // alert: 받는 곳 수
		Slack   int    `json:"slack"`
		Discord int    `json:"discord"`
	}
}

// Load 는 since 뒤의 기록을 최근 것부터 limit 개까지 읽는다.
func Load(ctx context.Context, db *sql.DB, projectID int64, since time.Time, limit int) ([]Event, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT at, kind, data FROM project_events WHERE project_id = $1 AND at > $2
		ORDER BY at DESC, id DESC LIMIT $3`, projectID, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var raw []byte
		if err := rows.Scan(&e.At, &e.Kind, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &e.Data); err != nil {
			return nil, err
		}
		if e.Data.N == 0 {
			e.Data.N = len(e.Data.Items)
		}
		sort.SliceStable(e.Data.Items, func(i, j int) bool { return e.Data.Items[i].Rank() < e.Data.Items[j].Rank() })
		out = append(out, e)
	}
	return out, rows.Err()
}
