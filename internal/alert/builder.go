// Package alert 는 대조 결과로 알림을 만들고(첫 대조, 새로 걸림, 재알림, 수정 버전 출시),
// 메일 큐(outbox)에 넣은 뒤 같은 사람 것끼리 묶어 보낸다.
//
// 알리는 것: 긴급·높음, KEV, 악성 패키지. 보통 이하는 화면에만 둔다(워크스페이스 설정으로 메일도 가능).
// 재알림 간격과 높음 재알림도 워크스페이스 설정(workspaces.remind_days, remind_high, mail_lower)을 따른다.
// 이미 알린 항목은 alerted_at 이 채워져 다시 '새로 걸림'으로 알리지 않는다.
package alert

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/sentkat/sentkat/internal/history"
	"github.com/sentkat/sentkat/internal/token"
)

const LinkTTL = 30 * 24 * time.Hour

type Builder struct {
	DB     *sql.DB
	Secret string
	Now    func() time.Time
	Log    *slog.Logger
}

func (b *Builder) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

type BuildResult struct {
	Alerts map[string]int // 종류별 만든 알림 수
	Queued int            // 큐에 넣은 메일 항목 수
	Unheld int64          // 기한이 지나 다시 열린 보류
}

// 아래 조건들은 pv(project_vulns), v(vulnerabilities), w(workspaces)가 붙은 쿼리 안에서 쓴다.
const (
	// urgent 는 긴급·KEV·악성 패키지.
	urgent = `(v.severity = 'critical' OR v.kev OR v.malicious)`
	// alertable 은 알릴 대상인지 정하는 조건.
	// 긴급·높음·KEV·악성 패키지, 그리고 등급이 어디에도 없는 것('등급 미지정'). 설정을 켜면 보통 이하도.
	// 등급이 없어도 같은 패키지에서 별칭으로 이어진 다른 번호에 등급이 있으면 그쪽 등급을 따르므로 여기서는 뺀다.
	alertable = `(w.mail_lower OR v.severity IN ('critical', 'high') OR v.kev OR v.malicious OR (v.severity = 'unknown' AND NOT EXISTS (
	SELECT 1 FROM project_vulns pv2 JOIN vulnerabilities v2 ON v2.id = pv2.vuln_id
	WHERE pv2.project_id = pv.project_id AND pv2.package_id = pv.package_id AND v2.severity <> 'unknown'
	  AND (v2.id = ANY(v.aliases) OR v.id = ANY(v2.aliases) OR v2.aliases && v.aliases))))`
	// remindable 은 다시 알릴 대상: 재알림이 켜져 있고, 긴급이거나 (설정을 켰다면) 높음·등급 미지정.
	remindable = `(w.remind_days > 0 AND (` + urgent + ` OR (w.remind_high AND v.severity IN ('high', 'unknown'))))`
	// joinWS 는 UPDATE project_vulns pv ... 에 v, p, w 를 붙인다.
	joinWS = `FROM vulnerabilities v, projects p, workspaces w
		WHERE v.id = pv.vuln_id AND p.id = pv.project_id AND w.id = p.workspace_id`
)

func (b *Builder) Run(ctx context.Context) (BuildResult, error) {
	res := BuildResult{Alerts: map[string]int{}}
	now := b.now()

	// 1. 보류 기한이 지나면 다시 연다. 재알림 대상이면 곧 재알림.
	rows, err := b.DB.QueryContext(ctx, `
		UPDATE project_vulns pv SET status = 'open', hold_reason = NULL, hold_until = NULL, held_by = NULL,
			next_remind_at = CASE WHEN `+remindable+` THEN $1::timestamptz END
		`+joinWS+` AND pv.status = 'held' AND pv.hold_until <= $1 RETURNING pv.project_id, pv.id`, now)
	if err != nil {
		return res, err
	}
	ended := map[int64][]int64{}
	for rows.Next() {
		var pid, id int64
		if err := rows.Scan(&pid, &id); err != nil {
			rows.Close()
			return res, err
		}
		ended[pid] = append(ended[pid], id)
		res.Unheld++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	for pid, ids := range ended { // 프로젝트 기록: 보류 기간 끝
		if err := history.RecordVulns(ctx, b.DB, pid, now, history.HoldEnd, ids, nil); err != nil {
			return res, err
		}
	}

	// 이미 알렸는데 재알림 시각이 없는 재알림 대상(나중에 KEV 가 붙음, 보류를 풀었음, 설정을 켬)에 시각을 잡는다.
	if _, err := b.DB.ExecContext(ctx, `
		UPDATE project_vulns pv SET next_remind_at = $1::timestamptz + make_interval(days => w.remind_days)
		`+joinWS+` AND pv.status = 'open' AND pv.alerted_at IS NOT NULL AND pv.next_remind_at IS NULL AND `+remindable, now); err != nil {
		return res, err
	}

	// 2. 아직 알리지 않은 항목: 첫 대조에서 찾았으면 '첫 대조', 아니면 '새로 걸림'
	steps := []struct {
		kind  string // first 와 new 는 같은 쿼리, 프로젝트마다 나눔
		query string
		set   string
	}{
		{"new", `
			SELECT pv.project_id, array_agg(pv.id ORDER BY pv.id), bool_or(pv.found_by = 'first') AND NOT p.first_alert_done
			FROM project_vulns pv
			JOIN vulnerabilities v ON v.id = pv.vuln_id
			JOIN projects p ON p.id = pv.project_id
			JOIN workspaces w ON w.id = p.workspace_id
			WHERE pv.status = 'open' AND pv.alerted_at IS NULL AND ` + alertable + `
			GROUP BY pv.project_id, p.first_alert_done`,
			`UPDATE project_vulns pv SET alerted_at = $2,
				fix_notified_at = CASE WHEN pv.fix_available THEN $2::timestamptz END,
				-- 재알림 대상은 알린 때부터 설정한 간격 뒤에 다시 알림
				next_remind_at = CASE WHEN ` + remindable + `
					THEN $2::timestamptz + make_interval(days => w.remind_days) END
			 ` + joinWS + ` AND pv.id = ANY($1::bigint[])`},
		// 3. 알린 뒤 수정 버전이 새로 나온 것
		{"fixed", `
			SELECT project_id, array_agg(id ORDER BY id), false
			FROM project_vulns
			WHERE status = 'open' AND alerted_at IS NOT NULL AND fix_available AND fix_notified_at IS NULL
			GROUP BY project_id`,
			`UPDATE project_vulns SET fix_notified_at = $2 WHERE id = ANY($1::bigint[])`},
		// 4. 재알림 시각이 지난 것(지금 설정으로도 재알림 대상인 것만)
		{"remind", `
			SELECT pv.project_id, array_agg(pv.id ORDER BY pv.id), false
			FROM project_vulns pv
			JOIN vulnerabilities v ON v.id = pv.vuln_id
			JOIN projects p ON p.id = pv.project_id
			JOIN workspaces w ON w.id = p.workspace_id
			WHERE pv.status = 'open' AND pv.alerted_at IS NOT NULL AND pv.next_remind_at <= $1 AND ` + remindable + `
			GROUP BY pv.project_id`,
			`UPDATE project_vulns pv SET last_reminded_at = $2, next_remind_at = $2::timestamptz + make_interval(days => w.remind_days)
			 ` + joinWS + ` AND pv.id = ANY($1::bigint[])`},
	}
	for _, st := range steps {
		var args []any
		if st.kind == "remind" {
			args = append(args, now)
		}
		rows, err := b.DB.QueryContext(ctx, st.query, args...)
		if err != nil {
			return res, err
		}
		type job struct {
			project int64
			ids     []int64
			first   bool
		}
		var jobs []job
		for rows.Next() {
			var j job
			if err := rows.Scan(&j.project, (*int64Array)(&j.ids), &j.first); err != nil {
				rows.Close()
				return res, err
			}
			jobs = append(jobs, j)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return res, err
		}
		for _, j := range jobs {
			kind := st.kind
			if kind == "new" && j.first {
				kind = "first"
			}
			n, err := b.create(ctx, j.project, kind, j.ids, st.set, now)
			if err != nil {
				return res, fmt.Errorf("프로젝트 %d %s 알림: %w", j.project, kind, err)
			}
			res.Alerts[kind]++
			res.Queued += n
		}
	}
	// 첫 대조를 마친 프로젝트는 첫 대조 알림 처리도 끝난 것으로 표시한다(알릴 것이 없었어도).
	if _, err := b.DB.ExecContext(ctx,
		`UPDATE projects SET first_alert_done = true WHERE first_checked_at IS NOT NULL AND NOT first_alert_done`); err != nil {
		return res, err
	}
	return res, nil
}

// create 는 알림 하나를 만들고 프로젝트의 활성 참여 인원·채널마다 큐에 넣는다.
func (b *Builder) create(ctx context.Context, projectID int64, kind string, ids []int64, set string, now time.Time) (int, error) {
	tx, err := b.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var alertID int64
	if err := tx.QueryRowContext(ctx,
		`INSERT INTO alerts (project_id, kind, created_at) VALUES ($1, $2, $3) RETURNING id`,
		projectID, kind, now).Scan(&alertID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO alert_items (alert_id, project_vuln_id) SELECT $1, unnest($2::bigint[])`, alertID, int64Array(ids)); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, set, int64Array(ids), now); err != nil {
		return 0, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT c.id, c.kind FROM project_channels pc JOIN channels c ON c.id = pc.channel_id
		WHERE pc.project_id = $1 AND c.verified_at IS NOT NULL AND c.unsubscribed_at IS NULL
		  AND NOT (c.kind = 'email' AND EXISTS (
		      SELECT 1 FROM blocked_emails b WHERE b.email_hash = sha256(convert_to(lower(c.email), 'UTF8'))))
		ORDER BY c.id`, projectID)
	if err != nil {
		return 0, err
	}
	var chans []int64
	sent := map[string]any{"alert": kind}
	for rows.Next() {
		var id int64
		var ck string
		if err := rows.Scan(&id, &ck); err != nil {
			rows.Close()
			return 0, err
		}
		chans = append(chans, id)
		n, _ := sent[ck].(int)
		sent[ck] = n + 1
	}
	rows.Close()
	// 프로젝트 기록: 무엇을 몇 곳에 알렸는지(받는 곳이 없어도 남긴다)
	if err := history.RecordVulns(ctx, tx, projectID, now, history.Alert, ids, sent); err != nil {
		return 0, err
	}
	payload, _ := json.Marshal(map[string]int64{"alert_id": alertID})
	for _, cid := range chans {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox (channel_id, kind, payload, send_after, created_at) VALUES ($1, $2, $3, $4, $4)`,
			cid, kind, string(payload), now); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO alert_links (alert_id, channel_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (token_hash) DO NOTHING`,
			alertID, cid, token.Hash(DetailToken(b.Secret, alertID, cid)), now.Add(LinkTTL)); err != nil {
			return 0, err
		}
	}
	return len(chans), tx.Commit()
}

// Reschedule 은 알림 설정을 바꾼 뒤 워크스페이스의 열린 항목에 다음 재알림 시각을 새 설정으로 다시 잡는다.
// 마지막으로 알린 때부터 새 간격을 센다. 그 시각이 이미 지났으면 다음 실행 때 바로 알린다.
func Reschedule(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, workspaceID int64, now time.Time) error {
	_, err := db.ExecContext(ctx, `
		UPDATE project_vulns pv SET next_remind_at = CASE WHEN `+remindable+`
			THEN GREATEST(COALESCE(pv.last_reminded_at, pv.alerted_at) + make_interval(days => w.remind_days), $2::timestamptz) END
		`+joinWS+` AND w.id = $1 AND pv.status = 'open' AND pv.alerted_at IS NOT NULL`, workspaceID, now)
	return err
}
