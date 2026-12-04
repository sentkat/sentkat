// Package cleanup 은 끝난 기록을 지운다(1시간마다).
//
//   - 확인하지 않은 참여 인원: 확인 링크(7일)가 끝났고 새로 보낸 링크도 없으면 주소와 프로젝트 연결을 지운다.
//   - 로그아웃했거나 기간이 끝난 세션.
//   - 1년이 지난 프로젝트 기록.
package cleanup

import (
	"context"
	"database/sql"
	"time"

	"github.com/sentkat/sentkat/internal/history"
)

type Result struct {
	Channels, Sessions, Events int64
}

func Run(ctx context.Context, db *sql.DB, now time.Time) (Result, error) {
	var r Result
	steps := []struct {
		dst *int64
		q   string
		arg time.Time
	}{
		{&r.Channels, `
			DELETE FROM channels c WHERE c.kind = 'email' AND c.verified_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM channel_verifications v WHERE v.channel_id = c.id
				AND v.used_at IS NULL AND v.invalidated_at IS NULL AND v.expires_at > $1)`, now},
		{&r.Sessions, `DELETE FROM sessions WHERE revoked_at IS NOT NULL OR expires_at < $1`, now},
		{&r.Events, `DELETE FROM project_events WHERE at < $1`, now.Add(-history.Keep)},
	}
	for _, s := range steps {
		res, err := db.ExecContext(ctx, s.q, s.arg)
		if err != nil {
			return r, err
		}
		if *s.dst, err = res.RowsAffected(); err != nil {
			return r, err
		}
	}
	return r, nil
}
