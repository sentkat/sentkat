// Package kev 는 CISA KEV(실제 공격에 쓰이는 취약점 목록)를 받아 취약점에 표시한다.
// 피드: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
// 필드는 2026-11-30 에 직접 확인: vulnerabilities[].cveID, dateAdded
package kev

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Syncer struct {
	DB   *sql.DB
	URL  string
	HTTP *http.Client
	Now  func() time.Time
}

type Result struct {
	Total    int   // 피드의 CVE 수
	Marked   int64 // 우리 DB 에서 새로 KEV 가 된 취약점
	Unmarked int64 // 목록에서 빠진 것
}

func (s *Syncer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Syncer) Sync(ctx context.Context) (Result, error) {
	var res Result
	client := s.HTTP
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return res, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return res, s.fail(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return res, s.fail(ctx, fmt.Errorf("KEV 피드 HTTP %d", resp.StatusCode))
	}
	var feed struct {
		Vulnerabilities []struct {
			CveID     string `json:"cveID"`
			DateAdded string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&feed); err != nil {
		return res, s.fail(ctx, fmt.Errorf("KEV 피드 해석 실패: %w", err))
	}
	if len(feed.Vulnerabilities) < 100 {
		// 잘못 받은 피드로 기존 표시를 다 지우지 않게 막는다(2026-11-30 기준 1,808건).
		return res, s.fail(ctx, fmt.Errorf("KEV 피드가 너무 짧음: %d건", len(feed.Vulnerabilities)))
	}
	cves := make([]string, 0, len(feed.Vulnerabilities))
	dates := make([]string, 0, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		if v.CveID == "" {
			continue
		}
		cves = append(cves, v.CveID)
		dates = append(dates, v.DateAdded)
	}
	res.Total = len(cves)

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	// 취약점 ID 나 별칭이 KEV 의 CVE 와 같으면 표시
	r, err := tx.ExecContext(ctx, `
		WITH k AS (SELECT cve, NULLIF(added, '')::date AS added FROM unnest($1::text[], $2::text[]) AS k(cve, added)),
		hit AS (
			SELECT v.id, min(k.added) AS added
			FROM vulnerabilities v JOIN k ON v.id = k.cve OR v.aliases @> ARRAY[k.cve]
			GROUP BY v.id)
		UPDATE vulnerabilities v SET kev = true, kev_added_on = hit.added
		FROM hit WHERE v.id = hit.id AND NOT v.kev`, cves, dates)
	if err != nil {
		return res, err
	}
	res.Marked, _ = r.RowsAffected()
	r, err = tx.ExecContext(ctx, `
		UPDATE vulnerabilities v SET kev = false, kev_added_on = NULL
		WHERE v.kev AND NOT (v.id = ANY($1::text[]) OR v.aliases && $1::text[])`, cves)
	if err != nil {
		return res, err
	}
	res.Unmarked, _ = r.RowsAffected()
	// 새로 KEV 가 된 항목의 재알림 시각은 알림 쪽(alert.Builder)이 워크스페이스 설정에 맞춰 잡는다.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO sync_state (source, cursor, last_success_at, last_error) VALUES ('kev', $1, now(), NULL)
		ON CONFLICT (source) DO UPDATE SET cursor = EXCLUDED.cursor, last_success_at = now(), last_error = NULL`,
		fmt.Sprint(res.Total)); err != nil {
		return res, err
	}
	return res, tx.Commit()
}

func (s *Syncer) fail(ctx context.Context, e error) error {
	s.DB.ExecContext(ctx, `
		INSERT INTO sync_state (source, last_error) VALUES ('kev', $1)
		ON CONFLICT (source) DO UPDATE SET last_error = EXCLUDED.last_error`, e.Error())
	return e
}
