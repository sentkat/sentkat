package vulndb

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/sentkat/sentkat/internal/osv"
)

// Details 는 라이브러리 상세 화면에 쓸 설명문과 참고 링크를 돌려준다.
// 저장해 둔 것이 없거나 원문이 바뀌었으면(vulnerabilities.modified 가 다르면) OSV 에서 받아 저장한다.
// OSV 에 닿지 못하면 그 항목은 빼고 돌려준다(화면은 한 줄 요약만 보여 준다).
type Details struct {
	DB      *sql.DB
	BaseURL string // 비우면 DefaultBaseURL
	HTTP    *http.Client
	Log     *slog.Logger
}

// Want 는 받을 항목. 원문은 생태계 폴더 아래에 있다({BaseURL}/{Eco}/{ID}.json).
type Want struct{ Eco, ID string }

const (
	detailsTimeout  = 5 * time.Second
	detailsParallel = 8
)

func (d *Details) Get(ctx context.Context, want []Want) map[string]osv.Detail {
	out := map[string]osv.Detail{}
	if d == nil || len(want) == 0 {
		return out
	}
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	ids := make([]string, len(want))
	for i, w := range want {
		ids[i] = w.ID
	}
	idsJSON, _ := json.Marshal(ids)
	rows, err := d.DB.QueryContext(ctx, `
		SELECT vd.vuln_id, vd.details, vd.refs FROM vuln_details vd JOIN vulnerabilities v ON v.id = vd.vuln_id
		WHERE vd.vuln_id IN (SELECT jsonb_array_elements_text($1::jsonb)) AND vd.modified = v.modified`, string(idsJSON))
	if err != nil {
		log.Warn("저장한 설명을 읽지 못함", "err", err)
		return out
	}
	for rows.Next() {
		var id string
		var det osv.Detail
		var refs []byte
		if err := rows.Scan(&id, &det.Details, &refs); err != nil {
			break
		}
		json.Unmarshal(refs, &det.Refs)
		out[id] = det
	}
	rows.Close()

	var missing []Want
	for _, w := range want {
		if _, ok := out[w.ID]; !ok {
			missing = append(missing, w)
		}
	}
	if len(missing) == 0 {
		return out
	}
	base := d.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	client := d.HTTP
	if client == nil {
		client = &http.Client{Timeout: detailsTimeout}
	}
	fctx, cancel := context.WithTimeout(ctx, detailsTimeout)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, detailsParallel)
	for _, w := range missing {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			det, err := fetchDetail(fctx, client, fmt.Sprintf("%s/%s/%s.json", base, w.Eco, w.ID))
			if err != nil {
				log.Warn("OSV 설명을 받지 못함", "id", w.ID, "err", err)
				return
			}
			refs, _ := json.Marshal(det.Refs)
			if _, err := d.DB.ExecContext(ctx, `
				INSERT INTO vuln_details (vuln_id, details, refs, modified, fetched_at)
				SELECT id, $2, $3, modified, now() FROM vulnerabilities WHERE id = $1
				ON CONFLICT (vuln_id) DO UPDATE SET details = EXCLUDED.details, refs = EXCLUDED.refs,
					modified = EXCLUDED.modified, fetched_at = EXCLUDED.fetched_at`, w.ID, det.Details, string(refs)); err != nil {
				log.Warn("설명을 저장하지 못함", "id", w.ID, "err", err)
			}
			mu.Lock()
			out[w.ID] = det
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func fetchDetail(ctx context.Context, client *http.Client, url string) (osv.Detail, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return osv.Detail{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return osv.Detail{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return osv.Detail{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return osv.Detail{}, err
	}
	return osv.ParseDetail(b)
}
