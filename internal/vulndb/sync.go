package vulndb

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sentkat/sentkat/internal/osv"
)

// DefaultBaseURL 은 OSV 가 생태계별 전체 데이터와 변경 목록을 올려 두는 곳.
//
//	{base}/{생태계}/all.zip            전체 항목
//	{base}/{생태계}/modified_id.csv    "수정시각,ID" 줄, 최근 수정 순
//	{base}/{생태계}/{ID}.json          항목 하나
const DefaultBaseURL = "https://osv-vulnerabilities.storage.googleapis.com"

const batchSize = 2000

type Syncer struct {
	DB      *sql.DB
	BaseURL string
	HTTP    *http.Client
	Log     *slog.Logger
}

func (s *Syncer) client() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

func (s *Syncer) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func source(eco string) string { return "osv:" + eco }

// Result 는 한 번 동기화한 결과.
type Result struct {
	Initial  bool  // 처음 적재였는지
	Records  int   // 저장한 항목 수
	Marked   int64 // 다시 대조하라고 표시한 프로젝트 수
	Duration time.Duration
}

// Sync 는 처음이면 전체를 적재하고, 아니면 지난번 이후 바뀐 항목만 받는다.
func (s *Syncer) Sync(ctx context.Context, eco string) (Result, error) {
	start := time.Now()
	cursor, err := s.cursor(ctx, eco)
	if err != nil {
		return Result{}, err
	}
	var res Result
	if cursor.IsZero() {
		res, err = s.initial(ctx, eco)
	} else {
		res, err = s.incremental(ctx, eco, cursor)
	}
	res.Duration = time.Since(start)
	if err != nil {
		s.saveError(ctx, eco, err)
		return res, err
	}
	return res, nil
}

func (s *Syncer) cursor(ctx context.Context, eco string) (time.Time, error) {
	var c sql.NullString
	err := s.DB.QueryRowContext(ctx, `SELECT cursor FROM sync_state WHERE source = $1`, source(eco)).Scan(&c)
	if errors.Is(err, sql.ErrNoRows) || !c.Valid || c.String == "" {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, c.String)
}

func (s *Syncer) saveCursor(ctx context.Context, eco string, t time.Time) error {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO sync_state (source, cursor, last_success_at, last_error) VALUES ($1, $2, now(), NULL)
		ON CONFLICT (source) DO UPDATE SET cursor = EXCLUDED.cursor, last_success_at = now(), last_error = NULL`,
		source(eco), t.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Syncer) saveError(ctx context.Context, eco string, e error) {
	_, err := s.DB.ExecContext(ctx, `
		INSERT INTO sync_state (source, last_error) VALUES ($1, $2)
		ON CONFLICT (source) DO UPDATE SET last_error = EXCLUDED.last_error`, source(eco), e.Error())
	if err != nil {
		s.log().Error("동기화 오류 기록 실패", "eco", eco, "err", err)
	}
}

func (s *Syncer) get(ctx context.Context, url string, rng string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if rng != "" {
		req.Header.Set("Range", rng)
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return resp, nil
}

// initial 은 all.zip 을 임시 파일로 받아 전부 저장한다.
// 커서는 받은 항목 중 가장 늦은 수정 시각. 받는 사이 바뀐 것은 다음 변경분에서 잡힌다.
func (s *Syncer) initial(ctx context.Context, eco string) (Result, error) {
	res := Result{Initial: true}
	resp, err := s.get(ctx, fmt.Sprintf("%s/%s/all.zip", s.BaseURL, eco), "")
	if err != nil {
		return res, err
	}
	f, err := os.CreateTemp("", "sentkat-osv-*.zip")
	if err != nil {
		resp.Body.Close()
		return res, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, resp.Body)
	resp.Body.Close()
	if err != nil {
		return res, err
	}
	zr, err := zip.NewReader(f, n)
	if err != nil {
		return res, err
	}

	var (
		latest  time.Time
		batch   []osv.Record
		touched = map[PkgKey]bool{}
		bad     int
	)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		t, err := Upsert(ctx, s.DB, batch)
		if err != nil {
			return err
		}
		for k := range t {
			touched[k] = true
		}
		res.Records += len(batch)
		batch = batch[:0]
		return nil
	}
	for _, zf := range zr.File {
		if !strings.HasSuffix(zf.Name, ".json") {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return res, err
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return res, err
		}
		rec, err := osv.ParseRecord(b)
		if err != nil {
			bad++
			continue
		}
		if rec.Modified.After(latest) {
			latest = rec.Modified
		}
		batch = append(batch, rec)
		if len(batch) >= batchSize {
			if err := flush(); err != nil {
				return res, err
			}
		}
	}
	if err := flush(); err != nil {
		return res, err
	}
	if bad > 0 {
		s.log().Warn("OSV 항목 해석 실패", "eco", eco, "count", bad)
	}
	if res.Marked, err = MarkProjects(ctx, s.DB, touched); err != nil {
		return res, err
	}
	return res, s.saveCursor(ctx, eco, latest)
}

// incremental 은 modified_id.csv 의 앞부분만 받아 커서 이후 바뀐 항목을 찾는다.
// 파일은 최근 수정 순이라, 커서보다 오래된 줄이 나오면 멈춘다.
func (s *Syncer) incremental(ctx context.Context, eco string, cursor time.Time) (Result, error) {
	var res Result
	ids, latest, err := s.changedIDs(ctx, eco, cursor)
	if err != nil {
		return res, err
	}
	touched := map[PkgKey]bool{}
	var batch []osv.Record
	for i, id := range ids {
		resp, err := s.get(ctx, fmt.Sprintf("%s/%s/%s.json", s.BaseURL, eco, id), "")
		if err != nil {
			return res, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if err != nil {
			return res, err
		}
		rec, err := osv.ParseRecord(b)
		if err != nil {
			s.log().Warn("OSV 항목 해석 실패", "id", id, "err", err)
			continue
		}
		batch = append(batch, rec)
		if len(batch) >= batchSize || i == len(ids)-1 {
			t, err := Upsert(ctx, s.DB, batch)
			if err != nil {
				return res, err
			}
			for k := range t {
				touched[k] = true
			}
			res.Records += len(batch)
			batch = batch[:0]
		}
	}
	if res.Marked, err = MarkProjects(ctx, s.DB, touched); err != nil {
		return res, err
	}
	if latest.After(cursor) {
		return res, s.saveCursor(ctx, eco, latest)
	}
	return res, s.saveCursor(ctx, eco, cursor) // 바뀐 것이 없어도 마지막 성공 시각은 갱신
}

func (s *Syncer) changedIDs(ctx context.Context, eco string, cursor time.Time) ([]string, time.Time, error) {
	url := fmt.Sprintf("%s/%s/modified_id.csv", s.BaseURL, eco)
	for size := int64(256 << 10); ; size *= 4 {
		resp, err := s.get(ctx, url, fmt.Sprintf("bytes=0-%d", size-1))
		if err != nil {
			return nil, time.Time{}, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, size+1))
		partial := resp.StatusCode == http.StatusPartialContent && int64(len(body)) >= size
		resp.Body.Close()
		if err != nil {
			return nil, time.Time{}, err
		}
		if partial {
			// 잘린 마지막 줄은 버린다.
			if i := bytes.LastIndexByte(body, '\n'); i >= 0 {
				body = body[:i+1]
			}
		}
		var (
			ids     []string
			latest  time.Time
			reached bool
			seen    = map[string]bool{}
		)
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			ts, id, ok := strings.Cut(strings.TrimSpace(sc.Text()), ",")
			if !ok {
				continue
			}
			t, err := time.Parse(time.RFC3339Nano, ts)
			if err != nil {
				continue
			}
			if !t.After(cursor) {
				reached = true
				break
			}
			if t.After(latest) {
				latest = t
			}
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		if reached || !partial {
			return ids, latest, nil
		}
	}
}
