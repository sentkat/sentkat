package upload

// 실제 PostgreSQL 이 필요하다. SENTKAT_TEST_DATABASE_URL 이 없으면 건너뛴다.
// 이 테스트는 그 DB 의 테이블을 비우므로 테스트 전용 DB 를 쓴다.

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/token"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	url := os.Getenv("SENTKAT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SENTKAT_TEST_DATABASE_URL 이 없어 건너뜀")
	}
	conn, err := db.Open(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`TRUNCATE workspaces, users, packages RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

type fixture struct {
	h         *Handler
	r         *gin.Engine
	db        *sql.DB
	projectID int64
	tokenID   int64
	raw       string
	now       time.Time
}

func setup(t *testing.T) *fixture {
	conn := testDB(t)
	f := &fixture{db: conn, now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	must(t, conn.QueryRow(`INSERT INTO workspaces (name) VALUES ('w') RETURNING id`).Scan(new(int64)))
	must(t, conn.QueryRow(`INSERT INTO projects (workspace_id, alias) VALUES (1, '정산 배치') RETURNING id`).Scan(&f.projectID))
	f.tokenID, f.raw = f.issue(t, &[]time.Time{f.now.Add(180 * 24 * time.Hour)}[0])
	f.h = &Handler{DB: conn, BaseURL: "https://sentkat.example", Now: func() time.Time { return f.now }}
	gin.SetMode(gin.TestMode)
	f.r = gin.New()
	f.h.Register(f.r)
	return f
}

// issue 는 새 토큰을 발급한다. 실제 화면과 같이 이전 열린 토큰은 같은 트랜잭션에서 폐기한다.
func (f *fixture) issue(t *testing.T, expires *time.Time) (int64, string) {
	raw, hash := token.New(token.UploadPrefix)
	tx, err := f.db.Begin()
	must(t, err)
	_, err = tx.Exec(`UPDATE upload_tokens SET revoked_at = now() WHERE project_id = $1 AND revoked_at IS NULL`, f.projectID)
	must(t, err)
	var id int64
	must(t, tx.QueryRow(`INSERT INTO upload_tokens (project_id, token_hash, last4, expires_at) VALUES ($1, $2, $3, $4) RETURNING id`,
		f.projectID, hash, token.Last4(raw), expires).Scan(&id))
	must(t, tx.Commit())
	return id, raw
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func body(pkgs ...[3]string) []byte {
	type p struct {
		Eco     string `json:"eco"`
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var ps []p
	for _, x := range pkgs {
		ps = append(ps, p{x[0], x[1], x[2]})
	}
	b, _ := json.Marshal(map[string]any{"format": 1, "tool": "sentkat-uploader/test", "source": "gitlab-ci", "packages": ps})
	return b
}

func (f *fixture) post(raw string, b []byte, gz bool) (int, map[string]any) {
	var rd *bytes.Reader
	if gz {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		w.Write(b)
		w.Close()
		rd = bytes.NewReader(buf.Bytes())
	} else {
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/uploads", rd)
	if raw != "" {
		req.Header.Set("Authorization", "Bearer "+raw)
	}
	req.Header.Set("Content-Type", "application/json")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (f *fixture) count(t *testing.T, q string, args ...any) int {
	var n int
	must(t, f.db.QueryRow(q, args...).Scan(&n))
	return n
}

var log4j = [3]string{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"}
var django = [3]string{"PyPI", "Django", "4.2.7"}
var xnet = [3]string{"Go", "golang.org/x/net", "v0.17.0"}

func TestUploadStoresList(t *testing.T) {
	f := setup(t)
	code, out := f.post(f.raw, body(log4j, django, django, xnet), false)
	if code != 202 || out["packages"] != float64(3) || out["skipped"] != false {
		t.Fatalf("응답 %d %v", code, out)
	}
	if n := f.count(t, `SELECT count(*) FROM project_packages WHERE project_id = $1`, f.projectID); n != 3 {
		t.Fatalf("저장된 패키지 %d개, 기대 3개", n)
	}
	// 이름·버전 정리: PyPI 는 소문자, Go 는 v 제거
	if n := f.count(t, `SELECT count(*) FROM packages WHERE (ecosystem, name, version) IN (('PyPI','django','4.2.7'), ('Go','golang.org/x/net','0.17.0'))`); n != 2 {
		t.Fatalf("정리된 이름·버전이 %d개, 기대 2개", n)
	}
	var src sql.NullString
	must(t, f.db.QueryRow(`SELECT last_used_source FROM upload_tokens WHERE id = $1`, f.tokenID).Scan(&src))
	if src.String != "gitlab-ci" {
		t.Fatalf("보낸 곳 %q", src.String)
	}
}

func TestSameListIsSkipped(t *testing.T) {
	f := setup(t)
	f.post(f.raw, body(log4j, django), false)
	code, out := f.post(f.raw, body(django, log4j), true) // 순서가 달라도, gzip 이어도 같은 목록
	if code != 202 || out["skipped"] != true {
		t.Fatalf("같은 목록인데 건너뛰지 않음: %d %v", code, out)
	}
	code, out = f.post(f.raw, body(log4j), false)
	if code != 202 || out["skipped"] != false {
		t.Fatalf("목록이 바뀌었는데 건너뜀: %d %v", code, out)
	}
	if n := f.count(t, `SELECT count(*) FROM project_packages WHERE project_id = $1`, f.projectID); n != 1 {
		t.Fatalf("교체 후 패키지 %d개, 기대 1개", n)
	}
}

func TestRejectedTokens(t *testing.T) {
	f := setup(t)

	code, out := f.post("", body(log4j), false)
	if code != 401 || out["error"] != "token_invalid" {
		t.Fatalf("토큰 없음: %d %v", code, out)
	}
	code, out = f.post("skat_doesnotexist", body(log4j), false)
	if code != 401 || out["error"] != "token_invalid" || strings.Contains(fmt.Sprint(out["manage_url"]), "/projects/") {
		t.Fatalf("모르는 토큰은 프로젝트 주소를 알려 주면 안 됨: %d %v", code, out)
	}

	// 재발급하면 이전 토큰은 즉시 거절
	old := f.raw
	_, f.raw = f.issue(t, nil) // 무기한 토큰
	code, out = f.post(old, body(log4j), false)
	if code != 401 || out["error"] != "token_revoked" {
		t.Fatalf("폐기된 토큰: %d %v", code, out)
	}
	if code, _ := f.post(f.raw, body(log4j), false); code != 202 {
		t.Fatalf("새 무기한 토큰이 거절됨: %d", code)
	}

	// 만료 시각이 지나면 즉시 거절
	_, f.raw = f.issue(t, &[]time.Time{f.now.Add(time.Minute)}[0])
	f.now = f.now.Add(time.Minute)
	code, out = f.post(f.raw, body(log4j), false)
	if code != 401 || out["error"] != "token_expired" || out["manage_url"] != fmt.Sprintf("https://sentkat.example/ko/projects/%d", f.projectID) {
		t.Fatalf("만료된 토큰: %d %v", code, out)
	}
	if n := f.count(t, `SELECT rejected_count FROM upload_tokens WHERE token_hash = $1`, token.Hash(f.raw)); n != 1 {
		t.Fatalf("거절 횟수 %d, 기대 1", n)
	}
	if n := f.count(t, `SELECT count(*) FROM upload_tokens WHERE project_id = $1 AND revoked_at IS NULL`, f.projectID); n != 1 {
		t.Fatalf("열린 토큰 %d개, 기대 1개", n)
	}
}

func TestBadBodies(t *testing.T) {
	f := setup(t)
	cases := []struct {
		name string
		b    []byte
		code int
	}{
		{"JSON 아님", []byte("not json"), 400},
		{"format 다름", []byte(`{"format":2,"packages":[]}`), 400},
		{"지원 안 하는 생태계", body([3]string{"RubyGems", "rails", "7.0.0"}), 400},
		{"버전 비어 있음", body([3]string{"npm", "lodash", ""}), 400},
		{"이름 너무 김", body([3]string{"npm", strings.Repeat("a", 513), "1.0.0"}), 400},
		{"빈 목록", []byte(`{"format":1,"packages":[]}`), 400},
		{"목록 없음", []byte(`{"format":1}`), 400},
	}
	for _, c := range cases {
		if code, out := f.post(f.raw, c.b, false); code != c.code {
			t.Errorf("%s: %d %v, 기대 %d", c.name, code, out, c.code)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM uploads`); n != 0 {
		t.Fatalf("거절된 요청이 업로드로 기록됨: %d", n)
	}
}

func TestLimits(t *testing.T) {
	f := setup(t)

	// 패키지 20,000개는 받고 20,001개는 거절
	many := make([][3]string, MaxPackages+1)
	for i := range many {
		many[i] = [3]string{"npm", fmt.Sprintf("pkg-%d", i), "1.0.0"}
	}
	if code, out := f.post(f.raw, body(many[:MaxPackages]...), true); code != 202 {
		t.Fatalf("20,000개 거절됨: %d %v", code, out)
	}
	if code, _ := f.post(f.raw, body(many...), true); code != 413 {
		t.Fatalf("20,001개가 413 이 아님: %d", code)
	}
	// 압축하지 않은 4MB 초과 본문
	big := []byte(`{"format":1,"packages":[],"pad":"` + strings.Repeat("x", MaxBodyBytes) + `"}`)
	if code, _ := f.post(f.raw, big, false); code != 413 {
		t.Fatalf("4MB 초과가 413 이 아님: %d", code)
	}

	// 시간당 20회: 이미 1회 올렸으므로 19회 더 성공, 그다음 429
	for i := 0; i < MaxPerHour-1; i++ {
		if code, _ := f.post(f.raw, body(log4j), false); code != 202 {
			t.Fatalf("%d번째 업로드 거절: %d", i+2, code)
		}
	}
	if code, out := f.post(f.raw, body(log4j), false); code != 429 || out["error"] != "too_many_uploads" {
		t.Fatalf("21번째가 429 아님: %d %v", code, out)
	}
	// 한 시간이 지나면 다시 받음
	f.now = f.now.Add(time.Hour + time.Second)
	if code, _ := f.post(f.raw, body(log4j), false); code != 202 {
		t.Fatalf("한 시간 뒤에도 거절: %d", code)
	}
	// 업로드 기록은 30건까지만
	for i := 0; i < 15; i++ {
		f.post(f.raw, body(log4j), false)
	}
	if n := f.count(t, `SELECT count(*) FROM uploads WHERE project_id = $1`, f.projectID); n > KeepUploadsRows {
		t.Fatalf("업로드 기록 %d건, 최대 %d건", n, KeepUploadsRows)
	}
}
