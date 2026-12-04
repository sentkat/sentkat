package vulndb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"

	"github.com/sentkat/sentkat/internal/db"
)

// 처음에는 OSV 에서 받아 저장, 다음에는 저장본, 원문이 바뀌면 다시 받음, OSV 가 안 되면 빈 결과.
func TestDetails(t *testing.T) {
	url := os.Getenv("SENTKAT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SENTKAT_TEST_DATABASE_URL 이 없어 건너뜀")
	}
	ctx := context.Background()
	conn, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Exec(`TRUNCATE vulnerabilities CASCADE;
		INSERT INTO vulnerabilities (id, severity, modified) VALUES ('GHSA-x', 'high', '2026-11-01')`); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	body := `{"id":"GHSA-x","details":"Line one.\n\nLine two.","references":[{"type":"ADVISORY","url":"https://example.com/a"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/npm/GHSA-x.json" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		w.Write([]byte(body))
	}))
	d := &Details{DB: conn, BaseURL: srv.URL}
	want := []Want{{Eco: "npm", ID: "GHSA-x"}}

	got := d.Get(ctx, want)["GHSA-x"]
	if got.Details != "Line one.\n\nLine two." || len(got.Refs) != 1 || got.Refs[0].URL != "https://example.com/a" || hits.Load() != 1 {
		t.Fatalf("처음 받기: %+v (요청 %d)", got, hits.Load())
	}
	if got := d.Get(ctx, want)["GHSA-x"]; got.Details == "" || hits.Load() != 1 {
		t.Fatalf("저장본을 쓰지 않음 (요청 %d)", hits.Load())
	}
	body = `{"id":"GHSA-x","details":"Updated."}`
	if _, err := conn.Exec(`UPDATE vulnerabilities SET modified = '2026-11-20' WHERE id = 'GHSA-x'`); err != nil {
		t.Fatal(err)
	}
	if got := d.Get(ctx, want)["GHSA-x"]; got.Details != "Updated." || hits.Load() != 2 {
		t.Fatalf("원문이 바뀌었는데 다시 받지 않음: %+v (요청 %d)", got, hits.Load())
	}
	srv.Close()
	if _, err := conn.Exec(`UPDATE vulnerabilities SET modified = '2026-11-30' WHERE id = 'GHSA-x'`); err != nil {
		t.Fatal(err)
	}
	if got := d.Get(ctx, want); len(got) != 0 {
		t.Fatalf("OSV 가 안 될 때는 빈 결과여야 함: %+v", got)
	}
	if got := (*Details)(nil).Get(ctx, want); len(got) != 0 {
		t.Fatal("Details 가 없을 때는 빈 결과")
	}
}
