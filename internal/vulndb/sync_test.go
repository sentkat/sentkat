package vulndb

// 실제 PostgreSQL 과 가짜 OSV 서버로 처음 적재 → 대조 → 변경분 수신 → 다시 대조 흐름을 확인한다.
// SENTKAT_TEST_DATABASE_URL 이 없으면 건너뛴다. 이 DB 의 테이블은 비워진다.

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/scan"
)

type fakeOSV struct {
	mu    sync.Mutex
	files map[string][]byte             // 경로 -> 내용
	recs  map[string]map[string]fakeRec // 생태계 -> ID -> 항목
	srv   *httptest.Server
}

type fakeRec struct {
	modified time.Time
	json     string
}

func newFakeOSV() *fakeOSV {
	f := &fakeOSV{files: map[string][]byte{}, recs: map[string]map[string]fakeRec{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		b, ok := f.files[r.URL.Path]
		f.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b)) // Range 요청 지원
	}))
	return f
}

// put 은 항목을 넣고 all.zip, modified_id.csv, {ID}.json 을 다시 만든다.
func (f *fakeOSV) put(t *testing.T, eco, id string, modified time.Time, body string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recs[eco] == nil {
		f.recs[eco] = map[string]fakeRec{}
	}
	js := fmt.Sprintf(`{"id": %q, "modified": %q, %s}`, id, modified.Format(time.RFC3339Nano), body)
	f.recs[eco][id] = fakeRec{modified, js}
	f.files["/"+eco+"/"+id+".json"] = []byte(js)

	type line struct {
		t  time.Time
		id string
	}
	var lines []line
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for rid, r := range f.recs[eco] {
		lines = append(lines, line{r.modified, rid})
		w, _ := zw.Create(rid + ".json")
		w.Write([]byte(r.json))
	}
	zw.Close()
	f.files["/"+eco+"/all.zip"] = zbuf.Bytes()
	sort.Slice(lines, func(i, j int) bool { return lines[i].t.After(lines[j].t) })
	var csv strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&csv, "%s,%s\n", l.t.Format(time.RFC3339Nano), l.id)
	}
	f.files["/"+eco+"/modified_id.csv"] = []byte(csv.String())
}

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
	if _, err := conn.Exec(`TRUNCATE workspaces, users, packages, vulnerabilities, sync_state RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func setPackages(t *testing.T, conn *sql.DB, projectID int64, pkgs ...[3]string) {
	t.Helper()
	_, err := conn.Exec(`DELETE FROM project_packages WHERE project_id = $1`, projectID)
	must(t, err)
	for _, p := range pkgs {
		var id int64
		must(t, conn.QueryRow(`
			INSERT INTO packages (ecosystem, name, version) VALUES ($1, $2, $3)
			ON CONFLICT (ecosystem, name, version) DO UPDATE SET name = EXCLUDED.name RETURNING id`, p[0], p[1], p[2]).Scan(&id))
		_, err := conn.Exec(`INSERT INTO project_packages (project_id, package_id) VALUES ($1, $2)`, projectID, id)
		must(t, err)
	}
	_, err = conn.Exec(`UPDATE projects SET needs_scan = true WHERE id = $1`, projectID)
	must(t, err)
}

type pv struct {
	vuln, version, status, foundBy string
	remind                         bool
}

func projectVulns(t *testing.T, conn *sql.DB, projectID int64) map[string]pv {
	t.Helper()
	rows, err := conn.Query(`
		SELECT v.vuln_id, p.version, v.status, v.found_by, v.next_remind_at IS NOT NULL
		FROM project_vulns v JOIN packages p ON p.id = v.package_id WHERE v.project_id = $1`, projectID)
	must(t, err)
	defer rows.Close()
	out := map[string]pv{}
	for rows.Next() {
		var x pv
		must(t, rows.Scan(&x.vuln, &x.version, &x.status, &x.foundBy, &x.remind))
		out[x.vuln+"@"+x.version] = x
	}
	return out
}

func TestSyncAndScan(t *testing.T) {
	conn := testDB(t)
	ctx := context.Background()
	osvSrv := newFakeOSV()
	defer osvSrv.srv.Close()
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

	osvSrv.put(t, "Maven", "GHSA-log4j", t0, `"aliases": ["CVE-2021-44228"], "database_specific": {"severity": "CRITICAL"},
		"affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
		"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}]}]`)
	osvSrv.put(t, "PyPI", "PYSEC-django", t0.Add(time.Hour), `"database_specific": {"severity": "HIGH"},
		"affected": [{"package": {"ecosystem": "PyPI", "name": "Django"},
		"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "4.2"}, {"fixed": "4.2.8"}]}]}]`)
	osvSrv.put(t, "npm", "MAL-evil", t0, `"affected": [{"package": {"ecosystem": "npm", "name": "evil-pkg"},
		"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]`)
	osvSrv.put(t, "Go", "GO-withdrawn", t0, `"withdrawn": "2026-10-01T00:00:00Z",
		"affected": [{"package": {"ecosystem": "Go", "name": "golang.org/x/net"},
		"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]`)

	var projectID int64
	must(t, conn.QueryRow(`INSERT INTO workspaces (name) VALUES ('w') RETURNING id`).Scan(new(int64)))
	must(t, conn.QueryRow(`INSERT INTO projects (workspace_id, alias) VALUES (1, 'p') RETURNING id`).Scan(&projectID))
	setPackages(t, conn, projectID,
		[3]string{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		[3]string{"PyPI", "django", "4.2.7"},
		[3]string{"npm", "lodash", "4.17.21"},
		[3]string{"Go", "golang.org/x/net", "0.17.0"})
	_, err := conn.Exec(`UPDATE projects SET needs_scan = false`)
	must(t, err)

	syncer := &Syncer{DB: conn, BaseURL: osvSrv.srv.URL}
	now := t0.Add(24 * time.Hour)
	sc := &scan.Scanner{DB: conn, Now: func() time.Time { return now }}

	// 1. 처음 적재: 4개 생태계, 그 패키지를 쓰는 프로젝트에 표시
	for _, eco := range []string{"Maven", "PyPI", "npm", "Go"} {
		res, err := syncer.Sync(ctx, eco)
		must(t, err)
		if !res.Initial || res.Records != 1 {
			t.Fatalf("%s 처음 적재 결과 %+v", eco, res)
		}
	}
	if n, _ := sc.RunPending(ctx); n != 1 {
		t.Fatalf("대조한 프로젝트 %d개, 기대 1개", n)
	}
	got := projectVulns(t, conn, projectID)
	if len(got) != 2 || got["GHSA-log4j@2.14.1"].foundBy != "first" || !got["GHSA-log4j@2.14.1"].remind ||
		got["PYSEC-django@4.2.7"].remind {
		t.Fatalf("첫 대조 결과가 다름(철회된 항목은 빠져야 함): %+v", got)
	}

	// 2. 변경분: npm 에 새 취약점. 바뀐 것만 받고 그 패키지를 쓰는 프로젝트만 다시 대조
	osvSrv.put(t, "npm", "GHSA-lodash", t0.Add(48*time.Hour), `"database_specific": {"severity": "HIGH"},
		"affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
		"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.22"}]}]}]`)
	res, err := syncer.Sync(ctx, "npm")
	must(t, err)
	if res.Initial || res.Records != 1 || res.Marked != 1 {
		t.Fatalf("npm 변경분 결과 %+v", res)
	}
	sc.RunPending(ctx)
	got = projectVulns(t, conn, projectID)
	if got["GHSA-lodash@4.17.21"].foundBy != "new" || got["GHSA-lodash@4.17.21"].status != "open" {
		t.Fatalf("새로 걸린 것이 new 로 들어가야 함: %+v", got)
	}

	// 바뀐 것이 없으면 아무것도 받지 않음
	res, err = syncer.Sync(ctx, "npm")
	must(t, err)
	if res.Records != 0 || res.Marked != 0 {
		t.Fatalf("바뀐 것이 없는데 받음: %+v", res)
	}

	// 3. 철회되면 해결로
	osvSrv.put(t, "PyPI", "PYSEC-django", t0.Add(72*time.Hour), `"withdrawn": "2026-11-03T00:00:00Z",
		"affected": [{"package": {"ecosystem": "PyPI", "name": "Django"},
		"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "4.2"}, {"fixed": "4.2.8"}]}]}]`)
	_, err = syncer.Sync(ctx, "PyPI")
	must(t, err)
	sc.RunPending(ctx)
	if s := projectVulns(t, conn, projectID)["PYSEC-django@4.2.7"].status; s != "resolved" {
		t.Fatalf("철회된 취약점 상태 %q, 기대 resolved", s)
	}

	// 4. 고친 버전으로 올리면 해결, 다시 내리면 다시 열림
	setPackages(t, conn, projectID, [3]string{"Maven", "org.apache.logging.log4j:log4j-core", "2.17.1"}, [3]string{"npm", "lodash", "4.17.21"})
	sc.RunPending(ctx)
	if s := projectVulns(t, conn, projectID)["GHSA-log4j@2.14.1"].status; s != "resolved" {
		t.Fatalf("올린 뒤 상태 %q", s)
	}
	setPackages(t, conn, projectID, [3]string{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"}, [3]string{"npm", "lodash", "4.17.21"})
	r, err := sc.ScanProject(ctx, projectID)
	must(t, err)
	if r.Reopened != 1 || r.First {
		t.Fatalf("다시 내리면 다시 열려야 함: %+v", r)
	}
	if fb := projectVulns(t, conn, projectID)["GHSA-log4j@2.14.1"].foundBy; fb != "first" {
		t.Fatalf("다시 열린 것은 처음 찾은 기록을 유지: %q", fb)
	}

	// 악성 패키지가 들어오면 긴급(재알림 시각 있음)
	setPackages(t, conn, projectID, [3]string{"npm", "evil-pkg", "1.0.0"})
	sc.RunPending(ctx)
	if x := projectVulns(t, conn, projectID)["MAL-evil@1.0.0"]; x.status != "open" || !x.remind {
		t.Fatalf("악성 패키지: %+v", x)
	}
}

// 변경 목록이 한 번에 받는 크기(256KB)보다 길면 더 크게 다시 받는다.
func TestChangedIDsGrowsRange(t *testing.T) {
	osvSrv := newFakeOSV()
	defer osvSrv.srv.Close()
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var csv strings.Builder
	const n = 12000 // 한 줄 약 33바이트 → 약 400KB
	for i := n; i > 0; i-- {
		fmt.Fprintf(&csv, "%s,GHSA-%06d\n", t0.Add(time.Duration(i)*time.Second).Format(time.RFC3339Nano), i)
	}
	fmt.Fprintf(&csv, "%s,GHSA-old\n", t0.Format(time.RFC3339Nano))
	osvSrv.files["/npm/modified_id.csv"] = []byte(csv.String())
	if len(csv.String()) < 300<<10 {
		t.Fatalf("시험용 파일이 너무 작음: %d", len(csv.String()))
	}

	s := &Syncer{BaseURL: osvSrv.srv.URL}
	ids, latest, err := s.changedIDs(context.Background(), "npm", t0)
	must(t, err)
	if len(ids) != n || !latest.Equal(t0.Add(n*time.Second)) {
		t.Fatalf("바뀐 ID %d개(기대 %d), 최신 %v", len(ids), n, latest)
	}
	// 커서가 가까우면 앞부분만 읽고 멈춘다
	ids, _, err = s.changedIDs(context.Background(), "npm", t0.Add((n-3)*time.Second))
	must(t, err)
	if len(ids) != 3 {
		t.Fatalf("커서 이후 3개여야 함: %d", len(ids))
	}
}
