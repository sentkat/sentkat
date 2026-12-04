package alert

// 실제 PostgreSQL 이 필요하다(SENTKAT_TEST_DATABASE_URL, 없으면 건너뜀). 이 DB 의 테이블은 비워진다.
// 흐름: 첫 대조 → 첫 대조 결과 메일 → KEV 로 새로 알림(두 프로젝트를 한 통으로) → 수정 버전 출시 → 7일 재알림
//       → 하루 한도 → 보류 기한 만료

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/kev"
	"github.com/sentkat/sentkat/internal/mail"
	"github.com/sentkat/sentkat/internal/osv"
	"github.com/sentkat/sentkat/internal/scan"
	"github.com/sentkat/sentkat/internal/vulndb"
)

const secret = "test-secret-test-secret-test-secret"

type fakeMailer struct {
	mu   sync.Mutex
	sent []mail.Message
}

func (f *fakeMailer) Send(_ context.Context, m mail.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, m)
	return nil
}

func (f *fakeMailer) take() []mail.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.sent
	f.sent = nil
	return out
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rec(t *testing.T, js string) osv.Record {
	t.Helper()
	r, err := osv.ParseRecord([]byte(js))
	must(t, err)
	return r
}

func setPackages(t *testing.T, conn *sql.DB, projectID int64, pkgs ...[3]string) {
	t.Helper()
	_, err := conn.Exec(`DELETE FROM project_packages WHERE project_id = $1`, projectID)
	must(t, err)
	for _, p := range pkgs {
		var id int64
		must(t, conn.QueryRow(`INSERT INTO packages (ecosystem, name, version) VALUES ($1, $2, $3)
			ON CONFLICT (ecosystem, name, version) DO UPDATE SET name = EXCLUDED.name RETURNING id`, p[0], p[1], p[2]).Scan(&id))
		_, err := conn.Exec(`INSERT INTO project_packages (project_id, package_id) VALUES ($1, $2)`, projectID, id)
		must(t, err)
	}
	_, err = conn.Exec(`UPDATE projects SET needs_scan = true WHERE id = $1`, projectID)
	must(t, err)
}

func bySubject(ms []mail.Message) map[string]mail.Message {
	out := map[string]mail.Message{}
	for _, m := range ms {
		out[m.To] = m
	}
	return out
}

func TestAlertFlow(t *testing.T) {
	url := os.Getenv("SENTKAT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SENTKAT_TEST_DATABASE_URL 이 없어 건너뜀")
	}
	ctx := context.Background()
	conn, err := db.Open(ctx, url)
	must(t, err)
	defer conn.Close()
	_, err = conn.Exec(`TRUNCATE workspaces, users, packages, vulnerabilities, sync_state, blocked_emails RESTART IDENTITY CASCADE`)
	must(t, err)

	now := time.Date(2026, 12, 1, 0, 13, 0, 0, time.UTC) // 서울 09:13
	clock := func() time.Time { return now }

	// 취약점: log4j(긴급), snakeyaml(높음, 같은 CVE 로 두 번호), report-lib(높음, 수정 버전 없음), lodash(보통)
	_, err = vulndb.Upsert(ctx, conn, []osv.Record{
		rec(t, `{"id":"GHSA-log4j","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2021-44228"],"database_specific":{"severity":"CRITICAL"},
			"affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},
			"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"fixed":"2.12.2"},{"introduced":"2.13.0"},{"fixed":"2.15.0"}]}]}]}`),
		rec(t, `{"id":"GHSA-snake","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2022-1471"],"database_specific":{"severity":"HIGH"},
			"affected":[{"package":{"ecosystem":"Maven","name":"org.yaml:snakeyaml"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`),
		rec(t, `{"id":"BIT-snake","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2022-1471"],"database_specific":{"severity":"HIGH"},
			"affected":[{"package":{"ecosystem":"Maven","name":"org.yaml:snakeyaml"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`),
		rec(t, `{"id":"GHSA-nofix","modified":"2026-11-01T00:00:00Z","database_specific":{"severity":"HIGH"},
			"affected":[{"package":{"ecosystem":"Maven","name":"com.example:report-lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`),
		// 등급이 어디에도 없는 것(알림, '등급 미지정')과, 등급 없는 번호지만 별칭 쪽이 보통인 것(알리지 않음)
		rec(t, `{"id":"GO-unrated","modified":"2026-11-01T00:00:00Z",
			"affected":[{"package":{"ecosystem":"Go","name":"golang.org/x/text"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.3.8"}]}]}]}`),
		rec(t, `{"id":"GO-twin","modified":"2026-11-01T00:00:00Z","aliases":["GHSA-twin"],
			"affected":[{"package":{"ecosystem":"Go","name":"golang.org/x/net"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.7.0"}]}]}]}`),
		rec(t, `{"id":"GHSA-twin","modified":"2026-11-01T00:00:00Z","database_specific":{"severity":"MODERATE"},
			"affected":[{"package":{"ecosystem":"Go","name":"golang.org/x/net"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.7.0"}]}]}]}`),
		rec(t, `{"id":"GHSA-lodash","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2020-8203"],"database_specific":{"severity":"MODERATE"},
			"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`),
	})
	must(t, err)

	// 프로젝트 둘, 참여 인원 셋(한국어 ops 는 둘 다, 영어 dev 는 정산 배치만, 수신 끊은 old)
	var p1, p2 int64
	must(t, conn.QueryRow(`INSERT INTO workspaces (name) VALUES ('w') RETURNING id`).Scan(new(int64)))
	must(t, conn.QueryRow(`INSERT INTO projects (workspace_id, alias) VALUES (1, '정산 배치') RETURNING id`).Scan(&p1))
	must(t, conn.QueryRow(`INSERT INTO projects (workspace_id, alias) VALUES (1, '결제 서버') RETURNING id`).Scan(&p2))
	var p3 int64
	must(t, conn.QueryRow(`INSERT INTO projects (workspace_id, alias) VALUES (1, '로그 수집') RETURNING id`).Scan(&p3))
	_, err = conn.Exec(`
		INSERT INTO channels (workspace_id, kind, email, lang, timezone, verified_at, unsubscribed_at) VALUES
		 (1, 'email', 'ops@example.com', 'ko', 'Asia/Seoul', now(), NULL),
		 (1, 'email', 'dev@example.com', 'en', 'UTC', now(), NULL),
		 (1, 'email', 'old@example.com', 'ko', 'Asia/Seoul', now(), now()),
		 (1, 'email', 'p3@example.com', 'ko', 'Asia/Seoul', now(), NULL);
		INSERT INTO project_channels (project_id, channel_id) VALUES (1, 1), (1, 2), (1, 3), (2, 1), (3, 4);`)
	must(t, err)
	setPackages(t, conn, p1,
		[3]string{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		[3]string{"Maven", "org.yaml:snakeyaml", "1.33"},
		[3]string{"Maven", "com.example:report-lib", "3.2.0"},
		[3]string{"npm", "lodash", "4.17.15"})
	setPackages(t, conn, p2, [3]string{"npm", "lodash", "4.17.15"})
	setPackages(t, conn, p3, [3]string{"Go", "golang.org/x/text", "v0.3.0"}, [3]string{"Go", "golang.org/x/net", "v0.1.0"})

	sc := &scan.Scanner{DB: conn, Now: clock}
	mailer := &fakeMailer{}
	b := &Builder{DB: conn, Secret: secret, Now: clock}
	d := &Dispatcher{DB: conn, Mailer: mailer, From: "Sentkat <alerts@sentkat.example>", BaseURL: "https://sentkat.example", Secret: secret, Now: clock}
	step := func() []mail.Message {
		t.Helper()
		_, err := sc.RunPending(ctx)
		must(t, err)
		_, err = b.Run(ctx)
		must(t, err)
		_, err = d.Run(ctx)
		must(t, err)
		return mailer.take()
	}

	// 1. 첫 대조: 결제 서버는 보통만 있어 메일 없음. 정산 배치는 ops·dev 에게 한 통씩, 수신 끊은 old 는 없음
	got := bySubject(step())
	if len(got) != 3 {
		t.Fatalf("첫 대조 메일 %d통, 기대 3통: %v", len(got), got)
	}
	// 등급 미지정은 알리고, 별칭 쪽에 등급(보통)이 있는 것은 알리지 않음
	p3m := got["p3@example.com"]
	if p3m.Subject != "[Sentkat] 등급 미지정 · 로그 수집 · 첫 대조 결과 긴급 0건, 높음 0건, 등급 미지정 1건" ||
		!strings.Contains(p3m.Text, "등급 미지정 1") || !strings.Contains(p3m.Text, "보통 이하 1") {
		t.Fatalf("등급 미지정 메일: %q\n%s", p3m.Subject, p3m.Text)
	}
	ops := got["ops@example.com"]
	if ops.Subject != "[Sentkat] 긴급 · 정산 배치 · 첫 대조 결과 긴급 1건, 높음 2건" {
		t.Fatalf("제목: %q", ops.Subject)
	}
	for _, want := range []string{"12월 1일 09:13 KST", "CVE-2021-44228", "현재 2.14.1 → 수정 버전 2.15.0", "Maven · org.apache.logging.log4j:log4j-core", "외 0건"} {
		if want == "외 0건" {
			if strings.Contains(ops.Text, want) {
				t.Errorf("10건이 안 되는데 '외 N건'이 있음")
			}
			continue
		}
		if !strings.Contains(ops.Text, want) {
			t.Errorf("본문에 %q 없음:\n%s", want, ops.Text)
		}
	}
	if !strings.Contains(ops.HTML, ">Maven</span>org.apache.logging.log4j:log4j-core") {
		t.Errorf("메일 HTML 에 생태계 표시가 없음")
	}
	if strings.Contains(ops.Text, "snakeyaml") {
		t.Errorf("첫 대조 메일은 긴급만 이름을 적음(높음은 건수만):\n%s", ops.Text)
	}
	if !strings.HasPrefix(ops.Headers["List-Unsubscribe"], "<https://sentkat.example/u/1/") {
		t.Errorf("수신 거부 헤더: %v", ops.Headers)
	}
	if dev := got["dev@example.com"]; dev.Subject != "[Sentkat] Critical · 정산 배치 · first check: 1 critical, 2 high" || !strings.Contains(dev.Text, "Dec 1, 00:13 UTC") {
		t.Fatalf("영어 메일: %q\n%s", dev.Subject, dev.Text)
	}
	// 같은 취약점 두 번호(GHSA-snake, BIT-snake)는 한 건으로 셈
	var linkCount int
	must(t, conn.QueryRow(`SELECT count(*) FROM alert_links`).Scan(&linkCount))
	if linkCount != 3 { // 정산 배치(ops, dev) + 로그 수집(p3)
		t.Fatalf("상세 링크 %d개, 기대 3개", linkCount)
	}

	// 다시 돌려도 새로 보낼 것 없음
	if ms := step(); len(ms) != 0 {
		t.Fatalf("같은 것을 다시 보냄: %v", ms)
	}

	// 2. lodash 가 KEV 에 오름 → 두 프로젝트 모두 새로 알림. ops 에게는 한 통으로 묶음
	feed := `{"vulnerabilities":[{"cveID":"CVE-2020-8203","dateAdded":"2026-12-01"}`
	for i := 0; i < 120; i++ {
		feed += fmt.Sprintf(`,{"cveID":"CVE-2000-%04d","dateAdded":"2020-01-01"}`, i)
	}
	feed += `]}`
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(feed)) }))
	defer kevSrv.Close()
	kr, err := (&kev.Syncer{DB: conn, URL: kevSrv.URL, Now: clock}).Sync(ctx)
	must(t, err)
	if kr.Marked != 1 {
		t.Fatalf("KEV 표시 %d건, 기대 1건", kr.Marked)
	}
	now = now.Add(time.Hour)
	got = bySubject(step())
	if len(got) != 2 {
		t.Fatalf("KEV 메일 %d통, 기대 2통", len(got))
	}
	if s := got["ops@example.com"].Subject; s != "[Sentkat] 긴급 · 정산 배치 외 1개 프로젝트 · 실제 공격 중 2건 포함, 신규 2건" {
		t.Fatalf("묶은 메일 제목: %q", s)
	}
	// 신규 알림 메일에는 이번에 알린 것만 적고, 이전부터 열려 있던 것은 적지 않는다
	if !strings.Contains(got["ops@example.com"].Text, "결제 서버") || strings.Contains(got["ops@example.com"].Text, "이전부터") {
		t.Fatalf("묶은 메일 본문:\n%s", got["ops@example.com"].Text)
	}

	// 3. report-lib 에 수정 버전이 나옴 → 수정 버전 출시 알림
	touched, err := vulndb.Upsert(ctx, conn, []osv.Record{rec(t, `{"id":"GHSA-nofix","modified":"2026-12-02T00:00:00Z","database_specific":{"severity":"HIGH"},
		"affected":[{"package":{"ecosystem":"Maven","name":"com.example:report-lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.2.1"}]}]}]}`)})
	must(t, err)
	_, err = vulndb.MarkProjects(ctx, conn, touched)
	must(t, err)
	now = now.Add(time.Hour)
	got = bySubject(step())
	if s := got["ops@example.com"].Subject; s != "[Sentkat] 수정 버전 출시 · 정산 배치 · com.example:report-lib 3.2.1" {
		t.Fatalf("수정 버전 출시 제목: %q (%d통)", s, len(got))
	}

	// 4. 7일 뒤 재알림: 긴급·KEV 만(log4j, lodash), 높음은 없음. 각자 알린 때부터 7일(lodash 는 1시간 늦게 알림)
	now = time.Date(2026, 12, 8, 0, 30, 0, 0, time.UTC)
	got = bySubject(step())
	if s := got["ops@example.com"].Subject; s != "[Sentkat] 긴급 7일째 · 정산 배치 · 수정 전 1건" {
		t.Fatalf("log4j 만 먼저 재알림: %q", s)
	}
	now = time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	got = bySubject(step())
	ops = got["ops@example.com"]
	if !strings.HasPrefix(ops.Subject, "[Sentkat] 긴급 7일째 · 정산 배치 외 1개 프로젝트") || strings.Contains(ops.Text, "snakeyaml") {
		t.Fatalf("재알림: %q\n%s", ops.Subject, ops.Text)
	}

	// 5. 하루 한도 1통: 두 사람 중 한 명만 보내고 나머지는 다음 날로
	_, err = conn.Exec(`UPDATE project_vulns SET next_remind_at = $1 WHERE next_remind_at IS NOT NULL`, now)
	must(t, err)
	d.DailyLimit = 1
	_, err = conn.Exec(`UPDATE outbox SET mail_id = NULL`) // 앞에서 보낸 것은 오늘 한도에서 빼고 시작
	must(t, err)
	if ms := step(); len(ms) != 1 {
		t.Fatalf("한도 1통인데 %d통", len(ms))
	}
	var postponed int
	must(t, conn.QueryRow(`SELECT count(*) FROM outbox WHERE sent_at IS NULL AND send_after = '2026-12-09T00:00:00Z'`).Scan(&postponed))
	if postponed != 1 {
		t.Fatalf("다음 날로 미룬 항목 %d개", postponed)
	}
	d.DailyLimit = 0

	// 6. 보류 기한이 지나면 다시 열림
	_, err = conn.Exec(`UPDATE project_vulns SET status = 'held', hold_reason = 'TLS 안 씀', hold_until = $1
		WHERE vuln_id = 'GHSA-snake'`, now.Add(-time.Minute))
	must(t, err)
	br, err := b.Run(ctx)
	must(t, err)
	if br.Unheld != 1 {
		t.Fatalf("다시 연 보류 %d건", br.Unheld)
	}
}

// 워크스페이스 알림 설정: 재알림 간격, 높음 재알림, 보통 이하 메일, 재알림 끄기
func TestAlertSettings(t *testing.T) {
	url := os.Getenv("SENTKAT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SENTKAT_TEST_DATABASE_URL 이 없어 건너뜀")
	}
	ctx := context.Background()
	conn, err := db.Open(ctx, url)
	must(t, err)
	defer conn.Close()
	_, err = conn.Exec(`TRUNCATE workspaces, users, packages, vulnerabilities, sync_state, blocked_emails RESTART IDENTITY CASCADE`)
	must(t, err)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	_, err = vulndb.Upsert(ctx, conn, []osv.Record{
		rec(t, `{"id":"GHSA-log4j","modified":"2026-11-01T00:00:00Z","database_specific":{"severity":"CRITICAL"},
			"affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"fixed":"2.15.0"}]}]}]}`),
		rec(t, `{"id":"GHSA-snake","modified":"2026-11-01T00:00:00Z","database_specific":{"severity":"HIGH"},
			"affected":[{"package":{"ecosystem":"Maven","name":"org.yaml:snakeyaml"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`),
		rec(t, `{"id":"GHSA-lodash","modified":"2026-11-01T00:00:00Z","database_specific":{"severity":"MODERATE"},
			"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`),
	})
	must(t, err)
	must(t, conn.QueryRow(`INSERT INTO workspaces (name, remind_days, remind_high, mail_lower) VALUES ('w', 3, true, true) RETURNING id`).Scan(new(int64)))
	var p int64
	must(t, conn.QueryRow(`INSERT INTO projects (workspace_id, alias) VALUES (1, '앱') RETURNING id`).Scan(&p))
	_, err = conn.Exec(`INSERT INTO channels (workspace_id, kind, email, lang, timezone, verified_at) VALUES (1, 'email', 'ops@example.com', 'ko', 'Asia/Seoul', now());
		INSERT INTO project_channels (project_id, channel_id) VALUES (1, 1);`)
	must(t, err)

	sc := &scan.Scanner{DB: conn, Now: clock}
	mailer := &fakeMailer{}
	b := &Builder{DB: conn, Secret: secret, Now: clock}
	d := &Dispatcher{DB: conn, Mailer: mailer, From: "Sentkat <alerts@sentkat.example>", BaseURL: "https://sentkat.example", Secret: secret, Now: clock}
	step := func() []mail.Message {
		t.Helper()
		_, err := sc.RunPending(ctx)
		must(t, err)
		_, err = b.Run(ctx)
		must(t, err)
		_, err = d.Run(ctx)
		must(t, err)
		return mailer.take()
	}

	// 첫 대조(log4j 만)
	setPackages(t, conn, p, [3]string{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"})
	if ms := step(); len(ms) != 1 {
		t.Fatalf("첫 대조 메일 %d통", len(ms))
	}
	// 1시간 뒤 높음·보통이 새로 걸림: 보통 이하도 메일로 받기를 켰으니 함께 알림
	now = now.Add(time.Hour)
	setPackages(t, conn, p, [3]string{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		[3]string{"Maven", "org.yaml:snakeyaml", "1.33"}, [3]string{"npm", "lodash", "4.17.15"})
	ms := step()
	if len(ms) != 1 || ms[0].Subject != "[Sentkat] 높음 · 앱 · 신규 2건" || !strings.Contains(ms[0].Text, "보통 이하 1") || !strings.Contains(ms[0].Text, "lodash") {
		t.Fatalf("보통 이하 메일: %d통 %v", len(ms), ms)
	}
	// 3일 간격 재알림: 긴급과 높음(높음 재알림 켬). 보통 이하는 재알림하지 않음
	now = time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)
	ms = step()
	if len(ms) != 1 || ms[0].Subject != "[Sentkat] 긴급 3일째 · 앱 · 수정 전 2건" || !strings.Contains(ms[0].Text, "snakeyaml") ||
		strings.Contains(ms[0].Text, "lodash") || !strings.Contains(ms[0].Text, "3일마다") {
		t.Fatalf("3일 재알림: %d통 %v", len(ms), ms)
	}
	// 재알림을 끄면 더 보내지 않음
	_, err = conn.Exec(`UPDATE workspaces SET remind_days = 0`)
	must(t, err)
	must(t, Reschedule(ctx, conn, 1, now))
	now = now.Add(10 * 24 * time.Hour)
	if ms := step(); len(ms) != 0 {
		t.Fatalf("재알림을 껐는데 %d통", len(ms))
	}
	var left int
	must(t, conn.QueryRow(`SELECT count(*) FROM project_vulns WHERE next_remind_at IS NOT NULL`).Scan(&left))
	if left != 0 {
		t.Fatalf("재알림 시각이 남은 항목 %d개", left)
	}
}
