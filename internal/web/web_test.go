package web

// 실제 PostgreSQL 이 필요하다(SENTKAT_TEST_DATABASE_URL, 없으면 건너뜀). 이 DB 의 테이블은 비워진다.

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/alert"
	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/mail"
	"github.com/sentkat/sentkat/internal/upload"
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

func (f *fakeMailer) last(t *testing.T, to string) mail.Message {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.sent) - 1; i >= 0; i-- {
		if f.sent[i].To == to {
			return f.sent[i]
		}
	}
	t.Fatalf("%s 로 간 메일이 없음", to)
	return mail.Message{}
}

func (f *fakeMailer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

type client struct {
	t    *testing.T
	base string
	http *http.Client
}

func newClient(t *testing.T, base string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{t: t, base: base, http: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *client) do(method, path string, form url.Values, origin bool) (int, string, string) {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, c.base+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin {
		req.Header.Set("Origin", "https://sentkat.example")
	}
	req.Header.Set("Accept-Language", "ko-KR,ko;q=0.9,en;q=0.8")
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Location"), string(b)
}

func (c *client) get(path string) (int, string, string) { return c.do("GET", path, nil, false) }
func (c *client) post(path string, f url.Values) (int, string, string) {
	return c.do("POST", path, f, true)
}

var linkRe = regexp.MustCompile(`https://sentkat\.example(/[lc]/[a-z0-9_]+)`)

// login 은 아이디·비밀번호로 로그인한다.
func (c *client) login(t *testing.T, username, password string) {
	t.Helper()
	if code, loc, _ := c.post("/ko/login", url.Values{"username": {username}, "password": {password}, "tz": {"Asia/Seoul"}}); code != 303 {
		t.Fatalf("%s 로그인 %d %s", username, code, loc)
	}
}

// addUser 는 관리자로 임시 비밀번호 계정을 만들고, 그 사람으로 로그인해 비밀번호를 바꾼 클라이언트를 돌려준다.
func addUser(t *testing.T, admin *client, base, username, email, password string) *client {
	t.Helper()
	if _, loc, _ := admin.post("/settings/users", url.Values{"username": {username}, "email": {email}, "password": {"temporary-pw-1"}}); loc != "/ko/settings/users?done=added" {
		t.Fatalf("%s 추가: %q", username, loc)
	}
	c := newClient(t, base)
	c.login(t, username, "temporary-pw-1")
	if _, loc, _ := c.post("/account/password", url.Values{"current": {"temporary-pw-1"}, "new": {password}, "confirm": {password}}); loc != "/ko/settings/account?pw=ok" {
		t.Fatalf("%s 비밀번호 바꾸기: %q", username, loc)
	}
	return c
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestWebFlow(t *testing.T) {
	dbURL := os.Getenv("SENTKAT_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("SENTKAT_TEST_DATABASE_URL 이 없어 건너뜀")
	}
	ctx := context.Background()
	conn, err := db.Open(ctx, dbURL)
	must(t, err)
	defer conn.Close()
	_, err = conn.Exec(`TRUNCATE workspaces, users, packages, vulnerabilities, blocked_emails RESTART IDENTITY CASCADE`)
	must(t, err)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	(&upload.Handler{DB: conn, BaseURL: "https://sentkat.example"}).Register(r)
	m := &fakeMailer{}
	s := &Server{DB: conn, BaseURL: "https://sentkat.example", Secret: secret, Mailer: m, From: "Sentkat <a@sentkat.example>"}
	s.Register(r)
	srv := httptest.NewServer(r)
	defer srv.Close()

	me := newClient(t, srv.URL)

	// 1. 계정이 하나도 없으면 처음 설정으로. 로그인 화면도 처음 설정으로 보낸다.
	if _, loc, _ := me.get("/"); loc != "/ko/setup" {
		t.Fatalf("/ → %q", loc)
	}
	if _, loc, _ := me.get("/ko/login"); loc != "/ko/setup" {
		t.Fatalf("계정 없을 때 로그인 화면: %q", loc)
	}
	// 2. 다른 사이트에서 보낸 요청은 막음
	if code, _, _ := me.do("POST", "/ko/setup", url.Values{"username": {"me"}, "password": {"correct-horse-1"}}, false); code != 403 {
		t.Fatalf("Origin 없는 POST: %d", code)
	}
	// 3. 처음 설정: 잘못된 아이디·짧은 비밀번호는 거절, 맞으면 관리자 계정으로 바로 로그인
	if code, _, body := me.post("/ko/setup", url.Values{"username": {"Me Me"}, "password": {"correct-horse-1"}}); code != 400 || !strings.Contains(body, "아이디는") {
		t.Fatalf("잘못된 아이디: %d", code)
	}
	if code, _, body := me.post("/ko/setup", url.Values{"username": {"me"}, "password": {"short"}}); code != 400 || !strings.Contains(body, "10자 이상") {
		t.Fatalf("짧은 비밀번호: %d", code)
	}
	if code, loc, _ := me.post("/ko/setup", url.Values{"username": {"Me"}, "password": {"correct-horse-1"}, "email": {"Me@Example.com"}, "tz": {"Asia/Seoul"}}); code != 303 || loc != "/ko/projects" {
		t.Fatalf("처음 설정: %d %q", code, loc)
	}
	var hash string
	var admin bool
	must(t, conn.QueryRow(`SELECT password_hash, is_admin FROM users WHERE username = 'me' AND email = 'me@example.com'`).Scan(&hash, &admin))
	if !admin || !strings.HasPrefix(hash, "$2") || strings.Contains(hash, "correct-horse") {
		t.Fatalf("관리자 %v, 해시 %q", admin, hash)
	}
	// 계정이 생기면 처음 설정은 닫힌다(다른 사람이 관리자를 하나 더 만들 수 없음).
	anon := newClient(t, srv.URL)
	if code, _, _ := anon.get("/ko/setup"); code != 404 {
		t.Fatalf("설정 뒤 처음 설정 화면: %d", code)
	}
	if code, _, _ := anon.post("/ko/setup", url.Values{"username": {"evil"}, "password": {"correct-horse-1"}}); code != 404 {
		t.Fatalf("설정 뒤 처음 설정 보내기: %d", code)
	}
	if _, loc, _ := anon.get("/ko/projects"); loc != "/ko/login?next=%2Fko%2Fprojects" {
		t.Fatalf("로그인 안 한 상태: %q", loc)
	}
	// 로그인: 없는 아이디와 틀린 비밀번호는 같은 안내, 아이디는 대소문자 구분 안 함
	for _, f := range []url.Values{{"username": {"nobody"}, "password": {"correct-horse-1"}}, {"username": {"me"}, "password": {"wrong-password"}}} {
		if code, _, body := anon.post("/ko/login", f); code != 401 || !strings.Contains(body, "아이디나 비밀번호가 맞지 않습니다") {
			t.Fatalf("틀린 로그인 %v: %d", f["username"], code)
		}
	}
	if code, _, body := me.get("/ko/projects"); code != 200 || !strings.Contains(body, "아직 프로젝트가 없습니다") || !strings.Contains(body, ">me</a>") {
		t.Fatalf("프로젝트 목록: %d", code)
	}

	// 4. 프로젝트 만들기 → 토큰 한 번 보여 줌 → 그 토큰으로 업로드
	code, _, body := me.post("/projects", url.Values{"alias": {"정산 배치"}})
	tok := regexp.MustCompile(`skat_[a-z2-7]{32}`).FindString(body)
	if code != 200 || tok == "" {
		t.Fatalf("토큰 화면: %d", code)
	}
	up := func(raw string) int {
		req, _ := http.NewRequest("POST", srv.URL+"/api/v1/uploads", strings.NewReader(`{"format":1,"packages":[{"eco":"npm","name":"lodash","version":"4.17.15"}]}`))
		req.Header.Set("Authorization", "Bearer "+raw)
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := up(tok); c != 202 {
		t.Fatalf("새 토큰 업로드 %d", c)
	}
	// 재발급하면 이전 토큰은 즉시 거절
	_, _, body = me.post("/projects/1/token", url.Values{"ttl": {"90"}})
	tok2 := regexp.MustCompile(`skat_[a-z2-7]{32}`).FindString(body)
	if up(tok) != 401 || up(tok2) != 202 {
		t.Fatal("재발급 뒤 이전 토큰이 거절되지 않음")
	}

	// 5. 참여 인원 추가 → 확인 메일 → 확인
	if _, loc, _ := me.post("/channels", url.Values{"email": {"ops@example.com"}, "project": {"1"}}); loc != "/ko/settings/people?added=sent" {
		t.Fatalf("참여 인원 추가: %q", loc)
	}
	vm := m.last(t, "ops@example.com")
	if !strings.HasPrefix(vm.Subject, "[Sentkat] 참여 확인 · me@example.com 님이 정산 배치") {
		t.Fatalf("확인 메일 제목 %q", vm.Subject)
	}
	vlink := linkRe.FindStringSubmatch(vm.Text)[1]
	if code, _, _ := anon.post(vlink, nil); code != 200 {
		t.Fatalf("참여 확인: %d", code)
	}
	var opsCh int64
	must(t, conn.QueryRow(`SELECT id FROM channels WHERE email = 'ops@example.com' AND verified_at IS NOT NULL`).Scan(&opsCh))

	// 6. 메일 속 상세 링크: 로그인 안 함 → 안내, 참여 인원 → 보임, 남 → 막힘
	var pvID, alertID int64
	_, err = conn.Exec(`INSERT INTO vulnerabilities (id, aliases, severity, modified) VALUES ('GHSA-lodash', '{CVE-2020-8203}', 'high', now());
		INSERT INTO vulnerability_affected (vuln_id, ecosystem, name, fixed_versions) VALUES ('GHSA-lodash', 'npm', 'lodash', '{4.17.21}')`)
	must(t, err)
	must(t, conn.QueryRow(`INSERT INTO project_vulns (project_id, vuln_id, package_id, found_by) SELECT 1, 'GHSA-lodash', id, 'first' FROM packages WHERE name = 'lodash' RETURNING id`).Scan(&pvID))
	must(t, conn.QueryRow(`INSERT INTO alerts (project_id, kind) VALUES (1, 'first') RETURNING id`).Scan(&alertID))
	_, err = conn.Exec(`INSERT INTO alert_items (alert_id, project_vuln_id) VALUES ($1, $2)`, alertID, pvID)
	must(t, err)
	detailTok := alert.DetailToken(secret, alertID, opsCh)
	_, err = conn.Exec(`INSERT INTO alert_links (alert_id, channel_id, token_hash, expires_at) VALUES ($1, $2, sha256(convert_to($3, 'UTF8')), now() + interval '30 days')`, alertID, opsCh, detailTok)
	must(t, err)
	if code, _, body := anon.get("/a/" + detailTok); code != 200 || !strings.Contains(body, "참여 인원 전용") || strings.Contains(body, "lodash") {
		t.Fatalf("로그인 안 한 상세 링크: %d", code)
	}
	ops := addUser(t, me, srv.URL, "ops", "ops@example.com", "ops-password-1")
	if code, _, body := ops.get("/a/" + detailTok); code != 200 || !strings.Contains(body, "lodash") || !strings.Contains(body, "npm install lodash@4.17.21") {
		t.Fatalf("참여 인원 상세: %d\n%s", code, body)
	}
	// 알림 상세의 라이브러리 설명: 참여 인원은 볼 수 있지만 보류는 못 함, 로그인 안 하면 안내
	alib := "/a/" + detailTok + "/lib?eco=npm&name=lodash&ver=4.17.15"
	if code, _, body := ops.get(alib); code != 200 || !strings.Contains(body, "CVE-2020-8203") || strings.Contains(body, "이 라이브러리 보류") {
		t.Fatalf("참여 인원의 라이브러리 설명: %d", code)
	}
	if _, _, body := ops.get("/a/" + detailTok); !strings.Contains(body, "/a/"+detailTok+"/lib?eco=npm") {
		t.Fatal("알림 상세에 라이브러리 설명 링크가 없음")
	}
	if code, _, body := anon.get(alib); code != 200 || !strings.Contains(body, "참여 인원 전용") || strings.Contains(body, "CVE-2020-8203") {
		t.Fatalf("로그인 안 한 라이브러리 설명: %d", code)
	}
	stranger := addUser(t, me, srv.URL, "stranger", "stranger@example.com", "stranger-pw-1")
	if code, _, _ := stranger.get("/a/" + detailTok); code != 403 {
		t.Fatalf("참여 인원 아닌 사람: %d", code)
	}
	if code, _, _ := stranger.get("/ko/projects/1"); code != 404 {
		t.Fatalf("남의 프로젝트 화면: %d", code)
	}
	if code, _, _ := ops.get("/ko/projects/1"); code != 404 {
		t.Fatalf("참여 인원이라도 관리 화면은 못 봄: %d", code)
	}

	// 7. 라이브러리 상세와 라이브러리 단위 보류·풀기 (설명문 서버가 없으면 한 줄 요약만)
	lib := "/ko/projects/1/lib?eco=npm&name=lodash&ver=4.17.15"
	if _, _, body := me.get("/ko/projects/1"); !strings.Contains(body, `href="`+lib[:len("/ko/projects/1/lib")]+`?eco=npm&name=lodash&ver=4.17.15"`) {
		t.Fatal("프로젝트 화면 카드에 라이브러리 상세 링크가 없음")
	}
	if code, _, body := me.get(lib); code != 200 || !strings.Contains(body, "CVE-2020-8203") || !strings.Contains(body, "이 라이브러리 보류") {
		t.Fatalf("라이브러리 상세: %d", code)
	}
	if code, _, _ := me.get("/ko/projects/1/lib?eco=npm&name=nope&ver=1"); code != 404 {
		t.Fatalf("없는 라이브러리: %d", code)
	}
	if _, loc, _ := me.post("/projects/1/hold", url.Values{"pv": {"1"}, "reason": {"TLS 안 씀"}, "days": {"30"}, "back": {lib}}); loc != lib {
		t.Fatalf("보류 뒤 돌아갈 곳 %q", loc)
	}
	var status string
	must(t, conn.QueryRow(`SELECT status FROM project_vulns WHERE id = $1`, pvID).Scan(&status))
	if status != "held" {
		t.Fatalf("보류 상태 %q", status)
	}
	if _, _, body := me.get(lib); !strings.Contains(body, "TLS 안 씀") || !strings.Contains(body, "보류 해제") {
		t.Fatal("보류 사유가 라이브러리 상세에 없음")
	}
	// 다른 곳으로 돌려보내라는 값은 무시하고 프로젝트 화면으로
	if _, loc, _ := me.post("/projects/1/unhold", url.Values{"pv": {"1"}, "back": {"https://evil.example/"}}); loc != "/ko/projects/1#vulns" {
		t.Fatalf("해제 뒤 돌아갈 곳 %q", loc)
	}
	must(t, conn.QueryRow(`SELECT status FROM project_vulns WHERE id = $1`, pvID).Scan(&status))
	if status != "open" {
		t.Fatalf("보류 풀기 상태 %q", status)
	}
	// 프로젝트 기록: 첫 목록 올림은 한 번(같은 목록 다시 올림은 남기지 않음), 보류·해제, 프로젝트 만듦
	if code, _, body := me.get("/ko/projects/1/history"); code != 200 || strings.Count(body, "첫 목록 올림 · 라이브러리 1개") != 1 ||
		!strings.Contains(body, "취약점 1개 보류 · 30일") || !strings.Contains(body, "사유: TLS 안 씀") || !strings.Contains(body, "보류 해제 · 취약점 1개") ||
		!strings.Contains(body, "CVE-2020-8203") || !strings.Contains(body, "프로젝트 만듦") || strings.Contains(body, "목록 바뀜") {
		t.Fatalf("기록 화면: %d", code)
	}
	if _, _, body := me.get("/ko/projects/1/history"); !strings.Contains(body, `<span class="eco">npm</span>lodash`) {
		t.Fatal("기록 화면에 생태계가 없음")
	}
	// 프로젝트 화면은 탭 세 개(취약점·기록·설정). 취약점 탭에는 기록·참여 인원·토큰이 없다
	if _, _, body := me.get("/ko/projects/1"); !strings.Contains(body, `<span class="eco">npm</span>lodash`) ||
		!strings.Contains(body, `href="/ko/projects/1/history"`) || !strings.Contains(body, `href="/ko/projects/1/settings"`) ||
		!strings.Contains(body, `class="on" aria-current="page">취약점 <span class="muted">1</span>`) || strings.Contains(body, "보류 해제 · 취약점 1개") || strings.Contains(body, "skat_••••••") {
		t.Fatal("프로젝트 취약점 탭")
	}
	if code, _, body := me.get("/ko/projects/1/settings"); code != 200 || !strings.Contains(body, "skat_••••••") || !strings.Contains(body, `id="people"`) || !strings.Contains(body, `action="/projects/1/delete"`) {
		t.Fatalf("프로젝트 설정 탭 %d", code)
	}
	if code, _, _ := stranger.get("/ko/projects/1/settings"); code != 404 {
		t.Fatalf("남의 프로젝트 설정: %d", code)
	}
	if _, loc, _ := me.post("/projects/1/delete", url.Values{"confirm": {"다른 이름"}}); loc != "/ko/projects/1/settings?delete=mismatch#delete" {
		t.Fatalf("삭제 확인 틀림 %q", loc)
	}
	if _, _, body := me.get("/ko/projects/1/settings?delete=mismatch"); !strings.Contains(body, "별칭이 맞지 않아 지우지 않았습니다") {
		t.Fatal("삭제 확인 틀림 안내가 없음")
	}
	if code, _, _ := stranger.get("/ko/projects/1/history"); code != 404 {
		t.Fatalf("남의 프로젝트 기록: %d", code)
	}

	// 8. 참여 인원에서 떼면 그 사람의 상세 링크도 막힘
	me.post("/projects/1/channels/"+itoa(opsCh)+"/detach", nil)
	if code, _, _ := ops.get("/a/" + detailTok); code != 404 {
		t.Fatalf("뗀 뒤 상세 링크: %d", code)
	}

	// 9. 수신 거부 링크: 틀린 토큰은 404, 차단하면 다시 등록되지 않음
	if code, _, _ := anon.get("/u/" + itoa(opsCh) + "/wrong"); code != 404 {
		t.Fatalf("틀린 수신 거부 토큰: %d", code)
	}
	ut := alert.UnsubToken(secret, opsCh)
	if code, _, _ := anon.post("/u/"+itoa(opsCh)+"/"+ut, url.Values{"action": {"block"}}); code != 200 {
		t.Fatalf("차단: %d", code)
	}
	var blocked bool
	must(t, conn.QueryRow(`SELECT EXISTS (SELECT 1 FROM blocked_emails WHERE email_hash = sha256(convert_to('ops@example.com', 'UTF8')))`).Scan(&blocked))
	if !blocked {
		t.Fatal("차단 목록에 없음")
	}
	before := m.count()
	me.post("/channels", url.Values{"email": {"ops@example.com"}, "project": {"1"}})
	if m.count() != before {
		t.Fatal("차단된 주소로 확인 메일을 보냄")
	}

	// 설정: 참여 인원·알림 탭, 예전 주소는 옮겨 감
	for _, p := range []string{"/ko/settings/people", "/ko/settings/alerts", "/ko/settings/account"} {
		if code, _, body := me.get(p); code != 200 || !strings.Contains(body, `class="tabs"`) || !strings.Contains(body, `href="/ko/settings/people" class="on"`) {
			t.Fatalf("설정 %s: %d", p, code)
		}
	}
	if code, loc, _ := me.get("/ko/channels"); code != 301 || loc != "/ko/settings/people" {
		t.Fatalf("예전 참여 인원 주소: %d %q", code, loc)
	}
	// 알림 설정 저장: 잘못된 값은 거절, 저장하면 화면에 반영
	if code, _, _ := me.post("/settings/alerts", url.Values{"remind_days": {"5"}}); code != 400 {
		t.Fatalf("잘못된 재알림 간격: %d", code)
	}
	if _, loc, _ := me.post("/settings/alerts", url.Values{"remind_days": {"3"}, "remind_high": {"on"}}); loc != "/ko/settings/alerts?saved=1" {
		t.Fatalf("알림 설정 저장: %q", loc)
	}
	var days int
	var high, lower bool
	must(t, conn.QueryRow(`SELECT w.remind_days, w.remind_high, w.mail_lower FROM workspaces w JOIN memberships m ON m.workspace_id = w.id
		JOIN users u ON u.id = m.user_id WHERE u.email = 'me@example.com'`).Scan(&days, &high, &lower))
	if days != 3 || !high || lower {
		t.Fatalf("저장된 설정 %d %v %v", days, high, lower)
	}
	if _, _, body := me.get("/ko/settings/alerts"); !strings.Contains(body, `<option value="3" selected>3일</option>`) || !strings.Contains(body, "3일마다 다시 알립니다") {
		t.Fatal("알림 설정 화면에 저장한 값이 없음")
	}

	// 토큰 유효 기간은 글자로
	if _, _, body := me.get("/ko/projects/1/settings"); !strings.Contains(body, ">무기한</option>") || !strings.Contains(body, ">1년</option>") {
		t.Fatal("토큰 유효 기간 드롭다운이 글자가 아님")
	}

	// 계정 화면: 모든 기기에서 로그아웃은 상단 바가 아니라 계정 화면에만
	if code, _, body := me.get("/ko/settings/account"); code != 200 || !strings.Contains(body, "로그인된 기기") || !strings.Contains(body, `action="/logout/all"`) {
		t.Fatalf("계정 화면: %d", code)
	}
	// 같은 브라우저에서 다시 로그인하면 예전 세션은 닫혀 한 대로 남는다
	me.login(t, "me", "correct-horse-1")
	var meOpen int
	must(t, conn.QueryRow(`SELECT count(*) FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = 'me@example.com' AND s.revoked_at IS NULL`).Scan(&meOpen))
	if meOpen != 1 {
		t.Fatalf("같은 브라우저 재로그인 뒤 열린 세션 %d개", meOpen)
	}
	// 다른 기기에서도 로그인 → 목록에 두 대, 그 기기만 로그아웃
	other := newClient(t, srv.URL)
	other.login(t, "me", "correct-horse-1")
	var otherSID int64
	must(t, conn.QueryRow(`SELECT max(s.id) FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = 'me@example.com'`).Scan(&otherSID))
	if _, _, body := me.get("/ko/settings/account"); strings.Count(body, "알 수 없는 기기") != 2 || !strings.Contains(body, "이 기기") || !strings.Contains(body, "/logout/session/"+itoa(otherSID)) {
		t.Fatal("로그인된 기기 목록이 두 대가 아님")
	}
	me.post("/logout/session/"+itoa(otherSID), nil)
	if _, loc, _ := other.get("/ko/projects"); !strings.HasPrefix(loc, "/ko/login") {
		t.Fatalf("로그아웃시킨 기기가 아직 로그인됨: %q", loc)
	}
	if _, loc, _ := me.get("/ko/projects"); loc != "" {
		t.Fatalf("내 기기까지 로그아웃됨: %q", loc)
	}
	if _, _, body := me.get("/ko/projects"); strings.Contains(body, `action="/logout/all"`) || !strings.Contains(body, `href="/ko/settings/account"`) {
		t.Fatal("상단 바에 모든 기기에서 로그아웃이 남아 있거나 계정 링크가 없음")
	}

	// 10. 로그아웃하면 세션이 바로 끊김
	me.post("/logout", nil)
	if _, loc, _ := me.get("/ko/projects"); !strings.HasPrefix(loc, "/ko/login") {
		t.Fatalf("로그아웃 뒤: %q", loc)
	}
	var open int
	must(t, conn.QueryRow(`SELECT count(*) FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = 'me@example.com' AND s.revoked_at IS NULL`).Scan(&open))
	if open != 0 {
		t.Fatalf("열린 세션 %d", open)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
