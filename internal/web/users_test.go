package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/upload"
)

// 사용자 관리: 관리자만, 임시 비밀번호는 먼저 바꿔야, 잠금, 비밀번호 다시 정하기, 계정 삭제.
func TestUsers(t *testing.T) {
	dbURL := os.Getenv("SENTKAT_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("SENTKAT_TEST_DATABASE_URL 이 없어 건너뜀")
	}
	conn, err := db.Open(context.Background(), dbURL)
	must(t, err)
	defer conn.Close()
	_, err = conn.Exec(`TRUNCATE workspaces, users, packages, vulnerabilities, blocked_emails RESTART IDENTITY CASCADE`)
	must(t, err)

	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	(&upload.Handler{DB: conn, BaseURL: "https://sentkat.example"}).Register(r)
	(&Server{DB: conn, BaseURL: "https://sentkat.example", Secret: secret, Mailer: &fakeMailer{}, From: "a@sentkat.example",
		Now: func() time.Time { return now }}).Register(r)
	srv := httptest.NewServer(r)
	defer srv.Close()
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		must(t, conn.QueryRow(q, args...).Scan(&n))
		return n
	}

	admin := newClient(t, srv.URL)
	if _, loc, _ := admin.post("/ko/setup", url.Values{"username": {"boss"}, "password": {"boss-password-1"}}); loc != "/ko/projects" {
		t.Fatalf("처음 설정: %q", loc)
	}
	// 이메일 없이 만든 계정도 쓸 수 있다(머리 띠에는 아이디).
	if _, _, body := admin.get("/ko/projects"); !strings.Contains(body, ">boss</a>") {
		t.Fatal("머리 띠에 아이디가 없음")
	}

	// 관리자가 계정을 만든다. 같은 아이디(대소문자 무시)는 거절.
	if _, loc, _ := admin.post("/settings/users", url.Values{"username": {"dev"}, "password": {"temporary-pw-1"}}); loc != "/ko/settings/users?done=added" {
		t.Fatalf("사용자 추가: %q", loc)
	}
	if _, loc, _ := admin.post("/settings/users", url.Values{"username": {"DEV"}, "password": {"temporary-pw-1"}}); loc != "/ko/settings/users?error=user.taken" {
		t.Fatalf("같은 아이디: %q", loc)
	}
	if _, loc, _ := admin.post("/settings/users", url.Values{"username": {"x"}, "password": {"temporary-pw-1"}}); loc != "/ko/settings/users?error=user.bad_name" {
		t.Fatalf("짧은 아이디: %q", loc)
	}

	// 임시 비밀번호로 들어오면 비밀번호를 바꾸기 전까지 계정 화면만.
	dev := newClient(t, srv.URL)
	dev.login(t, "Dev", "temporary-pw-1")
	if _, loc, _ := dev.get("/ko/projects"); loc != "/ko/settings/account?must=1" {
		t.Fatalf("임시 비밀번호로 다른 화면: %q", loc)
	}
	if code, _, _ := dev.post("/projects", url.Values{"alias": {"x"}}); code != 403 {
		t.Fatalf("임시 비밀번호로 프로젝트 만들기: %d", code)
	}
	if _, _, body := dev.get("/ko/settings/account?must=1"); !strings.Contains(body, "임시 비밀번호입니다") {
		t.Fatal("비밀번호를 바꾸라는 안내가 없음")
	}
	for _, c := range [][2]string{
		{"current=wrong-password&new=dev-password-1&confirm=dev-password-1", "wrong"},
		{"current=temporary-pw-1&new=short&confirm=short", "short"},
		{"current=temporary-pw-1&new=dev-password-1&confirm=dev-password-2", "mismatch"},
		{"current=temporary-pw-1&new=dev-password-1&confirm=dev-password-1", "ok"},
	} {
		v, _ := url.ParseQuery(c[0])
		if _, loc, _ := dev.post("/account/password", v); loc != "/ko/settings/account?pw="+c[1] {
			t.Fatalf("비밀번호 바꾸기 %s: %q", c[1], loc)
		}
	}
	if count(`SELECT count(*) FROM users WHERE username = 'dev' AND NOT must_change_password`) != 1 {
		t.Fatal("비밀번호를 바꿨는데 임시 표시가 남음")
	}
	if code, _, _ := dev.get("/ko/projects"); code != 200 {
		t.Fatalf("비밀번호 바꾼 뒤 프로젝트 화면: %d", code)
	}
	// 관리자가 아니면 사용자 관리는 없는 페이지, 계정 탭에도 사용자 탭이 없음.
	if code, _, _ := dev.get("/ko/settings/users"); code != 404 {
		t.Fatalf("관리자 아님 사용자 화면: %d", code)
	}
	if code, _, _ := dev.post("/settings/users", url.Values{"username": {"sneaky"}, "password": {"temporary-pw-1"}}); code != 404 {
		t.Fatalf("관리자 아님 사용자 추가: %d", code)
	}
	if _, _, body := dev.get("/ko/settings/account"); strings.Contains(body, "/settings/users") {
		t.Fatal("관리자 아닌 사람에게 사용자 탭이 보임")
	}

	// 10번 틀리면 15분 잠김(맞는 비밀번호도 거절), 시간이 지나면 풀림.
	bad := newClient(t, srv.URL)
	for i := 0; i < MaxFailures; i++ {
		bad.post("/ko/login", url.Values{"username": {"dev"}, "password": {"wrong-password"}})
	}
	if code, _, body := bad.post("/ko/login", url.Values{"username": {"dev"}, "password": {"dev-password-1"}}); code != 401 || !strings.Contains(body, "15분 동안 잠겼습니다") {
		t.Fatalf("잠긴 계정 로그인: %d", code)
	}
	if _, _, body := admin.get("/ko/settings/users"); !strings.Contains(body, "잠김") {
		t.Fatal("관리자 화면에 잠김 표시가 없음")
	}
	now = now.Add(LockFor + time.Minute)
	bad.login(t, "dev", "dev-password-1")

	// 관리자가 비밀번호를 다시 정하면 그 사람의 세션이 모두 끊기고, 다음 로그인에 다시 바꿔야 한다.
	var devID int64
	must(t, conn.QueryRow(`SELECT id FROM users WHERE username = 'dev'`).Scan(&devID))
	if _, loc, _ := admin.post("/settings/users/"+itoa(devID)+"/password", url.Values{"password": {"another-temp-1"}}); loc != "/ko/settings/users?done=reset" {
		t.Fatalf("비밀번호 다시 정하기: %q", loc)
	}
	if _, loc, _ := dev.get("/ko/projects"); !strings.HasPrefix(loc, "/ko/login") {
		t.Fatalf("다시 정한 뒤 예전 세션: %q", loc)
	}
	dev.login(t, "dev", "another-temp-1")
	if _, loc, _ := dev.get("/ko/projects"); loc != "/ko/settings/account?must=1" {
		t.Fatalf("다시 정한 임시 비밀번호: %q", loc)
	}
	dev.post("/account/password", url.Values{"current": {"another-temp-1"}, "new": {"dev-password-2"}, "confirm": {"dev-password-2"}})

	// 계정 삭제: 그 사람의 프로젝트·그 프로젝트만 쓰던 패키지 이름까지 지운다. 자기 자신은 못 지운다.
	_, _, body := dev.post("/projects", url.Values{"alias": {"내부 서비스"}})
	tok := regexp.MustCompile(`skat_[a-z2-7]{32}`).FindString(body)
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/uploads", strings.NewReader(`{"format":1,"packages":[{"eco":"npm","name":"@acme/internal","version":"1.0.0"}]}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 202 || count(`SELECT count(*) FROM packages WHERE name = '@acme/internal'`) != 1 {
		t.Fatalf("업로드 %d", resp.StatusCode)
	}
	var bossID int64
	must(t, conn.QueryRow(`SELECT id FROM users WHERE username = 'boss'`).Scan(&bossID))
	if _, loc, _ := admin.post("/settings/users/"+itoa(bossID)+"/delete", nil); loc != "/ko/settings/users?error=user.self" {
		t.Fatalf("자기 계정 삭제: %q", loc)
	}
	// 아이디를 똑같이 입력해야 지운다
	for _, wrong := range []string{"", "de", "boss"} {
		if _, loc, _ := admin.post("/settings/users/"+itoa(devID)+"/delete", url.Values{"confirm": {wrong}}); loc != "/ko/settings/users?error=user.delete_mismatch" {
			t.Fatalf("확인 %q 로 삭제: %q", wrong, loc)
		}
	}
	if n := count(`SELECT count(*) FROM users WHERE username = 'dev'`); n != 1 {
		t.Fatal("확인이 틀렸는데 지워짐")
	}
	if _, _, body := admin.get("/ko/settings/users?error=user.delete_mismatch"); !strings.Contains(body, "아이디가 맞지 않아 지우지 않았습니다") {
		t.Fatal("틀렸다는 안내가 없음")
	}
	if _, loc, _ := admin.post("/settings/users/"+itoa(devID)+"/delete", url.Values{"confirm": {"dev"}}); loc != "/ko/settings/users?done=deleted" {
		t.Fatalf("계정 삭제: %q", loc)
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM users WHERE username = 'dev'`:           0,
		`SELECT count(*) FROM projects WHERE alias = '내부 서비스'`:        0,
		`SELECT count(*) FROM packages WHERE name = '@acme/internal'`: 0,
		`SELECT count(*) FROM workspaces WHERE name = 'dev'`:          0,
		`SELECT count(*) FROM users WHERE username = 'boss'`:          1,
	} {
		if n := count(q); n != want {
			t.Errorf("%s → %d (기대 %d)", q, n, want)
		}
	}
	if code, _, _ := admin.post("/settings/users/99999/delete", nil); code != 404 {
		t.Fatalf("없는 계정 삭제: %d", code)
	}
}
