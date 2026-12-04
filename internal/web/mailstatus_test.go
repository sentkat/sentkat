package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/mail"
)

type brokenMailer struct{}

func (brokenMailer) Send(context.Context, mail.Message) error {
	return errors.New("535 5.7.8 authentication failed")
}

// 메일 상태 경고(꺼짐·최근 실패)와 관리자의 시험 메일.
func TestMailStatus(t *testing.T) {
	dbURL := os.Getenv("SENTKAT_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("SENTKAT_TEST_DATABASE_URL 이 없어 건너뜀")
	}
	conn, err := db.Open(context.Background(), dbURL)
	must(t, err)
	defer conn.Close()
	_, err = conn.Exec(`TRUNCATE workspaces, users, packages, vulnerabilities, blocked_emails RESTART IDENTITY CASCADE`)
	must(t, err)

	// 같은 DB 를 쓰는 서버를 발송기만 바꿔 띄운다.
	serve := func(m mail.Mailer) string {
		gin.SetMode(gin.TestMode)
		r := gin.New()
		(&Server{DB: conn, BaseURL: "https://sentkat.example", Secret: secret, Mailer: m, From: "Sentkat <a@sentkat.example>"}).Register(r)
		srv := httptest.NewServer(r)
		t.Cleanup(srv.Close)
		return srv.URL
	}
	fake := &fakeMailer{}
	base := serve(fake)

	admin := newClient(t, base)
	if _, loc, _ := admin.post("/ko/setup", url.Values{"username": {"boss"}, "password": {"boss-password-1"}, "email": {"boss@example.com"}}); loc != "/ko/projects" {
		t.Fatalf("처음 설정: %q", loc)
	}
	dev := addUser(t, admin, base, "dev", "", "dev-password-1")

	// 메일이 정상이면 경고 없음
	if _, _, body := admin.get("/ko/projects"); strings.Contains(body, `class="mailwarn"`) {
		t.Fatal("정상인데 메일 경고가 보임")
	}

	// 최근 실패가 있으면 모두에게 경고. 관리자에게만 확인 링크, 오류 내용은 관리자 화면에만.
	_, err = conn.Exec(`INSERT INTO channels (workspace_id, kind, email) VALUES (1, 'email', 'ops@example.com');
		INSERT INTO outbox (channel_id, kind, payload, attempts, last_error) VALUES (1, 'first', '{}', 2, 'dial tcp: connection refused')`)
	must(t, err)
	if _, _, body := admin.get("/ko/projects"); !strings.Contains(body, "메일 1통을 보내지 못했습니다") || !strings.Contains(body, `href="/ko/settings/mail"`) {
		t.Fatal("관리자에게 실패 경고가 없음")
	}
	if _, _, body := dev.get("/ko/projects"); !strings.Contains(body, "메일 1통을 보내지 못했습니다") || !strings.Contains(body, "관리자에게 알려 주세요") ||
		strings.Contains(body, "/settings/mail") || strings.Contains(body, "connection refused") {
		t.Fatal("관리자 아닌 사람의 실패 경고가 다름")
	}
	if _, _, body := admin.get("/ko/settings/mail"); !strings.Contains(body, "dial tcp: connection refused") || !strings.Contains(body, `value="boss@example.com"`) {
		t.Fatal("메일 화면에 최근 오류나 기본 받는 주소가 없음")
	}
	// 보내는 데 성공한 것과 하루가 지난 실패는 세지 않는다.
	_, err = conn.Exec(`UPDATE outbox SET created_at = now() - interval '25 hours';
		INSERT INTO outbox (channel_id, kind, payload, sent_at, mail_id) VALUES (1, 'new', '{}', now(), 'outbox-2')`)
	must(t, err)
	if _, _, body := admin.get("/ko/projects"); strings.Contains(body, `class="mailwarn"`) {
		t.Fatal("지난 실패·성공한 메일로 경고가 남음")
	}

	// 관리자만
	if code, _, _ := dev.get("/ko/settings/mail"); code != 404 {
		t.Fatalf("관리자 아님 메일 화면: %d", code)
	}
	if code, _, _ := dev.post("/settings/mail/test", url.Values{"to": {"x@example.com"}}); code != 404 {
		t.Fatalf("관리자 아님 시험 메일: %d", code)
	}
	if _, _, body := dev.get("/ko/settings/account"); strings.Contains(body, "/settings/mail") {
		t.Fatal("관리자 아닌 사람에게 메일 탭이 보임")
	}

	// 시험 메일: 바로 보내고 결과를 보여 줌, 잘못된 주소는 거절
	if code, _, body := admin.post("/settings/mail/test", url.Values{"to": {"Ops@Example.com"}}); code != 200 || !strings.Contains(body, "ops@example.com 으로 보냈습니다") {
		t.Fatalf("시험 메일: %d", code)
	}
	if m := fake.last(t, "ops@example.com"); m.Subject != "[Sentkat] 시험 메일" || m.From != "Sentkat <a@sentkat.example>" {
		t.Fatalf("시험 메일 %q %q", m.Subject, m.From)
	}
	if code, _, _ := admin.post("/settings/mail/test", url.Values{"to": {"not-an-address"}}); code != 400 {
		t.Fatalf("잘못된 주소: %d", code)
	}

	// 발송기가 실패하면 오류를 그 자리에서 보여 줌
	broken := newClient(t, serve(brokenMailer{}))
	broken.login(t, "boss", "boss-password-1")
	if _, _, body := broken.post("/settings/mail/test", url.Values{"to": {"ops@example.com"}}); !strings.Contains(body, "보내지 못했습니다") || !strings.Contains(body, "535 5.7.8 authentication failed") {
		t.Fatal("시험 메일 실패가 보이지 않음")
	}

	// 메일이 꺼져 있으면(log) 모두에게 경고, 메일 화면에 켜는 방법
	off := newClient(t, serve(mail.Log{Logger: slog.New(slog.DiscardHandler)}))
	off.login(t, "boss", "boss-password-1")
	if _, _, body := off.get("/ko/projects"); !strings.Contains(body, "메일 발송이 설정되지 않아") {
		t.Fatal("메일 꺼짐 경고가 없음")
	}
	if _, _, body := off.get("/ko/settings/mail"); !strings.Contains(body, "꺼짐(로그에만 남김)") || !strings.Contains(body, "SENTKAT_SMTP_URL") {
		t.Fatal("메일 화면에 꺼짐 안내가 없음")
	}
	if _, _, body := off.post("/settings/mail/test", url.Values{"to": {"ops@example.com"}}); !strings.Contains(body, "실제로 보내지 않고 서버 로그에만") {
		t.Fatal("꺼짐 상태 시험 메일 안내가 없음")
	}
}
