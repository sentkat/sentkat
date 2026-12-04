package web

// 메일 상태 경고와 시험 메일.
// 알림이 이 도구의 쓸모이므로, 메일이 꺼져 있거나 최근에 보내지 못했으면 로그인한 모든 사람에게 화면 위에 알린다.
// 관리자는 설정 › 메일 에서 상태와 최근 오류를 보고 시험 메일을 보낸다.

import (
	"context"
	"html"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/mail"
)

// MailFailWindow 는 '최근에 보내지 못한 메일'을 세는 기간.
const MailFailWindow = 24 * time.Hour

type mailState struct {
	Off     bool   // SENTKAT_MAIL=log: 보내지 않고 로그에만 남김
	Failed  int    // 최근 MailFailWindow 동안 보내지 못한 메일(재시도 중 포함)
	LastErr string // 그 가운데 마지막 오류
}

func (m *mailState) Warn() bool { return m != nil && (m.Off || m.Failed > 0) }

// mailMode 는 설정된 발송 방식 이름(log, smtp, resend). 시험용 가짜 발송기는 other.
func (s *Server) mailMode() string {
	switch s.Mailer.(type) {
	case mail.Log, *mail.Log:
		return "log"
	case mail.SMTP, *mail.SMTP:
		return "smtp"
	case mail.Resend, *mail.Resend:
		return "resend"
	}
	return "other"
}

func (s *Server) mailState(ctx context.Context) *mailState {
	st := &mailState{Off: s.mailMode() == "log"}
	// 보내지 못한 것: 오류가 남았고 아직 보낸 표시(mail_id)가 없는 것. 재시도 끝에 포기한 것도 포함.
	if err := s.DB.QueryRowContext(ctx, `
		SELECT count(*), COALESCE((array_agg(last_error ORDER BY id DESC))[1], '')
		FROM outbox WHERE created_at > $1 AND last_error IS NOT NULL AND mail_id IS NULL`,
		s.now().Add(-MailFailWindow)).Scan(&st.Failed, &st.LastErr); err != nil {
		s.log().Warn("메일 상태 확인 실패", "err", err)
	}
	st.LastErr = truncate(st.LastErr, 300)
	return st
}

type mailFailure struct {
	At    time.Time
	Kind  string
	Error string
}

func (s *Server) mailPage(c *gin.Context, u *User) { s.renderMail(c, u, http.StatusOK, nil) }

func (s *Server) renderMail(c *gin.Context, u *User, status int, extra gin.H) {
	ctx := c.Request.Context()
	rows, err := s.DB.QueryContext(ctx, `
		SELECT created_at, kind, last_error FROM outbox
		WHERE last_error IS NOT NULL AND mail_id IS NULL ORDER BY id DESC LIMIT 5`)
	if err != nil {
		s.serverError(c, err)
		return
	}
	defer rows.Close()
	var fails []mailFailure
	for rows.Next() {
		var f mailFailure
		if err := rows.Scan(&f.At, &f.Kind, &f.Error); err != nil {
			s.serverError(c, err)
			return
		}
		f.Error = truncate(f.Error, 300)
		fails = append(fails, f)
	}
	if err := rows.Err(); err != nil {
		s.serverError(c, err)
		return
	}
	data := gin.H{"Mode": s.mailMode(), "From": s.From, "Fails": fails, "To": u.Email, "TZ": u.TZ, "Path": "/settings/mail"}
	for k, v := range extra {
		data[k] = v
	}
	s.render(c, status, "settings_mail.html", data)
}

// testMail 은 시험 메일을 바로(대기열 없이) 보내고 결과를 그 자리에서 보여 준다.
func (s *Server) testMail(c *gin.Context, u *User) {
	to, ok := normEmail(c.PostForm("to"))
	if !ok {
		s.renderMail(c, u, http.StatusBadRequest, gin.H{"To": c.PostForm("to"), "Result": "bad"})
		return
	}
	lang := s.lang(c)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	body := messages[lang]["mail.test.body"]
	err := s.Mailer.Send(ctx, mail.Message{
		From: s.From, To: to,
		Subject: messages[lang]["mail.test.subject"],
		Text:    body + "\n\n" + s.BaseURL,
		HTML:    "<p>" + html.EscapeString(body) + "</p><p>" + html.EscapeString(s.BaseURL) + "</p>",
	})
	if err != nil {
		s.log().Warn("시험 메일 실패", "err", err)
		s.renderMail(c, u, http.StatusOK, gin.H{"To": to, "Result": "fail", "Err": truncate(err.Error(), 300)})
		return
	}
	s.log().Info("시험 메일 보냄", "by", u.Username)
	s.renderMail(c, u, http.StatusOK, gin.H{"To": to, "Result": "ok"})
}
