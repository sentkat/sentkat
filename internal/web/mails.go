package web

import (
	"context"
	"fmt"
	"html"
	"strings"

	"github.com/sentkat/sentkat/internal/mail"
)

// 참여 확인 메일은 바로 보낸다(사람이 기다리는 메일이라 큐를 거치지 않음).

func (s *Server) simpleMail(ctx context.Context, to, subject, title, body, cta, link, note, why string) error {
	esc := html.EscapeString
	h := fmt.Sprintf(`<!doctype html><html><body style="margin:0;background:#e9e9e9;font-family:-apple-system,'Apple SD Gothic Neo','Malgun Gothic',sans-serif;color:#111">
<div style="max-width:600px;margin:0 auto;background:#fff">
<div style="background:#111;color:#fff;padding:14px 24px;font-weight:800;font-size:18px">sentkat</div>
<div style="padding:24px;border-bottom:4px solid #111"><h1 style="margin:0;font-size:24px">%s</h1></div>
<div style="padding:20px 24px"><p style="font-size:16px;line-height:1.6">%s</p>
<p style="margin:20px 0"><a href="%s" style="background:#111;color:#fff;text-decoration:none;padding:12px 20px;border-radius:8px;font-weight:600">%s</a></p>
<p style="font-size:13px;color:#555;word-break:break-all">%s</p></div>
<div style="padding:16px 24px 24px;border-top:1px solid #e2e2e2;font-size:13px;color:#555;line-height:1.6">%s</div>
</div></body></html>`, esc(title), esc(body), esc(link), esc(cta), esc(note), esc(why))
	text := strings.Join([]string{title, "", body, "", cta + ": " + link, "", note, "", "--", why}, "\n")
	return s.Mailer.Send(ctx, mail.Message{From: s.From, To: to, Subject: subject, HTML: h, Text: text})
}

func (s *Server) sendVerifyMail(ctx context.Context, lang, email, owner, project, raw string) error {
	link := s.BaseURL + "/c/" + raw
	m := messages[lang]
	return s.simpleMail(ctx, email, fmt.Sprintf(m["mail.verify.subject"], owner, project), m["mail.verify.title"],
		fmt.Sprintf(m["mail.verify.body"], owner, project), m["mail.verify.cta"], link,
		m["mail.verify.note"], m["mail.verify.why"])
}
