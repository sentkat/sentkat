// Package mail 은 메일을 보낸다. 보내는 방법은 바꿔 끼울 수 있다(로그, Resend, SMTP).
package mail

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Message struct {
	From    string
	To      string
	Subject string
	HTML    string
	Text    string
	Headers map[string]string // List-Unsubscribe 등
	// IdempotencyKey 는 같은 메일을 두 번 보내지 않게 하는 값(Resend 는 24시간 동안 기억).
	IdempotencyKey string
}

type Mailer interface {
	Send(ctx context.Context, m Message) error
}

// RetryAfterError 는 잠시 뒤 다시 보내야 하는 오류(발송 서비스의 횟수 제한, 하루 한도).
type RetryAfterError struct {
	After time.Duration
	Err   error
}

func (e *RetryAfterError) Error() string { return e.Err.Error() }

// Log 는 메일을 보내지 않고 로그로만 남긴다(개발용, 메일 설정이 없는 내 서버).
type Log struct{ Logger *slog.Logger }

func (l Log) Send(_ context.Context, m Message) error {
	lg := l.Logger
	if lg == nil {
		lg = slog.Default()
	}
	lg.Info("메일(보내지 않음)", "to", m.To, "subject", m.Subject, "text", m.Text)
	return nil
}

// Resend 는 Resend API 로 보낸다. https://resend.com/docs/api-reference/emails/send-email
type Resend struct {
	APIKey  string
	BaseURL string // 비어 있으면 https://api.resend.com
	HTTP    *http.Client
}

func (r Resend) Send(ctx context.Context, m Message) error {
	base := r.BaseURL
	if base == "" {
		base = "https://api.resend.com"
	}
	body := map[string]any{"from": m.From, "to": []string{m.To}, "subject": m.Subject, "html": m.HTML, "text": m.Text}
	if len(m.Headers) > 0 {
		body["headers"] = m.Headers
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/emails", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sentkat/0.1") // Resend 는 User-Agent 가 없으면 403
	if m.IdempotencyKey != "" {
		req.Header.Set("Idempotency-Key", m.IdempotencyKey)
	}
	client := r.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return &RetryAfterError{After: time.Minute, Err: err}
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusTooManyRequests:
		after := time.Minute
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			after = time.Duration(s) * time.Second
		}
		// 하루·한 달 한도는 다음 날까지 기다린다.
		if bytes.Contains(msg, []byte("daily_quota_exceeded")) || bytes.Contains(msg, []byte("monthly_quota_exceeded")) {
			after = untilNextUTCDay(time.Now())
		}
		return &RetryAfterError{After: after, Err: fmt.Errorf("resend 429: %s", msg)}
	case resp.StatusCode >= 500:
		return &RetryAfterError{After: 5 * time.Minute, Err: fmt.Errorf("resend %d: %s", resp.StatusCode, msg)}
	default:
		return fmt.Errorf("resend %d: %s", resp.StatusCode, msg)
	}
}

func untilNextUTCDay(now time.Time) time.Duration {
	u := now.UTC()
	next := time.Date(u.Year(), u.Month(), u.Day()+1, 0, 0, 0, 0, time.UTC)
	return next.Sub(u)
}

// SMTP 는 smtp://사용자:비밀번호@호스트:포트 로 보낸다. 서버가 지원하면 STARTTLS 를 쓴다.
type SMTP struct{ URL string }

func (s SMTP) Send(_ context.Context, m Message) error {
	u, err := url.Parse(s.URL)
	if err != nil {
		return err
	}
	host := u.Hostname()
	var auth smtp.Auth
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = smtp.PlainAuth("", u.User.Username(), pw, host)
	}
	from, err := mail.ParseAddress(m.From)
	if err != nil {
		return err
	}
	raw, err := buildMIME(m)
	if err != nil {
		return err
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(host, "587")
	}
	if u.Scheme == "smtps" {
		return sendTLS(addr, host, auth, from.Address, m.To, raw)
	}
	err = smtp.SendMail(addr, auth, from.Address, []string{m.To}, raw)
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 400 && te.Code < 500 {
		return &RetryAfterError{After: 5 * time.Minute, Err: err}
	}
	return err
}

func sendTLS(addr, host string, auth smtp.Auth, from, to string, raw []byte) error {
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: host})
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func buildMIME(m Message) ([]byte, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := map[string]string{
		"From":         m.From,
		"To":           m.To,
		"Subject":      mime.QEncoding.Encode("utf-8", m.Subject),
		"Date":         time.Now().Format(time.RFC1123Z),
		"MIME-Version": "1.0",
		"Content-Type": "multipart/alternative; boundary=" + mw.Boundary(),
	}
	for k, v := range m.Headers {
		h[k] = v
	}
	var head strings.Builder
	for k, v := range h {
		if strings.ContainsAny(k+v, "\r\n") {
			return nil, fmt.Errorf("메일 헤더에 줄바꿈이 있음: %s", k)
		}
		head.WriteString(k + ": " + v + "\r\n")
	}
	head.WriteString("\r\n")
	for _, part := range []struct{ ct, body string }{{"text/plain", m.Text}, {"text/html", m.HTML}} {
		w, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.ct + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"8bit"},
		})
		if err != nil {
			return nil, err
		}
		w.Write([]byte(part.body))
	}
	mw.Close()
	return append([]byte(head.String()), buf.Bytes()...), nil
}
