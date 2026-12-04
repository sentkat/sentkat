package mail

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestResend(t *testing.T) {
	var got struct {
		auth, ua, idem string
		body           map[string]any
	}
	status := http.StatusOK
	respBody := `{"id":"49a3999c"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.auth, got.ua, got.idem = r.Header.Get("Authorization"), r.Header.Get("User-Agent"), r.Header.Get("Idempotency-Key")
		json.NewDecoder(r.Body).Decode(&got.body)
		if status == 429 {
			w.Header().Set("Retry-After", "7")
		}
		w.WriteHeader(status)
		w.Write([]byte(respBody))
	}))
	defer srv.Close()

	r := Resend{APIKey: "re_test", BaseURL: srv.URL}
	m := Message{From: "Sentkat <a@b.example>", To: "ops@example.com", Subject: "[Sentkat] 긴급 · p", HTML: "<p>x</p>", Text: "x",
		Headers: map[string]string{"List-Unsubscribe": "<https://s.example/u/x>"}, IdempotencyKey: "outbox-1"}
	if err := r.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if got.auth != "Bearer re_test" || got.ua == "" || got.idem != "outbox-1" {
		t.Fatalf("헤더: %+v", got)
	}
	if got.body["subject"] != m.Subject || got.body["to"].([]any)[0] != "ops@example.com" || got.body["headers"] == nil {
		t.Fatalf("본문: %v", got.body)
	}

	status, respBody = 429, `{"name":"rate_limit_exceeded"}`
	var ra *RetryAfterError
	if err := r.Send(context.Background(), m); !errors.As(err, &ra) || ra.After != 7*time.Second {
		t.Fatalf("429 는 Retry-After 만큼 기다려야 함: %v", err)
	}
	respBody = `{"name":"daily_quota_exceeded"}`
	if err := r.Send(context.Background(), m); !errors.As(err, &ra) || ra.After < time.Second || ra.After > 24*time.Hour {
		t.Fatalf("하루 한도는 다음 UTC 자정까지: %v", err)
	}
	status, respBody = 422, `{"name":"invalid_parameter"}`
	if err := r.Send(context.Background(), m); err == nil || errors.As(err, &ra) {
		t.Fatalf("422 는 다시 보내지 않는 오류: %v", err)
	}
}

func TestBuildMIMERejectsHeaderInjection(t *testing.T) {
	_, err := buildMIME(Message{From: "a@b", To: "c@d", Subject: "s", Headers: map[string]string{"X": "a\r\nBcc: evil@x"}})
	if err == nil || !strings.Contains(err.Error(), "줄바꿈") {
		t.Fatalf("헤더 줄바꿈은 거절해야 함: %v", err)
	}
}
