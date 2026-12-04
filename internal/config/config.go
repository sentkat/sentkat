// Package config 는 환경 변수에서 설정을 읽는다.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Addr        string // 서버가 듣는 주소
	DatabaseURL string // PostgreSQL 접속 주소
	BaseURL     string // 메일 링크에 쓰는 바깥 주소. 코드에 박지 않는다
	OSVBaseURL  string // OSV 데이터 받는 곳
	OSVSync     bool   // false 면 OSV·KEV 를 받지 않는다(개발 중 네트워크 없이 돌릴 때)
	KEVURL      string // CISA KEV JSON 피드
	Secret      string // 메일 링크 토큰 서명에 쓰는 비밀 값(32자 이상)

	Mail           string // log, resend, smtp
	MailFrom       string // 보내는 사람. 예: Sentkat 알림 <alerts@sentkat.example>
	ResendKey      string
	SMTPURL        string // smtp://사용자:비밀번호@호스트:587
	MailDailyLimit int    // 하루에 보낼 메일 수 상한(UTC 기준). 0 이면 제한 없음

	TrustedProxies []string // 앞단 프록시 주소(쉼표 구분). 이 주소에서 온 요청만 X-Forwarded-For 를 믿는다
}

func Load() (Config, error) {
	c := Config{
		Addr:        get("SENTKAT_ADDR", ":8080"),
		DatabaseURL: os.Getenv("SENTKAT_DATABASE_URL"),
		BaseURL:     get("SENTKAT_BASE_URL", "http://localhost:8080"),
		OSVBaseURL:  get("SENTKAT_OSV_URL", "https://osv-vulnerabilities.storage.googleapis.com"),
		OSVSync:     get("SENTKAT_OSV_SYNC", "on") != "off",
		KEVURL:      get("SENTKAT_KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
		Secret:      os.Getenv("SENTKAT_SECRET"),
		Mail:        get("SENTKAT_MAIL", "log"),
		MailFrom:    get("SENTKAT_MAIL_FROM", "Sentkat <alerts@localhost>"),
		ResendKey:   os.Getenv("SENTKAT_RESEND_KEY"),
		SMTPURL:     os.Getenv("SENTKAT_SMTP_URL"),
	}
	for _, p := range strings.Split(os.Getenv("SENTKAT_TRUSTED_PROXIES"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			c.TrustedProxies = append(c.TrustedProxies, p)
		}
	}
	if c.DatabaseURL == "" {
		return c, fmt.Errorf("SENTKAT_DATABASE_URL 이 비어 있습니다")
	}
	if len(c.Secret) < 32 {
		return c, fmt.Errorf("SENTKAT_SECRET 은 32자 이상이어야 합니다(메일 링크 서명용, 예: openssl rand -hex 32)")
	}
	// Resend 무료 플랜은 하루 100통(UTC 자정 초기화). 다른 방식은 기본 제한 없음.
	def := "0"
	if c.Mail == "resend" {
		def = "100"
	}
	n, err := strconv.Atoi(get("SENTKAT_MAIL_DAILY_LIMIT", def))
	if err != nil || n < 0 {
		return c, fmt.Errorf("SENTKAT_MAIL_DAILY_LIMIT 는 0 이상의 숫자여야 합니다")
	}
	c.MailDailyLimit = n
	switch c.Mail {
	case "log":
	case "resend":
		if c.ResendKey == "" {
			return c, fmt.Errorf("SENTKAT_MAIL=resend 면 SENTKAT_RESEND_KEY 가 필요합니다")
		}
	case "smtp":
		if c.SMTPURL == "" {
			return c, fmt.Errorf("SENTKAT_MAIL=smtp 면 SENTKAT_SMTP_URL 이 필요합니다")
		}
	default:
		return c, fmt.Errorf("SENTKAT_MAIL 은 log, resend, smtp 중 하나여야 합니다")
	}
	return c, nil
}

func get(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
