// sentkat 서버: 웹 화면, 업로드 API, 주기 작업을 한 실행 파일에서 돌린다.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/alert"
	"github.com/sentkat/sentkat/internal/cleanup"
	"github.com/sentkat/sentkat/internal/config"
	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/kev"
	"github.com/sentkat/sentkat/internal/mail"
	"github.com/sentkat/sentkat/internal/osv"
	"github.com/sentkat/sentkat/internal/scan"
	"github.com/sentkat/sentkat/internal/upload"
	"github.com/sentkat/sentkat/internal/vulndb"
	"github.com/sentkat/sentkat/internal/web"
)

func main() {
	if err := run(); err != nil {
		slog.Error("서버 종료", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	conn, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer conn.Close()

	if os.Getenv("GIN_MODE") == "" {
		gin.SetMode(gin.ReleaseMode) // 디버그 출력은 GIN_MODE=debug 로 켠다
	}
	r := gin.New()
	// 사용자 IP(로그인 위치)는 믿을 수 있는 프록시가 넘긴 X-Forwarded-For 만 쓴다. 없으면 연결한 주소.
	if err := r.SetTrustedProxies(cfg.TrustedProxies); err != nil {
		return fmt.Errorf("SENTKAT_TRUSTED_PROXIES: %w", err)
	}
	r.Use(gin.Recovery())
	// 상태 확인은 DB 가 살아 있는지만 알린다. 데이터 받기 상태·오류 같은 내부 정보는 밖에 보이지 않게 한다.
	r.GET("/healthz", func(c *gin.Context) {
		pctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		defer cancel()
		if err := conn.PingContext(pctx); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"db": "down"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"db": "ok"})
	})

	(&upload.Handler{DB: conn, BaseURL: cfg.BaseURL}).Register(r)

	scanner := &scan.Scanner{DB: conn, Log: slog.Default()}
	wake := make(chan struct{}, 1)
	if cfg.OSVSync {
		syncer := &vulndb.Syncer{DB: conn, BaseURL: cfg.OSVBaseURL}
		kevSyncer := &kev.Syncer{DB: conn, URL: cfg.KEVURL}
		var kevAt time.Time
		go every(ctx, 15*time.Minute, func() {
			initial := false
			for _, eco := range osv.Ecosystems {
				res, err := syncer.Sync(ctx, eco)
				if err != nil {
					slog.Error("OSV 받기 실패", "eco", eco, "err", err)
					continue
				}
				slog.Info("OSV 받음", "eco", eco, "initial", res.Initial, "records", res.Records,
					"marked_projects", res.Marked, "took", res.Duration.Round(time.Second))
				initial = initial || res.Initial
			}
			// KEV 는 한 시간마다, 그리고 OSV 를 처음 적재한 직후에 받는다(취약점이 있어야 표시할 수 있음).
			if initial || time.Since(kevAt) >= time.Hour {
				if res, err := kevSyncer.Sync(ctx); err != nil {
					slog.Error("KEV 받기 실패", "err", err)
				} else {
					kevAt = time.Now()
					slog.Info("KEV 받음", "total", res.Total, "marked", res.Marked, "unmarked", res.Unmarked)
				}
			}
			select {
			case wake <- struct{}{}:
			default:
			}
		})
	}
	var mailer mail.Mailer = mail.Log{Logger: slog.Default()}
	switch cfg.Mail {
	case "resend":
		mailer = mail.Resend{APIKey: cfg.ResendKey}
	case "smtp":
		mailer = mail.SMTP{URL: cfg.SMTPURL}
	}
	builder := &alert.Builder{DB: conn, Secret: cfg.Secret, Log: slog.Default()}
	dispatcher := &alert.Dispatcher{DB: conn, Mailer: mailer, From: cfg.MailFrom, BaseURL: cfg.BaseURL,
		Secret: cfg.Secret, DailyLimit: cfg.MailDailyLimit, Log: slog.Default()}
	(&web.Server{DB: conn, BaseURL: cfg.BaseURL, Secret: cfg.Secret, Mailer: mailer, From: cfg.MailFrom, Log: slog.Default(),
		Details: &vulndb.Details{DB: conn, BaseURL: cfg.OSVBaseURL}}).Register(r)
	// 대조 작업: 업로드나 OSV 변경으로 표시된 프로젝트를 몇 초마다 확인한다.
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			if _, err := scanner.RunPending(ctx); err != nil && ctx.Err() == nil {
				slog.Error("대조 실패", "err", err)
			}
			// 대조 결과로 알림을 만들고 메일 큐를 보낸다.
			if res, err := builder.Run(ctx); err != nil && ctx.Err() == nil {
				slog.Error("알림 만들기 실패", "err", err)
			} else if res.Queued > 0 {
				slog.Info("알림 만듦", "alerts", res.Alerts, "queued", res.Queued)
			}
			if res, err := dispatcher.Run(ctx); err != nil && ctx.Err() == nil {
				slog.Error("메일 보내기 실패", "err", err)
			} else if res.Sent+res.Failed+res.Postponed > 0 {
				slog.Info("메일", "sent", res.Sent, "failed", res.Failed, "postponed", res.Postponed, "skipped", res.Skipped)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-wake:
			}
		}
	}()

	// 끝난 것(확인하지 않은 채 링크가 끝난 참여 인원, 로그아웃·만료된 세션)을 1시간마다 지운다.
	go every(ctx, time.Hour, func() {
		if res, err := cleanup.Run(ctx, conn, time.Now()); err != nil && ctx.Err() == nil {
			slog.Error("끝난 기록 지우기 실패", "err", err)
		} else if res.Channels+res.Sessions+res.Events > 0 {
			slog.Info("끝난 기록 지움", "channels", res.Channels, "sessions", res.Sessions, "project_events", res.Events)
		}
	})

	srv := &http.Server{Addr: cfg.Addr, Handler: headAsGet(r), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("서버 시작", "addr", cfg.Addr)

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// every 는 바로 한 번 돌리고, 끝난 뒤 interval 마다 다시 돌린다(겹쳐 돌지 않음).
func every(ctx context.Context, interval time.Duration, f func()) {
	for {
		f()
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// headAsGet 은 HEAD 요청을 GET 화면으로 처리한다(가동 감시·링크 검사 도구가 HEAD 로 묻는다).
// 원래 요청은 그대로 두고 복사본만 GET 으로 바꾸므로, net/http 가 응답 본문은 보내지 않는다.
func headAsGet(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			r2 := r.Clone(r.Context())
			r2.Method = http.MethodGet
			h.ServeHTTP(w, r2)
			return
		}
		h.ServeHTTP(w, r)
	})
}
