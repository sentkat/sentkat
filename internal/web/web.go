// Package web 은 서버 템플릿으로 만든 화면이다.
//
// 주소에 언어를 둔다(/ko/…, /en/…). / 로 오면 고른 언어(쿠키) → 브라우저 언어 순으로 보낸다.
// 로그인은 메일 링크로만 하고, 세션은 7일이다.
// 상태를 바꾸는 요청(POST)은 Origin(없으면 Referer)이 우리 주소인지 확인해 다른 사이트에서 보낸 요청을 막는다.
package web

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/mail"
	"github.com/sentkat/sentkat/internal/token"
	"github.com/sentkat/sentkat/internal/vulndb"
)

//go:embed templates/*.html
var tmplFS embed.FS

const (
	sessionCookie = "sentkat_session"
	deviceCookie  = "sentkat_device" // 브라우저 표시. 같은 브라우저의 세션을 하나로 남기는 데만 쓴다
	langCookie    = "sentkat_lang"
	SessionTTL    = 7 * 24 * time.Hour
	LoginTTL      = 15 * time.Minute
	VerifyTTL     = 7 * 24 * time.Hour
)

type Server struct {
	DB      *sql.DB
	BaseURL string
	Secret  string
	Mailer  mail.Mailer
	From    string
	Now     func() time.Time
	Log     *slog.Logger
	Details *vulndb.Details // 라이브러리 상세의 설명문(없으면 한 줄 요약만)

	tmpl map[string]*template.Template
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// User 는 로그인한 사람.
type User struct {
	ID          int64
	Username    string
	Email       string // 없을 수 있음(알림 받을 주소)
	Admin       bool   // 다른 계정을 만들고 비밀번호를 다시 정해 줄 수 있음
	MustChange  bool   // 관리자가 정해 준 임시 비밀번호라 먼저 바꿔야 함
	Lang        string
	TZ          string
	WorkspaceID int64
	SessionID   int64
}

func (s *Server) Register(r *gin.Engine) {
	s.loadTemplates()
	r.Use(s.sameOrigin, s.loadUser)
	r.GET("/", s.root)
	r.GET("/favicon.svg", favicon)

	for _, lang := range []string{"ko", "en"} {
		g := r.Group("/" + lang)
		g.Use(func(c *gin.Context) { c.Set("lang", lang) })
		g.GET("/login", s.loginPage)
		g.POST("/login", s.loginSubmit)
		g.GET("/setup", s.setupPage)
		g.POST("/setup", s.setupSubmit)
		g.GET("/projects", s.need(s.projectsPage))
		g.GET("/projects/new", s.need(s.newProjectPage))
		g.GET("/projects/:id", s.need(s.projectPage))
		g.GET("/projects/:id/lib", s.need(s.libraryPage))
		g.GET("/projects/:id/history", s.need(s.historyPage))
		g.GET("/projects/:id/settings", s.need(s.projectSettings))
		g.GET("/settings", func(c *gin.Context) { c.Redirect(http.StatusFound, "/"+s.lang(c)+"/settings/people") })
		g.GET("/settings/people", s.need(s.channelsPage))
		g.GET("/settings/alerts", s.need(s.alertSettingsPage))
		// 예전 주소
		g.GET("/channels", func(c *gin.Context) {
			c.Redirect(http.StatusMovedPermanently, "/"+s.lang(c)+"/settings/people")
		})
		g.GET("/settings/account", s.need(s.accountPage))
		g.GET("/settings/users", s.need(s.admin(s.usersPage)))
		g.GET("/settings/mail", s.need(s.admin(s.mailPage)))
		g.GET("/account", func(c *gin.Context) {
			c.Redirect(http.StatusMovedPermanently, "/"+s.lang(c)+"/settings/account")
		})
	}
	// 언어가 없는 주소: 메일 링크와 상태를 바꾸는 요청. 화면 언어는 쿠키·계정·브라우저로 정한다.
	r.POST("/logout", s.need(s.logout))
	r.POST("/logout/all", s.need(s.logoutAll))
	r.POST("/logout/session/:sid", s.need(s.logoutSession))
	r.POST("/account/password", s.need(s.changePassword))
	r.POST("/settings/users", s.need(s.admin(s.addUser)))
	r.POST("/settings/users/:uid/password", s.need(s.admin(s.resetPassword)))
	r.POST("/settings/users/:uid/delete", s.need(s.admin(s.deleteUser)))
	r.POST("/settings/mail/test", s.need(s.admin(s.testMail)))
	r.POST("/projects", s.need(s.createProject))
	r.POST("/projects/:id/token", s.need(s.issueToken))
	r.POST("/projects/:id/token/revoke", s.need(s.revokeToken))
	r.POST("/projects/:id/delete", s.need(s.deleteProject))
	r.POST("/projects/:id/hold", s.need(s.hold))
	r.POST("/projects/:id/unhold", s.need(s.unhold))
	r.POST("/projects/:id/channels", s.need(s.attachChannel))
	r.POST("/projects/:id/channels/:cid/detach", s.need(s.detachChannel))
	r.POST("/channels", s.need(s.addChannel))
	r.POST("/settings/alerts", s.need(s.saveAlertSettings))
	r.GET("/c/:token", s.verifyPage)
	r.POST("/c/:token", s.verifyConfirm)
	r.GET("/a/:token", s.alertDetail)
	r.GET("/a/:token/lib", s.alertLibrary)
	r.GET("/u/:cid/:token", s.unsubPage)
	r.POST("/u/:cid/:token", s.unsubDo)
}

// ---- 공통 ----

func (s *Server) lang(c *gin.Context) string {
	if l, ok := c.Get("lang"); ok {
		return l.(string)
	}
	if u := s.user(c); u != nil {
		return u.Lang
	}
	if ck, err := c.Cookie(langCookie); err == nil && (ck == "ko" || ck == "en") {
		return ck
	}
	return browserLang(c.GetHeader("Accept-Language"))
}

// browserLang 은 Accept-Language 에서 한국어가 영어보다 앞이면 ko, 아니면 en.
func browserLang(h string) string {
	for _, part := range strings.Split(h, ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		switch {
		case strings.HasPrefix(tag, "ko"):
			return "ko"
		case strings.HasPrefix(tag, "en"):
			return "en"
		}
	}
	return "en"
}

func (s *Server) root(c *gin.Context) {
	if n, err := s.userCount(c.Request.Context()); err == nil && n == 0 {
		c.Redirect(http.StatusFound, "/"+s.lang(c)+"/setup") // 처음 설치: 관리자 계정부터
		return
	}
	c.Redirect(http.StatusFound, "/"+s.lang(c)+"/projects")
}

// sameOrigin 은 POST 요청이 우리 화면에서 온 것인지 Origin·Referer 로 확인한다.
func (s *Server) sameOrigin(c *gin.Context) {
	if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead ||
		strings.HasPrefix(c.Request.URL.Path, "/api/") { // 업로드 API 는 토큰으로 확인
		c.Next()
		return
	}
	base, _ := url.Parse(s.BaseURL)
	want := base.Scheme + "://" + base.Host
	src := c.GetHeader("Origin")
	if src == "" {
		if ref, err := url.Parse(c.GetHeader("Referer")); err == nil && ref.Host != "" {
			src = ref.Scheme + "://" + ref.Host
		}
	}
	if src != want {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.Next()
}

func (s *Server) loadUser(c *gin.Context) {
	raw, err := c.Cookie(sessionCookie)
	if err != nil || raw == "" {
		c.Next()
		return
	}
	var u User
	err = s.DB.QueryRowContext(c.Request.Context(), `
		SELECT u.id, u.username, COALESCE(u.email, ''), u.is_admin, u.must_change_password, u.lang, u.timezone, m.workspace_id, se.id
		FROM sessions se
		JOIN users u ON u.id = se.user_id
		JOIN memberships m ON m.user_id = u.id
		WHERE se.token_hash = $1 AND se.revoked_at IS NULL AND se.expires_at > $2
		ORDER BY m.workspace_id LIMIT 1`, token.Hash(raw), s.now()).Scan(&u.ID, &u.Username, &u.Email, &u.Admin, &u.MustChange,
		&u.Lang, &u.TZ, &u.WorkspaceID, &u.SessionID)
	if err == nil {
		c.Set("user", &u)
		// 로그인된 기기 목록의 '마지막 사용'. 5분에 한 번만 쓴다.
		if _, err := s.DB.ExecContext(c.Request.Context(), `UPDATE sessions SET last_seen_at = $2
			WHERE id = $1 AND (last_seen_at IS NULL OR last_seen_at < $2::timestamptz - interval '5 minutes')`, u.SessionID, s.now()); err != nil {
			s.log().Warn("마지막 사용 시각 기록 실패", "err", err)
		}
	}
	c.Next()
}

func (s *Server) user(c *gin.Context) *User {
	if v, ok := c.Get("user"); ok {
		return v.(*User)
	}
	return nil
}

// need 는 로그인이 필요한 화면. 로그인하지 않았으면 로그인 화면으로 보내고 돌아올 주소를 남긴다.
// 관리자가 정해 준 임시 비밀번호로 들어왔으면 비밀번호를 바꾸기 전까지 계정 화면만 쓸 수 있다.
func (s *Server) need(h func(*gin.Context, *User)) gin.HandlerFunc {
	return func(c *gin.Context) {
		u := s.user(c)
		if u == nil {
			if c.Request.Method == http.MethodGet {
				c.Redirect(http.StatusFound, "/"+s.lang(c)+"/login?next="+url.QueryEscape(c.Request.URL.Path))
			} else {
				c.AbortWithStatus(http.StatusUnauthorized)
			}
			return
		}
		if u.MustChange {
			p := c.Request.URL.Path
			if !strings.HasSuffix(p, "/settings/account") && p != "/account/password" && !strings.HasPrefix(p, "/logout") {
				if c.Request.Method == http.MethodGet {
					c.Redirect(http.StatusFound, "/"+u.Lang+"/settings/account?must=1")
				} else {
					c.AbortWithStatus(http.StatusForbidden)
				}
				return
			}
		}
		h(c, u)
	}
}

// admin 은 관리자만 쓰는 화면. 관리자가 아니면 '없는 페이지'.
func (s *Server) admin(h func(*gin.Context, *User)) func(*gin.Context, *User) {
	return func(c *gin.Context, u *User) {
		if !u.Admin {
			s.notFound(c)
			return
		}
		h(c, u)
	}
}

// safeNext 는 로그인 뒤 돌아갈 주소가 우리 사이트 안의 경로인지 확인한다.
func safeNext(next string) string {
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") && !strings.Contains(next, "\\") {
		return next
	}
	return ""
}

func (s *Server) render(c *gin.Context, status int, name string, data gin.H) {
	lang := s.lang(c)
	if data == nil {
		data = gin.H{}
	}
	data["Lang"] = lang
	if _, ok := data["Path"]; !ok { // POST 결과 화면은 어느 탭인지 직접 넘긴다
		data["Path"] = strings.TrimPrefix(strings.TrimPrefix(c.Request.URL.Path, "/ko"), "/en")
	}
	data["User"] = s.user(c)
	if data["User"].(*User) != nil {
		data["Mail"] = s.mailState(c.Request.Context()) // 화면 위 메일 상태 경고
	}
	t := s.tmpl[name]
	c.Header("Content-Type", "text/html; charset=utf-8")
	data["Nonce"] = securePage(c)
	c.Status(status)
	if err := t.ExecuteTemplate(c.Writer, "layout", data); err != nil {
		s.log().Error("화면 그리기 실패", "page", name, "err", err)
	}
}

func (s *Server) loadTemplates() {
	s.tmpl = map[string]*template.Template{}
	pages, _ := tmplFS.ReadDir("templates")
	for _, p := range pages {
		if p.Name() == "layout.html" {
			continue
		}
		s.tmpl[p.Name()] = template.Must(template.New("").Funcs(s.funcs()).ParseFS(tmplFS, "templates/layout.html", "templates/"+p.Name()))
	}
}

// ---- 다른 패키지가 화면을 덧붙일 때 쓰는 것 ----

// AddPage 는 다른 패키지의 화면 템플릿을 공통 머리 띠·스타일(layout)과 함께 등록한다. Register 다음에 부른다.
func (s *Server) AddPage(name string, fsys fs.FS, file string) {
	t := template.Must(template.New("").Funcs(s.funcs()).ParseFS(tmplFS, "templates/layout.html"))
	s.tmpl[name] = template.Must(t.ParseFS(fsys, file))
}

// Render 는 등록된 화면을 그린다.
func (s *Server) Render(c *gin.Context, status int, name string, data gin.H) {
	s.render(c, status, name, data)
}

// Need 는 로그인이 필요한 화면을 감싼다.
func (s *Server) Need(h func(*gin.Context, *User)) gin.HandlerFunc { return s.need(h) }

// NotFound 는 '없는 페이지'를 보여 준다.
func (s *Server) NotFound(c *gin.Context) { s.notFound(c) }

func (s *Server) funcs() template.FuncMap {
	return template.FuncMap{
		"hasPrefix": strings.HasPrefix,
		"add":       func(a, b int) int { return a + b },
		"markdown":  markdown,
		// datetime 은 사용자 시간대의 날짜와 시각(로그인된 기기 목록)
		"datetime": func(lang, tz string, tm time.Time) string {
			if loc, err := time.LoadLocation(tz); err == nil {
				tm = tm.In(loc)
			}
			if lang == "en" {
				return tm.Format("Jan 2, 15:04")
			}
			return fmt.Sprintf("%d월 %d일 %s", tm.Month(), tm.Day(), tm.Format("15:04"))
		},
		"t": func(lang, key string, args ...any) string {
			m := messages[lang]
			v, ok := m[key]
			if !ok {
				v = messages["ko"][key]
			}
			if len(args) > 0 {
				return fmt.Sprintf(v, args...)
			}
			return v
		},
		"date": func(lang string, tm time.Time) string {
			if tm.IsZero() {
				return ""
			}
			if lang == "en" {
				return tm.Format("Jan 2, 2006")
			}
			return fmt.Sprintf("%d년 %d월 %d일", tm.Year(), tm.Month(), tm.Day())
		},
	}
}

// member 는 사용자가 이 프로젝트의 워크스페이스 멤버인지 본다.
func (s *Server) member(ctx context.Context, u *User, projectID int64) (alias string, ok bool) {
	err := s.DB.QueryRowContext(ctx, `
		SELECT p.alias FROM projects p JOIN memberships m ON m.workspace_id = p.workspace_id
		WHERE p.id = $1 AND m.user_id = $2`, projectID, u.ID).Scan(&alias)
	return alias, err == nil
}

// inTx 는 여러 단계를 한 트랜잭션으로 처리한다. 하나라도 실패하면 아무것도 바뀌지 않는다.
func (s *Server) inTx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// serverError 는 오류를 기록하고 '처리하지 못했습니다'를 보여 준다. 실패를 성공처럼 보이지 않게 한다.
func (s *Server) serverError(c *gin.Context, err error) {
	s.log().Error("요청 처리 실패", "path", c.Request.URL.Path, "err", err)
	s.render(c, http.StatusInternalServerError, "message.html", gin.H{"Title": "error.title", "Body": "error.body"})
}

func (s *Server) notFound(c *gin.Context) {
	s.render(c, http.StatusNotFound, "message.html", gin.H{"Title": "notfound.title", "Body": "notfound.body"})
}
