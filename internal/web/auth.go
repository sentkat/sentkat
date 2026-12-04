package web

// 아이디·비밀번호 로그인(직접 설치해 쓰는 판).
//   - 처음 설치하면 /setup 에서 관리자 계정을 만든다. 계정이 하나라도 있으면 /setup 은 닫힌다.
//   - 그다음 계정은 관리자가 '설정 › 사용자'에서 임시 비밀번호로 만든다. 처음 로그인하면 비밀번호부터 바꾼다.
//   - 비밀번호는 bcrypt 해시만 저장한다. 10번 연달아 틀리면 15분 동안 잠근다.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/token"
)

const (
	MinPassword = 10
	MaxPassword = 72 // bcrypt 가 받는 최대 바이트
	MaxFailures = 10
	LockFor     = 15 * time.Minute
	bcryptCost  = 12
)

var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

// dummyHash 는 없는 아이디로 로그인할 때도 같은 시간이 걸리게 비교하는 값.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("sentkat-dummy-password"), bcryptCost)

func normEmail(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || len(s) > 254 {
		return "", false
	}
	return s, true
}

// normUsername 은 소문자 영숫자와 . _ - 로 2~32자.
func normUsername(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	return s, usernameRe.MatchString(s)
}

// checkPassword 는 길이만 본다(10자 이상, 72바이트 이하). 틀리면 안내 문구 키를 돌려준다.
func checkPassword(p string) string {
	switch {
	case len([]rune(p)) < MinPassword:
		return "pw.short"
	case len(p) > MaxPassword:
		return "pw.long"
	}
	return ""
}

func hashPassword(p string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(p), bcryptCost)
	return string(h), err
}

func (s *Server) userCount(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// ---- 처음 설치: 관리자 계정 ----

func (s *Server) setupPage(c *gin.Context) {
	if n, err := s.userCount(c.Request.Context()); err != nil {
		s.serverError(c, err)
		return
	} else if n > 0 {
		s.notFound(c)
		return
	}
	s.render(c, http.StatusOK, "setup.html", nil)
}

func (s *Server) setupSubmit(c *gin.Context) {
	ctx := c.Request.Context()
	form := newUserForm(c)
	if form.Error != "" {
		s.render(c, http.StatusBadRequest, "setup.html", gin.H{"Form": form})
		return
	}
	var userID int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		// 두 사람이 동시에 설치 화면을 보내도 관리자는 한 명만 생기게 잠근다.
		if _, err := tx.ExecContext(ctx, `LOCK TABLE users IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errSetupDone
		}
		id, err := createUser(ctx, tx, form, true, false, s.lang(c), tzOf(c), s.now())
		userID = id
		return err
	})
	if errors.Is(err, errSetupDone) {
		s.notFound(c)
		return
	}
	if err != nil {
		s.serverError(c, err)
		return
	}
	if err := s.startSession(c, userID); err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, "/"+s.lang(c)+"/projects")
}

var errSetupDone = errors.New("이미 설치됨")

type userForm struct {
	Username, Email, Error string
	Admin                  bool
	password               string
}

func newUserForm(c *gin.Context) userForm {
	f := userForm{Username: c.PostForm("username"), Email: c.PostForm("email"), Admin: c.PostForm("admin") == "on", password: c.PostForm("password")}
	u, ok := normUsername(f.Username)
	if !ok {
		f.Error = "user.bad_name"
		return f
	}
	f.Username = u
	if strings.TrimSpace(f.Email) != "" {
		e, ok := normEmail(f.Email)
		if !ok {
			f.Error = "login.bad_email"
			return f
		}
		f.Email = e
	} else {
		f.Email = ""
	}
	f.Error = checkPassword(f.password)
	return f
}

func tzOf(c *gin.Context) string {
	tz := c.PostForm("tz")
	if _, err := time.LoadLocation(tz); err != nil || tz == "" {
		return "Asia/Seoul"
	}
	return tz
}

// createUser 는 계정과 개인 워크스페이스를 만든다. 이메일이 있으면 그 주소를 확인된 참여 인원으로 넣어
// 새 프로젝트의 기본 알림 주소가 되게 한다.
func createUser(ctx context.Context, tx *sql.Tx, f userForm, admin, mustChange bool, lang, tz string, now time.Time) (int64, error) {
	hash, err := hashPassword(f.password)
	if err != nil {
		return 0, err
	}
	var email any
	if f.Email != "" {
		email = f.Email
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO users (username, email, password_hash, is_admin, must_change_password, lang, timezone, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
		f.Username, email, hash, admin, mustChange, lang, tz, now).Scan(&id); err != nil {
		return 0, err
	}
	var ws int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO workspaces (name, created_at) VALUES ($1, $2) RETURNING id`, f.Username, now).Scan(&ws); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO memberships (user_id, workspace_id, role) VALUES ($1, $2, 'owner')`, id, ws); err != nil {
		return 0, err
	}
	if f.Email != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO channels (workspace_id, kind, email, lang, timezone, verified_at, created_by, created_at)
			VALUES ($1, 'email', $2, $3, $4, $5, $6, $5)`, ws, f.Email, lang, tz, now, id); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// ---- 로그인 ----

func (s *Server) loginPage(c *gin.Context) {
	if s.user(c) != nil {
		c.Redirect(http.StatusFound, "/"+s.lang(c)+"/projects")
		return
	}
	if n, err := s.userCount(c.Request.Context()); err == nil && n == 0 {
		c.Redirect(http.StatusFound, "/"+s.lang(c)+"/setup")
		return
	}
	s.render(c, http.StatusOK, "login.html", gin.H{"Next": safeNext(c.Query("next"))})
}

// loginSubmit 은 아이디·비밀번호를 확인한다. 없는 아이디와 틀린 비밀번호는 같은 안내를 보여 준다.
func (s *Server) loginSubmit(c *gin.Context) {
	ctx := c.Request.Context()
	now := s.now()
	next := safeNext(c.PostForm("next"))
	name := strings.ToLower(strings.TrimSpace(c.PostForm("username")))
	pw := c.PostForm("password")
	fail := func(key string) {
		s.render(c, http.StatusUnauthorized, "login.html", gin.H{"Next": next, "Error": key, "Username": c.PostForm("username")})
	}
	var (
		id     int64
		hash   string
		locked sql.NullTime
	)
	err := s.DB.QueryRowContext(ctx, `SELECT id, password_hash, locked_until FROM users WHERE lower(username) = $1`, name).Scan(&id, &hash, &locked)
	if errors.Is(err, sql.ErrNoRows) {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(pw))
		fail("login.wrong")
		return
	}
	if err != nil {
		s.serverError(c, err)
		return
	}
	if locked.Valid && now.Before(locked.Time) {
		fail("login.locked")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) != nil {
		// 10번 연달아 틀리면 15분 잠근다(잠금이 풀린 뒤 처음 틀리면 1부터 다시 셈).
		if _, err := s.DB.ExecContext(ctx, `
			UPDATE users SET failed_logins = CASE WHEN locked_until IS NOT NULL AND locked_until <= $2 THEN 1 ELSE failed_logins + 1 END,
				locked_until = CASE WHEN (CASE WHEN locked_until IS NOT NULL AND locked_until <= $2 THEN 1 ELSE failed_logins + 1 END) >= $3
					THEN $2::timestamptz + make_interval(secs => $4) ELSE NULL END
			WHERE id = $1`, id, now, MaxFailures, LockFor.Seconds()); err != nil {
			s.serverError(c, err)
			return
		}
		fail("login.wrong")
		return
	}
	tz := tzOf(c)
	if _, err := s.DB.ExecContext(ctx, `UPDATE users SET failed_logins = 0, locked_until = NULL, timezone = $2, lang = $3 WHERE id = $1`,
		id, tz, s.lang(c)); err != nil {
		s.serverError(c, err)
		return
	}
	if err := s.startSession(c, id); err != nil {
		s.serverError(c, err)
		return
	}
	if next == "" {
		next = "/" + s.lang(c) + "/projects"
	}
	c.Redirect(http.StatusSeeOther, next)
}

// startSession 은 세션을 만들고 쿠키를 심는다. 같은 브라우저(기기 표시가 같음)의 예전 세션은 닫는다.
func (s *Server) startSession(c *gin.Context, userID int64) error {
	ctx := c.Request.Context()
	now := s.now()
	raw, hash := token.New("s_")
	dev, err := c.Cookie(deviceCookie)
	if err != nil || !strings.HasPrefix(dev, "d_") || len(dev) > 100 {
		dev, _ = token.New("d_")
	}
	devHash := token.Hash(dev)
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND device_hash = $2 AND revoked_at IS NULL`,
			userID, devHash, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO sessions (user_id, token_hash, user_agent, device_hash, created_at, last_seen_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $5, $6)`, userID, hash, truncate(c.Request.UserAgent(), 200), devHash, now, now.Add(SessionTTL))
		return err
	})
	if err != nil {
		return err
	}
	s.setSession(c, raw)
	http.SetCookie(c.Writer, &http.Cookie{Name: deviceCookie, Value: dev, Path: "/", MaxAge: 400 * 24 * 3600,
		HttpOnly: true, Secure: strings.HasPrefix(s.BaseURL, "https://"), SameSite: http.SameSiteLaxMode})
	return nil
}

func (s *Server) setSession(c *gin.Context, raw string) {
	secure := strings.HasPrefix(s.BaseURL, "https://")
	http.SetCookie(c.Writer, &http.Cookie{Name: sessionCookie, Value: raw, Path: "/", MaxAge: int(SessionTTL.Seconds()),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
}

func (s *Server) logout(c *gin.Context, u *User) {
	if _, err := s.DB.ExecContext(c.Request.Context(), `UPDATE sessions SET revoked_at = $2 WHERE id = $1`, u.SessionID, s.now()); err != nil {
		s.serverError(c, err) // 세션이 서버에서 끊기지 않았는데 끊긴 것처럼 보이지 않게
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/login")
}

// ---- 내 계정 ----

type sessionRow struct {
	ID            int64
	Device        string
	Created, Seen time.Time
	Current       bool
}

// accountPage 는 내 계정, 비밀번호 바꾸기, 로그인된 기기(기기 이름, 마지막 사용)를 보여 준다.
func (s *Server) accountPage(c *gin.Context, u *User) {
	rows, err := s.DB.QueryContext(c.Request.Context(), `
		SELECT id, COALESCE(user_agent, ''), created_at, COALESCE(last_seen_at, created_at)
		FROM sessions WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
		ORDER BY id = $3 DESC, COALESCE(last_seen_at, created_at) DESC`, u.ID, s.now(), u.SessionID)
	if err != nil {
		s.serverError(c, err)
		return
	}
	defer rows.Close()
	var list []sessionRow
	for rows.Next() {
		var r sessionRow
		var ua string
		if err := rows.Scan(&r.ID, &ua, &r.Created, &r.Seen); err != nil {
			s.serverError(c, err)
			return
		}
		r.Device, r.Current = device(ua), r.ID == u.SessionID
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		s.serverError(c, err)
		return
	}
	s.render(c, http.StatusOK, "account.html", gin.H{"Sessions": list, "Must": u.MustChange, "PW": c.Query("pw")})
}

// changePassword 는 지금 비밀번호를 확인하고 새 비밀번호로 바꾼다. 다른 기기의 세션은 모두 끊는다.
func (s *Server) changePassword(c *gin.Context, u *User) {
	ctx := c.Request.Context()
	back := "/" + u.Lang + "/settings/account?pw="
	var hash string
	if err := s.DB.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = $1`, u.ID).Scan(&hash); err != nil {
		s.serverError(c, err)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(c.PostForm("current"))) != nil {
		c.Redirect(http.StatusSeeOther, back+"wrong")
		return
	}
	next := c.PostForm("new")
	if key := checkPassword(next); key != "" {
		c.Redirect(http.StatusSeeOther, back+strings.TrimPrefix(key, "pw."))
		return
	}
	if next != c.PostForm("confirm") {
		c.Redirect(http.StatusSeeOther, back+"mismatch")
		return
	}
	nh, err := hashPassword(next)
	if err != nil {
		s.serverError(c, err)
		return
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = $2, must_change_password = false WHERE id = $1`, u.ID, nh); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`, u.ID, u.SessionID, s.now())
		return err
	})
	if err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, back+"ok")
}

// logoutSession 은 내 다른 기기 하나를 로그아웃시킨다.
func (s *Server) logoutSession(c *gin.Context, u *User) {
	sid, _ := strconv.ParseInt(c.Param("sid"), 10, 64)
	if _, err := s.DB.ExecContext(c.Request.Context(),
		`UPDATE sessions SET revoked_at = $3 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, sid, u.ID, s.now()); err != nil {
		s.serverError(c, err)
		return
	}
	if sid == u.SessionID {
		http.SetCookie(c.Writer, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
		c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/login")
		return
	}
	c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/settings/account")
}

// logoutAll 은 모든 기기의 세션을 바로 끊는다.
func (s *Server) logoutAll(c *gin.Context, u *User) {
	if _, err := s.DB.ExecContext(c.Request.Context(), `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`, u.ID, s.now()); err != nil {
		s.serverError(c, err)
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/login")
}

// ---- 사용자 관리(관리자) ----

type userRow struct {
	ID                    int64
	Username, Email       string
	Admin, MustChange, Me bool
	Locked                bool
	Created               time.Time
}

func (s *Server) usersPage(c *gin.Context, u *User) {
	rows, err := s.DB.QueryContext(c.Request.Context(), `
		SELECT id, username, COALESCE(email, ''), is_admin, must_change_password, COALESCE(locked_until > $1, false), created_at
		FROM users ORDER BY lower(username)`, s.now())
	if err != nil {
		s.serverError(c, err)
		return
	}
	defer rows.Close()
	var list []userRow
	for rows.Next() {
		var r userRow
		if err := rows.Scan(&r.ID, &r.Username, &r.Email, &r.Admin, &r.MustChange, &r.Locked, &r.Created); err != nil {
			s.serverError(c, err)
			return
		}
		r.Me = r.ID == u.ID
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		s.serverError(c, err)
		return
	}
	s.render(c, http.StatusOK, "users.html", gin.H{"Users": list, "Done": c.Query("done"), "Error": c.Query("error")})
}

// addUser 는 임시 비밀번호로 계정을 만든다. 처음 로그인하면 비밀번호를 바꿔야 한다.
func (s *Server) addUser(c *gin.Context, u *User) {
	ctx := c.Request.Context()
	back := "/" + u.Lang + "/settings/users"
	form := newUserForm(c)
	if form.Error != "" {
		c.Redirect(http.StatusSeeOther, back+"?error="+form.Error)
		return
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		_, err := createUser(ctx, tx, form, form.Admin, true, u.Lang, u.TZ, s.now())
		return err
	})
	if err != nil {
		if strings.Contains(err.Error(), "users_username") {
			c.Redirect(http.StatusSeeOther, back+"?error=user.taken")
			return
		}
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, back+"?done=added")
}

// resetPassword 는 관리자가 임시 비밀번호를 정해 준다. 그 사람의 세션은 모두 끊고 잠금도 푼다.
func (s *Server) resetPassword(c *gin.Context, u *User) {
	ctx := c.Request.Context()
	back := "/" + u.Lang + "/settings/users"
	id, _ := strconv.ParseInt(c.Param("uid"), 10, 64)
	pw := c.PostForm("password")
	if key := checkPassword(pw); key != "" {
		c.Redirect(http.StatusSeeOther, back+"?error="+key)
		return
	}
	h, err := hashPassword(pw)
	if err != nil {
		s.serverError(c, err)
		return
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = $2, must_change_password = true, failed_logins = 0, locked_until = NULL
			WHERE id = $1`, id, h)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		_, err = tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`, id, s.now())
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		s.notFound(c)
		return
	}
	if err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, back+"?done=reset")
}

// deleteUser 는 계정과 그 사람 혼자 쓰던 워크스페이스(프로젝트·토큰·참여 인원·알림)를 지운다. 자기 자신은 지울 수 없다.
func (s *Server) deleteUser(c *gin.Context, u *User) {
	ctx := c.Request.Context()
	back := "/" + u.Lang + "/settings/users"
	id, _ := strconv.ParseInt(c.Param("uid"), 10, 64)
	if id == u.ID {
		c.Redirect(http.StatusSeeOther, back+"?error=user.self")
		return
	}
	// 되돌릴 수 없으니 지울 사람의 아이디를 똑같이 입력해야 지운다.
	var username string
	if err := s.DB.QueryRowContext(ctx, `SELECT username FROM users WHERE id = $1`, id).Scan(&username); errors.Is(err, sql.ErrNoRows) {
		s.notFound(c)
		return
	} else if err != nil {
		s.serverError(c, err)
		return
	}
	if strings.TrimSpace(c.PostForm("confirm")) != username {
		c.Redirect(http.StatusSeeOther, back+"?error=user.delete_mismatch")
		return
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockPackages(ctx, tx); err != nil {
			return err
		}
		var ws, projects []int64
		if err := scanIDs(ctx, tx, &ws, `
			SELECT workspace_id FROM memberships m WHERE user_id = $1
			AND NOT EXISTS (SELECT 1 FROM memberships o WHERE o.workspace_id = m.workspace_id AND o.user_id <> $1)`, id); err != nil {
			return err
		}
		if err := scanIDs(ctx, tx, &projects, `SELECT id FROM projects WHERE workspace_id = ANY($1::bigint[])`, ws); err != nil {
			return err
		}
		pkgs, err := projectPackages(ctx, tx, projects)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM workspaces WHERE id = ANY($1::bigint[])`, ws); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return dropOrphanPackages(ctx, tx, pkgs)
	})
	if errors.Is(err, sql.ErrNoRows) {
		s.notFound(c)
		return
	}
	if err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, back+"?done=deleted")
}

// projectPackages 는 프로젝트들이 가리키는 패키지 번호. 프로젝트를 지운 뒤 아무도 안 쓰는 패키지를 지우는 데 쓴다.
func projectPackages(ctx context.Context, tx *sql.Tx, projects []int64) ([]int64, error) {
	var ids []int64
	if len(projects) == 0 {
		return nil, nil
	}
	err := scanIDs(ctx, tx, &ids, `
		SELECT package_id FROM project_packages WHERE project_id = ANY($1::bigint[])
		UNION
		SELECT package_id FROM project_vulns WHERE project_id = ANY($1::bigint[])`, projects)
	return ids, err
}

// dropOrphanPackages 는 지운 프로젝트가 가리키던 패키지 중 이제 아무도 안 쓰는 행을 지운다(사내 이름이 남지 않게).
// 업로드와 겹치지 않게 같은 트랜잭션 처음에 db.LockPackages 를 잡아 둔다.
func dropOrphanPackages(ctx context.Context, tx *sql.Tx, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `
		DELETE FROM packages p WHERE p.id = ANY($1::bigint[])
		AND NOT EXISTS (SELECT 1 FROM project_packages pp WHERE pp.package_id = p.id)
		AND NOT EXISTS (SELECT 1 FROM project_vulns pv WHERE pv.package_id = p.id)`, ids)
	return err
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func scanIDs(ctx context.Context, tx *sql.Tx, out *[]int64, q string, args ...any) error {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		*out = append(*out, id)
	}
	return rows.Err()
}
