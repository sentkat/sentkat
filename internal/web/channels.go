package web

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/alert"
	"github.com/sentkat/sentkat/internal/token"
)

const maxPerProject = 5 // 프로젝트당 참여 인원·채널 합계

// alertSettingsPage 는 어떤 취약점을 언제 알리는지 보여 주고 바꾸게 한다(워크스페이스 단위).
func (s *Server) alertSettingsPage(c *gin.Context, u *User) {
	var days int
	var high, lower bool
	if err := s.DB.QueryRowContext(c.Request.Context(),
		`SELECT remind_days, remind_high, mail_lower FROM workspaces WHERE id = $1`, u.WorkspaceID).Scan(&days, &high, &lower); err != nil {
		s.serverError(c, err)
		return
	}
	s.render(c, http.StatusOK, "settings_alerts.html", gin.H{
		"RemindDays": days, "RemindHigh": high, "MailLower": lower, "Saved": c.Query("saved") == "1",
		"DayOptions": []int{0, 3, 7, 14},
	})
}

// saveAlertSettings 는 알림 설정을 저장하고, 열린 항목의 다음 재알림 시각을 새 설정으로 다시 잡는다.
func (s *Server) saveAlertSettings(c *gin.Context, u *User) {
	days, err := strconv.Atoi(c.PostForm("remind_days"))
	if err != nil || (days != 0 && days != 3 && days != 7 && days != 14) {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	high, lower := c.PostForm("remind_high") == "on", c.PostForm("mail_lower") == "on"
	ctx := c.Request.Context()
	if err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE workspaces SET remind_days = $2, remind_high = $3, mail_lower = $4 WHERE id = $1`,
			u.WorkspaceID, days, high, lower); err != nil {
			return err
		}
		return alert.Reschedule(ctx, tx, u.WorkspaceID, s.now())
	}); err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/settings/alerts?saved=1")
}

func (s *Server) channelsPage(c *gin.Context, u *User) {
	chans, err := s.channels(c.Request.Context(), u, 0)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	// 붙은 프로젝트 이름
	type row struct {
		channelRow
		Projects []string
	}
	var out []row
	for _, ch := range chans {
		r := row{channelRow: ch}
		rows, err := s.DB.QueryContext(c.Request.Context(), `SELECT p.alias FROM project_channels pc JOIN projects p ON p.id = pc.project_id
			WHERE pc.channel_id = $1 ORDER BY p.alias`, ch.ID)
		if err != nil {
			s.serverError(c, err)
			return
		}
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				rows.Close()
				s.serverError(c, err)
				return
			}
			r.Projects = append(r.Projects, a)
		}
		rows.Close()
		out = append(out, r)
	}
	projects, err := s.projectList(c, u)
	if err != nil {
		s.serverError(c, err)
		return
	}
	s.render(c, http.StatusOK, "channels.html", gin.H{"Channels": out, "Projects": projects, "Added": c.Query("added")})
}

type projectOpt struct {
	ID    int64
	Alias string
}

func (s *Server) projectList(c *gin.Context, u *User) ([]projectOpt, error) {
	rows, err := s.DB.QueryContext(c.Request.Context(), `SELECT id, alias FROM projects WHERE workspace_id = $1 ORDER BY alias`, u.WorkspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []projectOpt
	for rows.Next() {
		var p projectOpt
		if err := rows.Scan(&p.ID, &p.Alias); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// addChannel 은 참여 인원(이메일)을 추가하고 프로젝트에 붙인다.
// 새 주소는 확인 메일의 버튼을 눌러야 알림이 간다. 한 번 확인한 주소는 다른 프로젝트에 바로 붙는다.
func (s *Server) addChannel(c *gin.Context, u *User) {
	ctx := c.Request.Context()
	email, ok := normEmail(c.PostForm("email"))
	pid, _ := strconv.ParseInt(c.PostForm("project"), 10, 64)
	alias, member := s.member(ctx, u, pid)
	back := "/" + u.Lang + "/settings/people"
	if !ok || !member {
		c.Redirect(http.StatusSeeOther, back+"?added=bad")
		return
	}
	// 막힌 주소, 신고가 쌓인 등록자는 추가하지 않는다(안내는 같게 해 등록 여부를 드러내지 않음).
	var blocked, reported bool
	var n int
	if err := s.DB.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM blocked_emails WHERE email_hash = sha256(convert_to($1, 'UTF8'))),
		       (SELECT count(*) >= 3 FROM abuse_reports WHERE registrant_user_id = $2),
		       (SELECT count(*) FROM project_channels WHERE project_id = $3)`, email, u.ID, pid).Scan(&blocked, &reported, &n); err != nil {
		s.serverError(c, err)
		return
	}
	if blocked || reported {
		c.Redirect(http.StatusSeeOther, back+"?added=sent")
		return
	}
	if n >= maxPerProject {
		c.Redirect(http.StatusSeeOther, back+"?added=full")
		return
	}
	now := s.now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()
	var chID int64
	var verified bool
	err = tx.QueryRowContext(ctx, `SELECT id, verified_at IS NOT NULL FROM channels WHERE workspace_id = $1 AND kind = 'email' AND email = $2`,
		u.WorkspaceID, email).Scan(&chID, &verified)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `INSERT INTO channels (workspace_id, kind, email, lang, timezone, created_by, created_at)
			VALUES ($1, 'email', $2, $3, $4, $5, $6) RETURNING id`, u.WorkspaceID, email, u.Lang, u.TZ, u.ID, now).Scan(&chID)
	}
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO project_channels (project_id, channel_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, pid, chID); err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	var raw string
	if !verified {
		var hash []byte
		raw, hash = token.New("c_")
		if _, err := tx.ExecContext(ctx, `UPDATE channel_verifications SET invalidated_at = $2 WHERE channel_id = $1 AND used_at IS NULL AND invalidated_at IS NULL`, chID, now); err != nil {
			s.serverError(c, err)
			return
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO channel_verifications (channel_id, token_hash, created_at, expires_at) VALUES ($1, $2, $3, $4)`,
			chID, hash, now, now.Add(VerifyTTL)); err != nil {
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	if raw != "" {
		owner := u.Email
		if owner == "" {
			owner = u.Username
		}
		if err := s.sendVerifyMail(ctx, u.Lang, email, owner, alias, raw); err != nil {
			s.log().Error("참여 확인 메일 실패", "err", err)
		}
		c.Redirect(http.StatusSeeOther, back+"?added=sent")
		return
	}
	c.Redirect(http.StatusSeeOther, back+"?added=attached")
}

func (s *Server) attachChannel(c *gin.Context, u *User) {
	id, _, ok := s.projectID(c, u)
	if !ok {
		return
	}
	cid, _ := strconv.ParseInt(c.PostForm("channel"), 10, 64)
	ctx := c.Request.Context()
	if _, err := s.DB.ExecContext(ctx, `
		INSERT INTO project_channels (project_id, channel_id)
		SELECT $1, id FROM channels WHERE id = $2 AND workspace_id = $3
		  AND (SELECT count(*) FROM project_channels WHERE project_id = $1) < $4
		ON CONFLICT DO NOTHING`, id, cid, u.WorkspaceID, maxPerProject); err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/projects/"+c.Param("id")+"/settings#people")
}

// detachChannel 은 프로젝트에서 참여 인원을 뗀다. 그 사람에게 간 상세 링크도 바로 막힌다.
func (s *Server) detachChannel(c *gin.Context, u *User) {
	id, _, ok := s.projectID(c, u)
	if !ok {
		return
	}
	cid, _ := strconv.ParseInt(c.Param("cid"), 10, 64)
	err := s.inTx(c.Request.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(c.Request.Context(), `DELETE FROM project_channels WHERE project_id = $1 AND channel_id = $2`, id, cid); err != nil {
			return err
		}
		_, err := tx.ExecContext(c.Request.Context(), `UPDATE alert_links l SET revoked_at = $3 FROM alerts a
			WHERE a.id = l.alert_id AND a.project_id = $1 AND l.channel_id = $2 AND l.revoked_at IS NULL`, id, cid, s.now())
		return err
	})
	if err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/projects/"+c.Param("id")+"/settings#people")
}

// ---- 참여 확인 링크 (/c/…) ----

func (s *Server) verifyPage(c *gin.Context) {
	var email, alias string
	err := s.DB.QueryRowContext(c.Request.Context(), `
		SELECT ch.email, COALESCE((SELECT string_agg(p.alias, ', ') FROM project_channels pc JOIN projects p ON p.id = pc.project_id WHERE pc.channel_id = ch.id), '')
		FROM channel_verifications v JOIN channels ch ON ch.id = v.channel_id
		WHERE v.token_hash = $1 AND v.used_at IS NULL AND v.invalidated_at IS NULL AND v.expires_at > $2`,
		token.Hash(c.Param("token")), s.now()).Scan(&email, &alias)
	if err != nil {
		s.render(c, http.StatusGone, "message.html", gin.H{"Title": "link.expired.title", "Body": "verify.expired"})
		return
	}
	s.render(c, http.StatusOK, "confirm_verify.html", gin.H{"Email": email, "Projects": alias, "Token": c.Param("token")})
}

func (s *Server) verifyConfirm(c *gin.Context) {
	ctx := c.Request.Context()
	now := s.now()
	var chID int64
	err := s.DB.QueryRowContext(ctx, `
		UPDATE channel_verifications SET used_at = $2
		WHERE token_hash = $1 AND used_at IS NULL AND invalidated_at IS NULL AND expires_at > $2
		RETURNING channel_id`, token.Hash(c.Param("token")), now).Scan(&chID)
	if err != nil {
		s.render(c, http.StatusGone, "message.html", gin.H{"Title": "link.expired.title", "Body": "verify.expired"})
		return
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE channels SET verified_at = $2, unsubscribed_at = NULL WHERE id = $1`, chID, now); err != nil {
		s.serverError(c, err)
		return
	}
	s.render(c, http.StatusOK, "message.html", gin.H{"Title": "verify.done.title", "Body": "verify.done.body"})
}

// ---- 수신 거부·차단·신고 링크 (/u/…) ----

func (s *Server) unsubTarget(c *gin.Context) (int64, string, bool) {
	cid, err := strconv.ParseInt(c.Param("cid"), 10, 64)
	if err != nil || !alert.CheckUnsub(s.Secret, cid, c.Param("token")) {
		return 0, "", false
	}
	var email string
	if err := s.DB.QueryRowContext(c.Request.Context(), `SELECT COALESCE(email, '') FROM channels WHERE id = $1`, cid).Scan(&email); err != nil {
		return 0, "", false
	}
	return cid, email, true
}

func (s *Server) unsubPage(c *gin.Context) {
	_, email, ok := s.unsubTarget(c)
	if !ok {
		s.render(c, http.StatusNotFound, "message.html", gin.H{"Title": "link.expired.title", "Body": "unsub.bad"})
		return
	}
	s.render(c, http.StatusOK, "unsub.html", gin.H{"Email": email, "CID": c.Param("cid"), "Token": c.Param("token")})
}

// unsubDo: unsub 은 이 프로젝트 묶음 알림을 끊고, block 은 이 주소로 어떤 메일도 보내지 않게 막고,
// report 는 막으면서 등록한 사람을 신고한다. 계정이 없어도 된다.
func (s *Server) unsubDo(c *gin.Context) {
	cid, email, ok := s.unsubTarget(c)
	if !ok {
		s.render(c, http.StatusNotFound, "message.html", gin.H{"Title": "link.expired.title", "Body": "unsub.bad"})
		return
	}
	now := s.now()
	action := c.PostForm("action")
	block := (action == "block" || action == "report") && email != ""
	err := s.inTx(c.Request.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(c.Request.Context(), `UPDATE channels SET unsubscribed_at = COALESCE(unsubscribed_at, $2) WHERE id = $1`, cid, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(c.Request.Context(), `UPDATE alert_links SET revoked_at = $2 WHERE channel_id = $1 AND revoked_at IS NULL`, cid, now); err != nil {
			return err
		}
		if !block {
			return nil
		}
		reason := "blocked"
		if action == "report" {
			reason = "reported"
			if _, err := tx.ExecContext(c.Request.Context(), `INSERT INTO abuse_reports (channel_id, registrant_user_id, created_at)
				SELECT id, created_by, $2 FROM channels WHERE id = $1`, cid, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(c.Request.Context(), `INSERT INTO blocked_emails (email_hash, reason, created_at) VALUES (sha256(convert_to($1, 'UTF8')), $2, $3)
			ON CONFLICT (email_hash) DO NOTHING`, email, reason, now); err != nil {
			return err
		}
		// 같은 주소가 다른 워크스페이스에 있어도 모두 끊는다.
		_, err := tx.ExecContext(c.Request.Context(), `UPDATE channels SET unsubscribed_at = COALESCE(unsubscribed_at, $2) WHERE kind = 'email' AND email = $1`, email, now)
		return err
	})
	if err != nil {
		s.serverError(c, err)
		return
	}
	body := "unsub.done"
	if block {
		body = "unsub.blocked"
	}
	// TODO: 프로젝트 주인에게 '참여 인원 변경' 메일
	s.render(c, http.StatusOK, "message.html", gin.H{"Title": "unsub.title", "Body": body})
}
