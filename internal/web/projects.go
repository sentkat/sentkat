package web

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/alert"
	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/history"
	"github.com/sentkat/sentkat/internal/osv"
	"github.com/sentkat/sentkat/internal/token"
)

type projectRow struct {
	ID                                 int64
	Alias                              string
	Packages                           int
	Urgent, High, Unrated, Lower, Held int
	LastUpload                         sql.NullTime
	Stale                              bool // 7일 넘게 업로드 없음
	People                             int
}

func (s *Server) projectsPage(c *gin.Context, u *User) {
	ctx := c.Request.Context()
	rows, err := s.DB.QueryContext(ctx, `
		SELECT p.id, p.alias, p.last_upload_at,
		       (SELECT count(*) FROM project_packages pp WHERE pp.project_id = p.id),
		       (SELECT count(*) FROM project_channels pc JOIN channels ch ON ch.id = pc.channel_id
		         WHERE pc.project_id = p.id AND ch.verified_at IS NOT NULL AND ch.unsubscribed_at IS NULL)
		FROM projects p WHERE p.workspace_id = $1 ORDER BY p.alias`, u.WorkspaceID)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	var ps []projectRow
	for rows.Next() {
		var p projectRow
		if err := rows.Scan(&p.ID, &p.Alias, &p.LastUpload, &p.Packages, &p.People); err != nil {
			rows.Close()
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		ps = append(ps, p)
	}
	rows.Close()
	for i := range ps {
		vs, err := alert.LoadProjectVulns(ctx, s.DB, ps[i].ID)
		if err != nil {
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		for _, v := range vs {
			switch {
			case v.Held:
				ps[i].Held++
			case v.Urgent():
				ps[i].Urgent++
			case v.Severity == "high":
				ps[i].High++
			case v.Severity == "unknown":
				ps[i].Unrated++
			default:
				ps[i].Lower++
			}
		}
		ps[i].Stale = ps[i].LastUpload.Valid && s.now().Sub(ps[i].LastUpload.Time) > 7*24*time.Hour
	}
	s.render(c, http.StatusOK, "projects.html", gin.H{"Projects": ps})
}

func (s *Server) newProjectPage(c *gin.Context, u *User) {
	s.render(c, http.StatusOK, "new_project.html", nil)
}

// createProject 는 프로젝트를 만들고, 만든 사람 본인 주소를 참여 인원으로 붙인 뒤 토큰 발급 화면으로 보낸다.
func (s *Server) createProject(c *gin.Context, u *User) {
	ctx := c.Request.Context()
	alias := strings.TrimSpace(c.PostForm("alias"))
	if alias == "" || len([]rune(alias)) > 60 {
		s.render(c, http.StatusBadRequest, "new_project.html", gin.H{"Error": "project.alias_bad", "Alias": alias})
		return
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO projects (workspace_id, alias, created_by, created_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (workspace_id, alias) DO NOTHING RETURNING id`, u.WorkspaceID, alias, u.ID, s.now()).Scan(&id)
	if err == sql.ErrNoRows {
		s.render(c, http.StatusConflict, "new_project.html", gin.H{"Error": "project.alias_taken", "Alias": alias})
		return
	}
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO project_channels (project_id, channel_id)
		SELECT $1, id FROM channels WHERE workspace_id = $2 AND kind = 'email' AND email = $3`, id, u.WorkspaceID, u.Email); err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	s.issueTokenFor(c, u, id, alias, 180)
}

func (s *Server) projectID(c *gin.Context, u *User) (int64, string, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		s.notFound(c)
		return 0, "", false
	}
	alias, ok := s.member(c.Request.Context(), u, id)
	if !ok {
		s.notFound(c) // 남의 프로젝트는 있는지도 알려 주지 않는다
		return 0, "", false
	}
	return id, alias, true
}

type tokenInfo struct {
	Last4      string
	Created    time.Time
	Expires    sql.NullTime
	LastUsed   sql.NullTime
	Source     string
	Rejected   int
	RejectedAt sql.NullTime
}

type channelRow struct {
	ID       int64
	Kind     string
	Address  string
	Verified bool
	Unsub    bool
	Attached bool
}

// projectHead 는 프로젝트 화면 세 탭(취약점·기록·설정)이 같이 쓰는 머리 부분(제목, 패키지 수, 경고, 탭).
func (s *Server) projectHead(c *gin.Context, u *User, tab string) (gin.H, []alert.ProjectVuln, bool) {
	id, alias, ok := s.projectID(c, u)
	if !ok {
		return nil, nil, false
	}
	ctx := c.Request.Context()
	vulns, err := alert.LoadProjectVulns(ctx, s.DB, id)
	if err != nil {
		s.serverError(c, err)
		return nil, nil, false
	}
	var tok *tokenInfo
	var t tokenInfo
	var src sql.NullString
	err = s.DB.QueryRowContext(ctx, `SELECT last4, created_at, expires_at, last_used_at, last_used_source, rejected_count, last_rejected_at
		FROM upload_tokens WHERE project_id = $1 AND revoked_at IS NULL`, id).Scan(&t.Last4, &t.Created, &t.Expires, &t.LastUsed, &src, &t.Rejected, &t.RejectedAt)
	if err == nil {
		t.Source = src.String
		tok = &t
	}
	// 폐기·만료된 토큰으로 온 요청(CI 시크릿을 안 바꾼 경우)
	if err != nil && err != sql.ErrNoRows {
		s.serverError(c, err)
		return nil, nil, false
	}
	var oldRejected, pkgCount int
	var lastUpload sql.NullTime
	if err := s.DB.QueryRowContext(ctx, `
		SELECT p.last_upload_at,
		       (SELECT count(*) FROM project_packages WHERE project_id = p.id),
		       (SELECT COALESCE(sum(rejected_count), 0) FROM upload_tokens
		         WHERE project_id = p.id AND revoked_at IS NOT NULL AND last_rejected_at > $2)
		FROM projects p WHERE p.id = $1`, id, s.now().Add(-7*24*time.Hour)).Scan(&lastUpload, &pkgCount, &oldRejected); err != nil {
		s.serverError(c, err)
		return nil, nil, false
	}
	return gin.H{
		"ID": id, "Alias": alias, "Tab": tab, "Count": len(vulns), "Token": tok, "OldRejected": oldRejected,
		"LastUpload": lastUpload, "Packages": pkgCount,
		"Now": s.now(), "Expired": tok != nil && tok.Expires.Valid && !s.now().Before(tok.Expires.Time),
	}, vulns, true
}

// projectPage 는 프로젝트의 취약점 탭.
func (s *Server) projectPage(c *gin.Context, u *User) {
	data, vulns, ok := s.projectHead(c, u, "vulns")
	if !ok {
		return
	}
	groups := groupByPackage(vulns)
	pg := paginate(c.Query("page"), len(groups), PageSize)
	data["Groups"], data["Pager"] = groups[pg.From:pg.To], pg
	s.render(c, http.StatusOK, "project.html", data)
}

// projectSettings 는 프로젝트의 설정 탭(참여 인원, 업로드 토큰, 삭제).
func (s *Server) projectSettings(c *gin.Context, u *User) {
	data, _, ok := s.projectHead(c, u, "settings")
	if !ok {
		return
	}
	chans, err := s.channels(c.Request.Context(), u, data["ID"].(int64))
	if err != nil {
		s.serverError(c, err)
		return
	}
	data["Channels"], data["Mismatch"] = chans, c.Query("delete") == "mismatch"
	s.render(c, http.StatusOK, "project_settings.html", data)
}

func (s *Server) channels(ctx context.Context, u *User, projectID int64) ([]channelRow, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT ch.id, ch.kind, COALESCE(ch.email, ch.display, ''), ch.verified_at IS NOT NULL, ch.unsubscribed_at IS NOT NULL,
		       EXISTS (SELECT 1 FROM project_channels pc WHERE pc.channel_id = ch.id AND pc.project_id = $2)
		FROM channels ch WHERE ch.workspace_id = $1 ORDER BY ch.id`, u.WorkspaceID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []channelRow
	for rows.Next() {
		var r channelRow
		if err := rows.Scan(&r.ID, &r.Kind, &r.Address, &r.Verified, &r.Unsub, &r.Attached); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// issueToken 은 새 토큰을 발급한다. 이전 토큰은 같은 트랜잭션에서 폐기되어 그 즉시 거절된다.
func (s *Server) issueToken(c *gin.Context, u *User) {
	id, alias, ok := s.projectID(c, u)
	if !ok {
		return
	}
	days, _ := strconv.Atoi(c.PostForm("ttl"))
	switch days {
	case 90, 180, 365, 0:
	default:
		days = 180
	}
	s.issueTokenFor(c, u, id, alias, days)
}

func (s *Server) issueTokenFor(c *gin.Context, u *User, id int64, alias string, days int) {
	ctx := c.Request.Context()
	now := s.now()
	raw, hash := token.New(token.UploadPrefix)
	var expires any
	if days > 0 {
		expires = now.Add(time.Duration(days) * 24 * time.Hour)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE upload_tokens SET revoked_at = $2 WHERE project_id = $1 AND revoked_at IS NULL`, id, now); err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO upload_tokens (project_id, token_hash, last4, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)`,
		id, hash, token.Last4(raw), now, expires); err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	// 토큰 원문은 이 응답에서 한 번만 보여 준다. 저장하지 않게 캐시도 막는다.
	c.Header("Cache-Control", "no-store")
	var exp time.Time
	if e, ok := expires.(time.Time); ok {
		exp = e
	}
	s.render(c, http.StatusOK, "token.html", gin.H{"ID": id, "Alias": alias, "Raw": raw, "Days": days, "ExpiresAt": exp, "BaseURL": s.BaseURL})
}

func (s *Server) revokeToken(c *gin.Context, u *User) {
	id, _, ok := s.projectID(c, u)
	if !ok {
		return
	}
	if _, err := s.DB.ExecContext(c.Request.Context(), `UPDATE upload_tokens SET revoked_at = $2 WHERE project_id = $1 AND revoked_at IS NULL`, id, s.now()); err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/projects/"+c.Param("id")+"/settings#token")
}

// deleteProject 는 프로젝트와 목록을 바로 지운다(확인 문구를 입력해야 함). 그 프로젝트만 쓰던 패키지 이름도 지운다.
func (s *Server) deleteProject(c *gin.Context, u *User) {
	id, alias, ok := s.projectID(c, u)
	if !ok {
		return
	}
	if strings.TrimSpace(c.PostForm("confirm")) != alias {
		c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/projects/"+c.Param("id")+"/settings?delete=mismatch#delete")
		return
	}
	ctx := c.Request.Context()
	if err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockPackages(ctx, tx); err != nil {
			return err
		}
		pkgs, err := projectPackages(ctx, tx, []int64{id})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM projects WHERE id = $1`, id); err != nil {
			return err
		}
		return dropOrphanPackages(ctx, tx, pkgs)
	}); err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, "/"+u.Lang+"/projects")
}

// hold 는 취약점을 보류한다(사유와 30·90일). 묶인 번호 전부에 적용한다.
func (s *Server) hold(c *gin.Context, u *User) {
	id, _, ok := s.projectID(c, u)
	if !ok {
		return
	}
	reason := strings.TrimSpace(c.PostForm("reason"))
	days, _ := strconv.Atoi(c.PostForm("days"))
	if days != 30 && days != 90 {
		days = 30
	}
	if reason == "" || len([]rune(reason)) > 200 {
		c.Redirect(http.StatusSeeOther, s.holdBack(c, u))
		return
	}
	ids := parseIDs(c.PostFormArray("pv"))
	targets, err := s.vulnsIn(c.Request.Context(), id, ids, "open") // 프로젝트 기록용: 실제로 보류되는 것
	if err != nil {
		s.serverError(c, err)
		return
	}
	if _, err := s.DB.ExecContext(c.Request.Context(), `
		UPDATE project_vulns SET status = 'held', hold_reason = $3, hold_until = $4, held_by = $5
		WHERE project_id = $1 AND id = ANY($2::bigint[]) AND status = 'open'`,
		id, int64s(ids), reason, s.now().Add(time.Duration(days)*24*time.Hour), u.ID); err != nil {
		s.serverError(c, err)
		return
	}
	if err := history.RecordVulns(c.Request.Context(), s.DB, id, s.now(), history.Hold, targets, map[string]any{"days": days, "reason": reason}); err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, s.holdBack(c, u))
}

// holdBack 은 보류·해제 뒤 돌아갈 곳. 라이브러리 상세에서 눌렀으면 그 화면, 아니면 보던 쪽의 프로젝트 화면.
func (s *Server) holdBack(c *gin.Context, u *User) string {
	if back := c.PostForm("back"); strings.HasPrefix(back, "/"+u.Lang+"/projects/"+c.Param("id")+"/lib?") {
		return back
	}
	return "/" + u.Lang + "/projects/" + c.Param("id") + pageQuery(c.PostForm("page")) + "#vulns"
}

func (s *Server) unhold(c *gin.Context, u *User) {
	id, _, ok := s.projectID(c, u)
	if !ok {
		return
	}
	ids := parseIDs(c.PostFormArray("pv"))
	targets, err := s.vulnsIn(c.Request.Context(), id, ids, "held")
	if err != nil {
		s.serverError(c, err)
		return
	}
	if _, err := s.DB.ExecContext(c.Request.Context(), `
		UPDATE project_vulns pv SET status = 'open', hold_reason = NULL, hold_until = NULL, held_by = NULL,
			next_remind_at = NULL -- 재알림 대상이면 알림 쪽이 설정한 간격으로 다시 잡는다
		WHERE pv.project_id = $1 AND pv.id = ANY($2::bigint[]) AND pv.status = 'held'`,
		id, int64s(ids)); err != nil {
		s.serverError(c, err)
		return
	}
	if err := history.RecordVulns(c.Request.Context(), s.DB, id, s.now(), history.Unhold, targets, nil); err != nil {
		s.serverError(c, err)
		return
	}
	c.Redirect(http.StatusSeeOther, s.holdBack(c, u))
}

// vulnsIn 은 ids 중 이 프로젝트에서 status 인 것만 고른다.
func (s *Server) vulnsIn(ctx context.Context, projectID int64, ids []int64, status string) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM project_vulns WHERE project_id = $1 AND id = ANY($2::bigint[]) AND status = $3`,
		projectID, int64s(ids), status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func parseIDs(xs []string) []int64 {
	var out []int64
	for _, x := range xs {
		if n, err := strconv.ParseInt(x, 10, 64); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// int64s 는 bigint[] 매개변수("{1,2}").
type int64s []int64

func (a int64s) Value() (driver.Value, error) {
	parts := make([]string, len(a))
	for i, v := range a {
		parts[i] = strconv.FormatInt(v, 10)
	}
	return "{" + strings.Join(parts, ",") + "}", nil
}

// pkgGroup 은 프로젝트 화면의 패키지 카드 하나. 메일과 같이 패키지당 한 줄로 묶는다.
type pkgGroup struct {
	Eco, Package, Version, Severity string
	KEV, Malicious                  bool
	Fix                             string // 이 패키지의 열린 취약점을 모두 고치는 버전
	NoFix, Open, Held               int    // NoFix: 수정 버전이 없는 열린 취약점 수
}

func (g pkgGroup) Urgent() bool { return g.Severity == "critical" || g.KEV || g.Malicious }

func groupByPackage(vs []alert.ProjectVuln) []pkgGroup {
	idx := map[string]int{}
	var out []pkgGroup
	for _, v := range vs { // 급한 순으로 정렬되어 있어 첫 항목의 패키지가 앞에 온다
		k := v.Package + "@" + v.Version
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, pkgGroup{Eco: v.Eco, Package: v.Package, Version: v.Version, Severity: "unknown"})
		}
		g := &out[i]
		if v.Held {
			g.Held++
			continue
		}
		g.Open++
		g.KEV, g.Malicious = g.KEV || v.KEV, g.Malicious || v.Malicious
		g.Severity = maxSev(g.Severity, v.Severity)
		if v.Fix == "" {
			g.NoFix++
		} else if g.Fix == "" || osv.Less(v.Eco, g.Fix, v.Fix) {
			g.Fix = v.Fix
		}
	}
	// 모두 보류된 패키지는 맨 뒤로
	sort.SliceStable(out, func(i, j int) bool { return out[i].Open > 0 && out[j].Open == 0 })
	return out
}

func maxSev(a, b string) string {
	o := map[string]int{"critical": 4, "high": 3, "unknown": 2, "medium": 1, "low": 0}
	if o[b] > o[a] {
		return b
	}
	return a
}
