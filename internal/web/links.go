package web

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/alert"
	"github.com/sentkat/sentkat/internal/token"
)

// alertDetail 은 메일 속 '상세 보기' 링크(/a/…).
// 링크만으로는 열리지 않는다. 로그인하지 않았으면 '참여 인원만 볼 수 있습니다' 안내와 로그인으로 보내고,
// 로그인했으면 그 프로젝트의 멤버이거나 확인된 참여 인원 주소일 때만 보여 준다.
func (s *Server) alertDetail(c *gin.Context) {
	alertID, _, ok := s.alertAccess(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	sec, err := alert.LoadSection(ctx, s.DB, alertID)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	lang := s.lang(c)
	type line struct {
		alert.Item
		Label, IDs, Snippet string
	}
	var lines []line
	var copyText strings.Builder
	fmt.Fprintf(&copyText, "%s · %s\n", sec.Alias, sec.CreatedAt.Format("2006-01-02 15:04 MST"))
	for _, it := range alert.Lines(sec) {
		l := line{Item: it, Label: alert.SeverityLabel(lang, it), IDs: alert.IDText(lang, it), Snippet: snippet(it)}
		lines = append(lines, l)
		fix := "-"
		if it.Fix != "" {
			fix = it.Fix
		}
		fmt.Fprintf(&copyText, "[%s] %s · %s %s -> %s (%s)\n", l.Label, it.Eco, it.Package, it.Version, fix, l.IDs)
	}
	s.render(c, http.StatusOK, "alert.html", gin.H{"Token": c.Param("token"), "Alias": sec.Alias, "Kind": sec.Kind, "Created": sec.CreatedAt, "Lines": lines, "Copy": copyText.String()})
}

// alertAccess 는 메일 속 링크(/a/:token)를 열 수 있는지 확인한다. 안 되면 알맞은 화면을 그리고 false.
func (s *Server) alertAccess(c *gin.Context) (alertID, projectID int64, ok bool) {
	ctx := c.Request.Context()
	err := s.DB.QueryRowContext(ctx, `
		SELECT l.alert_id, a.project_id FROM alert_links l JOIN alerts a ON a.id = l.alert_id
		WHERE l.token_hash = $1 AND l.revoked_at IS NULL AND l.expires_at > $2`, token.Hash(c.Param("token")), s.now()).Scan(&alertID, &projectID)
	if err != nil {
		s.render(c, http.StatusNotFound, "message.html", gin.H{"Title": "link.expired.title", "Body": "alert.link_expired", "Login": true})
		return 0, 0, false
	}
	c.Header("X-Robots-Tag", "noindex")
	u := s.user(c)
	if u == nil {
		s.render(c, http.StatusOK, "gate.html", gin.H{"Next": c.Request.URL.RequestURI()})
		return 0, 0, false
	}
	var allowed bool
	if err := s.DB.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM projects p JOIN memberships m ON m.workspace_id = p.workspace_id WHERE p.id = $1 AND m.user_id = $2)
		    OR EXISTS (SELECT 1 FROM project_channels pc JOIN channels ch ON ch.id = pc.channel_id
		               WHERE pc.project_id = $1 AND ch.kind = 'email' AND ch.email = $3
		                 AND ch.verified_at IS NOT NULL AND ch.unsubscribed_at IS NULL)`,
		projectID, u.ID, u.Email).Scan(&allowed); err != nil {
		s.serverError(c, err)
		return 0, 0, false
	}
	if !allowed {
		s.render(c, http.StatusForbidden, "message.html", gin.H{"Title": "alert.forbidden.title", "Body": "alert.forbidden.body"})
		return 0, 0, false
	}
	return alertID, projectID, true
}

// alertLibrary 는 알림 상세에서 연 라이브러리 상세(/a/:token/lib). 참여 인원도 볼 수 있지만 보류는 못 한다.
func (s *Server) alertLibrary(c *gin.Context) {
	_, projectID, ok := s.alertAccess(c)
	if !ok {
		return
	}
	var alias string
	if err := s.DB.QueryRowContext(c.Request.Context(), `SELECT alias FROM projects WHERE id = $1`, projectID).Scan(&alias); err != nil {
		s.serverError(c, err)
		return
	}
	s.renderLibrary(c, projectID, alias, false, "/a/"+c.Param("token"))
}

// snippet 은 고친 버전으로 올리는 한 줄(생태계별).
func snippet(it alert.Item) string {
	if it.Fix == "" {
		return ""
	}
	switch it.Eco {
	case "Maven":
		g, a, _ := strings.Cut(it.Package, ":")
		return fmt.Sprintf("implementation(\"%s:%s:%s\")\n\n<dependency>\n  <groupId>%s</groupId>\n  <artifactId>%s</artifactId>\n  <version>%s</version>\n</dependency>", g, a, it.Fix, g, a, it.Fix)
	case "npm":
		return fmt.Sprintf("npm install %s@%s", it.Package, it.Fix)
	case "PyPI":
		return fmt.Sprintf("%s==%s", it.Package, it.Fix)
	case "Go":
		return fmt.Sprintf("go get %s@v%s", it.Package, strings.TrimPrefix(it.Fix, "v"))
	}
	return ""
}
