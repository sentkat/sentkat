package web

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/alert"
	"github.com/sentkat/sentkat/internal/osv"
	"github.com/sentkat/sentkat/internal/vulndb"
)

// libVuln 은 라이브러리 상세 화면의 취약점 한 건.
type libVuln struct {
	alert.ProjectVuln
	Details  string
	Refs     []refLink
	OSVURL   string // osv.dev 의 원문 화면
	OtherIDs []string
}

const maxRefs = 6

// refLink 는 참고 링크 하나. 이름은 사이트 주소(github.com 등)로 보여 준다.
type refLink struct{ URL, Host string }

// libraryPage 는 프로젝트가 쓰는 라이브러리(한 버전)에 걸린 취약점을 설명과 함께 보여 주고, 라이브러리 단위로 보류하게 한다.
// 설명문은 OSV 원문(영어)이고, 처음 열 때 받아 저장한다(vulndb.Details).
func (s *Server) libraryPage(c *gin.Context, u *User) {
	id, alias, ok := s.projectID(c, u)
	if !ok {
		return
	}
	s.renderLibrary(c, id, alias, true, "/"+u.Lang+"/projects/"+c.Param("id"))
}

// renderLibrary 는 라이브러리 상세를 그린다. 메일 속 알림 상세에서 들어온 참여 인원은 보류할 수 없다(canHold=false).
func (s *Server) renderLibrary(c *gin.Context, id int64, alias string, canHold bool, backURL string) {
	ctx := c.Request.Context()
	eco, name, ver := c.Query("eco"), c.Query("name"), c.Query("ver")
	all, err := alert.LoadProjectVulns(ctx, s.DB, id)
	if err != nil {
		s.serverError(c, err)
		return
	}
	var vs []alert.ProjectVuln
	for _, v := range all {
		if v.Eco == eco && v.Package == name && v.Version == ver {
			vs = append(vs, v)
		}
	}
	if len(vs) == 0 {
		s.notFound(c)
		return
	}
	g := groupByPackage(vs)[0]

	// 설명문은 묶인 번호 중 GHSA 쪽(설명이 가장 자세함)에서 받는다.
	want := make([]vulndb.Want, len(vs))
	for i, v := range vs {
		src := v.VulnIDs[0]
		for _, vid := range v.VulnIDs {
			if strings.HasPrefix(vid, "GHSA-") {
				src = vid
				break
			}
		}
		want[i] = vulndb.Want{Eco: eco, ID: src}
	}
	dets := s.Details.Get(ctx, want)
	rows := make([]libVuln, len(vs))
	var openIDs, heldIDs []int64
	var held *alert.ProjectVuln
	for i, v := range vs {
		d := dets[want[i].ID]
		rows[i] = libVuln{ProjectVuln: v, Details: strings.TrimSpace(d.Details), Refs: pickRefs(d.Refs),
			OSVURL: "https://osv.dev/vulnerability/" + url.PathEscape(want[i].ID)}
		for _, x := range v.IDs {
			if x != v.ID {
				rows[i].OtherIDs = append(rows[i].OtherIDs, x)
			}
		}
		if v.Held {
			heldIDs = append(heldIDs, v.PVIDs...)
			if held == nil {
				held = &vs[i]
			}
		} else {
			openIDs = append(openIDs, v.PVIDs...)
		}
	}
	data := gin.H{
		"ID": id, "Alias": alias, "Group": g, "Vulns": rows, "OpenIDs": openIDs, "HeldIDs": heldIDs,
		"Back": c.Request.URL.RequestURI(), "BackURL": backURL, "CanHold": canHold,
	}
	if held != nil {
		data["HeldReason"], data["HeldUntil"] = held.HoldReason, held.HoldUntil
	}
	s.render(c, http.StatusOK, "library.html", data)
}

// pickRefs 는 참고 링크를 권고문(ADVISORY)·수정(FIX)·보고(REPORT) 순으로 몇 개만 고른다.
// http(s) 만, 같은 사이트는 하나만.
func pickRefs(refs []osv.Ref) []refLink {
	order := map[string]int{"ADVISORY": 0, "FIX": 1, "REPORT": 2, "ARTICLE": 3, "WEB": 4}
	var out []refLink
	seen := map[string]bool{}
	for pass := 0; pass <= 5 && len(out) < maxRefs; pass++ {
		for _, r := range refs {
			o, known := order[r.Type]
			if !known {
				o = 5
			}
			if o != pass || len(out) >= maxRefs {
				continue
			}
			u, err := url.Parse(r.URL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				continue
			}
			host := strings.TrimPrefix(u.Hostname(), "www.")
			if seen[host] {
				continue
			}
			seen[host] = true
			out = append(out, refLink{URL: r.URL, Host: host})
		}
	}
	return out
}
