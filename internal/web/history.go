package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/history"
)

// 프로젝트 기록 탭: 1년 치.
const (
	historyMax  = 500 // 한 번에 보여 주는 최대 개수
	historyRows = 8   // 기록 하나에 펼쳐 보이는 패키지·취약점 줄
)

type histDay struct {
	Label   string
	Entries []histEntry
}

type histEntry struct {
	Time, Kind, Title, Sub string
	Rows                   []histRow
	More                   string
}

type histRow struct {
	Mark, MarkClass, Chip, ChipClass, Eco, Name, Rest string
	KEV                                               bool
}

func tr(lang, key string, args ...any) string {
	v, ok := messages[lang][key]
	if !ok {
		v = messages["ko"][key]
	}
	if len(args) > 0 {
		return fmt.Sprintf(v, args...)
	}
	return v
}

// loadHistory 는 1년 치 기록을 날짜별로 묶고, 그 안에 만들었으면 '프로젝트 만듦'까지 붙인다.
func (s *Server) loadHistory(ctx context.Context, lang string, u *User, projectID int64) ([]histDay, error) {
	since := s.now().Add(-history.Keep)
	evs, err := history.Load(ctx, s.DB, projectID, since, historyMax)
	if err != nil {
		return nil, err
	}
	loc, err := time.LoadLocation(u.TZ)
	if err != nil {
		loc = time.UTC
	}
	var days []histDay
	add := func(at time.Time, e histEntry) {
		at = at.In(loc)
		label := at.Format("Jan 2, 2006 (Mon)")
		if lang == "ko" {
			label = fmt.Sprintf("%d년 %d월 %d일 (%s)", at.Year(), at.Month(), at.Day(), []string{"일", "월", "화", "수", "목", "금", "토"}[at.Weekday()])
		}
		e.Time = at.Format("15:04")
		if n := len(days); n == 0 || days[n-1].Label != label {
			days = append(days, histDay{Label: label})
		}
		days[len(days)-1].Entries = append(days[len(days)-1].Entries, e)
	}
	for _, ev := range evs {
		add(ev.At, histView(lang, ev, historyRows))
	}
	if len(evs) < historyMax {
		var created time.Time
		if err := s.DB.QueryRowContext(ctx, `SELECT created_at FROM projects WHERE id = $1`, projectID).Scan(&created); err != nil {
			return nil, err
		}
		if created.After(since) {
			add(created, histEntry{Kind: "created", Title: tr(lang, "hist.created")})
		}
	}
	return days, nil
}

func histView(lang string, ev history.Event, maxRows int) histEntry {
	d := ev.Data
	e := histEntry{Kind: ev.Kind}
	switch ev.Kind {
	case history.Upload:
		src := map[string]string{"github-actions": "GitHub Actions", "gitlab-ci": "GitLab CI"}[d.Source]
		if src == "" {
			src = tr(lang, "hist.src_other")
		}
		if d.First {
			e.Title, e.Sub = tr(lang, "hist.upload_first", d.Count), src
			return e
		}
		e.Title = tr(lang, "hist.upload", d.Count)
		var parts []string
		for _, x := range []struct {
			n   int
			key string
		}{{d.NAdded, "hist.added"}, {d.NChanged, "hist.changed"}, {d.NRemoved, "hist.removed"}} {
			if x.n > 0 {
				parts = append(parts, tr(lang, x.key, x.n))
			}
		}
		e.Sub = src + " · " + strings.Join(parts, " · ")
		for _, p := range d.Added {
			e.Rows = append(e.Rows, histRow{Mark: "+", MarkClass: "add", Eco: p.Eco, Name: p.Name, Rest: p.Ver})
		}
		for _, c := range d.Changed {
			e.Rows = append(e.Rows, histRow{Mark: "↑", MarkClass: "chg", Eco: c.Eco, Name: c.Name, Rest: c.From + " → " + c.To})
		}
		for _, p := range d.Removed {
			e.Rows = append(e.Rows, histRow{Mark: "−", MarkClass: "del", Eco: p.Eco, Name: p.Name, Rest: p.Ver})
		}
		total := d.NAdded + d.NChanged + d.NRemoved
		if len(e.Rows) > maxRows {
			e.Rows = e.Rows[:maxRows]
		}
		if total > len(e.Rows) {
			e.More = tr(lang, "hist.more", total-len(e.Rows))
		}
		return e
	case history.Found:
		if d.First {
			e.Title = tr(lang, "hist.found_first", d.N)
		} else {
			e.Title = tr(lang, "hist.found", d.N)
		}
		e.Sub = sevCounts(lang, d.Items, d.N)
	case history.Reopened:
		e.Title = tr(lang, "hist.reopened", d.N)
	case history.Resolved:
		e.Title = tr(lang, "hist.resolved", d.N)
	case history.Alert:
		e.Title = tr(lang, "hist.alert", tr(lang, "hist.alert_"+d.Alert), d.N)
		var to []string
		for _, x := range []struct {
			n    int
			name string
		}{{d.Email, tr(lang, "hist.to_email")}, {d.Slack, "Slack"}, {d.Discord, "Discord"}} {
			if x.n > 0 {
				to = append(to, fmt.Sprintf("%s %d", x.name, x.n))
			}
		}
		if len(to) == 0 {
			e.Sub = tr(lang, "hist.to_none")
		} else {
			e.Sub = strings.Join(to, " · ")
		}
	case history.Hold:
		e.Title = tr(lang, "hist.hold", d.N, d.Days)
		if d.Reason != "" {
			e.Sub = tr(lang, "hist.reason", d.Reason)
		}
	case history.Unhold:
		e.Title = tr(lang, "hist.unhold", d.N)
	case history.HoldEnd:
		e.Title = tr(lang, "hist.hold_end", d.N)
	}
	for _, it := range d.Items {
		if len(e.Rows) == maxRows {
			break
		}
		r := histRow{Eco: it.Eco, Name: it.Pkg, Rest: it.Ver + " · " + it.ID, KEV: it.KEV}
		switch {
		case it.Mal:
			r.Chip, r.ChipClass = tr(lang, "sev.malicious"), "c-crit"
		case it.Rank() == 0:
			r.Chip, r.ChipClass = tr(lang, "sev.critical"), "c-crit"
		case it.Rank() == 1:
			r.Chip, r.ChipClass = tr(lang, "sev.high"), "c-high"
		case it.Rank() == 2:
			r.Chip, r.ChipClass = tr(lang, "sev.unrated"), "c-un"
		default:
			r.Chip, r.ChipClass = tr(lang, "sev.lower"), "c-low"
		}
		e.Rows = append(e.Rows, r)
	}
	if d.N > len(e.Rows) && len(d.Items) > 0 {
		e.More = tr(lang, "hist.more", d.N-len(e.Rows))
	}
	return e
}

// sevCounts 는 '긴급 2 · 높음 5 · 보통 이하 7'. 적어 둔 것(최대 history.MaxList)으로 센다.
func sevCounts(lang string, items []history.Item, n int) string {
	var c [4]int
	for _, it := range items {
		c[it.Rank()]++
	}
	var parts []string
	for i, key := range []string{"sev.critical", "sev.high", "sev.unrated", "sev.lower"} {
		if c[i] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", tr(lang, key), c[i]))
		}
	}
	if n > len(items) {
		parts = append(parts, tr(lang, "hist.more", n-len(items)))
	}
	return strings.Join(parts, " · ")
}

// historyPage 는 프로젝트의 기록 탭(1년 치).
func (s *Server) historyPage(c *gin.Context, u *User) {
	data, _, ok := s.projectHead(c, u, "history")
	if !ok {
		return
	}
	days, err := s.loadHistory(c.Request.Context(), s.lang(c), u, data["ID"].(int64))
	if err != nil {
		s.serverError(c, err)
		return
	}
	data["History"] = days
	s.render(c, http.StatusOK, "history.html", data)
}
