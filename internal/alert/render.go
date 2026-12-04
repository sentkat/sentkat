package alert

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/sentkat/sentkat/internal/osv"
)

// MaxListed 는 메일 한 통에 이름을 적는 항목 수(설계 문서 "메일 목록 길이").
const MaxListed = 10

// Item 은 메일에 적는 취약점 한 건(같은 취약점의 여러 번호는 하나로 묶은 것).
type Item struct {
	Eco       string
	Package   string
	Version   string
	Fix       string // 올릴 버전. 비어 있으면 수정 버전 없음
	ID        string // 대표 번호(CVE 우선)
	Severity  string
	KEV       bool
	Malicious bool
	Alerted   time.Time // 처음 알린 시각
	// 메일 목록에서 패키지 하나로 묶었을 때
	Count     int // 이 패키지에 걸린 취약점 수
	NoFixSome int // 그중 수정 버전이 없는 수
}

func (it Item) Urgent() bool { return it.Severity == "critical" || it.KEV || it.Malicious }

// Section 은 알림 하나(프로젝트 하나)에 해당하는 메일 부분.
type Section struct {
	Kind      string // first, new, remind, fixed
	AlertID   int64
	Alias     string
	CreatedAt time.Time
	Items     []Item
	// 첫 대조(first)에만: 지금 열린 전체를 등급별로 센 수(보류한 것은 빼고)
	OpenUrgent, OpenHigh, OpenUnrated, OpenLower int
	RemindDays                                   int // 워크스페이스의 재알림 간격(0 = 끔)
	DetailURL                                    string
}

// 등급 칸: 0 긴급(KEV·악성 포함), 1 높음, 2 등급 미지정, 3 보통 이하
func rank(it Item) int {
	switch {
	case it.Urgent():
		return 0
	case it.Severity == "high":
		return 1
	case it.Severity == "unknown":
		return 2
	}
	return 3
}

func (s Section) kevCount() (n int) {
	for _, it := range s.Items {
		if it.KEV {
			n++
		}
	}
	return
}

// loadSection 은 알림 하나의 항목을 읽어 같은 취약점끼리 묶는다.
func loadSection(ctx context.Context, db *sql.DB, alertID int64, detailURL string) (Section, error) {
	var s Section
	var projectID int64
	if err := db.QueryRowContext(ctx, `
		SELECT a.kind, a.created_at, p.alias, p.id, w.remind_days
		FROM alerts a JOIN projects p ON p.id = a.project_id JOIN workspaces w ON w.id = p.workspace_id WHERE a.id = $1`,
		alertID).Scan(&s.Kind, &s.CreatedAt, &s.Alias, &projectID, &s.RemindDays); err != nil {
		return s, err
	}
	s.AlertID, s.DetailURL = alertID, detailURL

	type row struct {
		pvID           int64
		eco, name, ver string
		vid, sev       string
		aliases, fixes []string
		kev, mal       bool
		alerted        sql.NullTime
	}
	q := `
		SELECT pv.id, p.ecosystem, p.name, p.version, v.id, v.severity, to_jsonb(v.aliases), v.kev, v.malicious, pv.alerted_at,
		       COALESCE((SELECT jsonb_agg(f) FROM vulnerability_affected a, unnest(a.fixed_versions) f
		                 WHERE a.vuln_id = v.id AND a.ecosystem = p.ecosystem AND a.name = p.name), '[]'::jsonb)
		FROM project_vulns pv
		JOIN packages p ON p.id = pv.package_id
		JOIN vulnerabilities v ON v.id = pv.vuln_id
		WHERE pv.id IN (SELECT project_vuln_id FROM alert_items WHERE alert_id = $1)`
	rows, err := db.QueryContext(ctx, q, alertID)
	if err != nil {
		return s, err
	}
	var rs []row
	for rows.Next() {
		var r row
		var aliasJS, fixJS []byte
		if err := rows.Scan(&r.pvID, &r.eco, &r.name, &r.ver, &r.vid, &r.sev, &aliasJS, &r.kev, &r.mal, &r.alerted, &fixJS); err != nil {
			rows.Close()
			return s, err
		}
		json.Unmarshal(aliasJS, &r.aliases)
		json.Unmarshal(fixJS, &r.fixes)
		rs = append(rs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return s, err
	}
	s.Items = groupItems(rs, func(r row) (string, string, string, string, string, []string, []string, bool, bool, time.Time) {
		return fmt.Sprint(r.pvID), r.eco, r.name, r.ver, r.vid, r.aliases, r.fixes, r.kev, r.mal, r.alerted.Time
	}, func(r row) string { return r.sev })

	// 첫 대조 메일만 지금 열린 전체를 등급별로 센다. 다른 메일은 이번에 알린 것만 적는다.
	if s.Kind != "first" {
		return s, nil
	}
	rows, err = db.QueryContext(ctx, `
		SELECT pv.id, pv.status, p.ecosystem, p.name, p.version, v.id, v.severity, to_jsonb(v.aliases), v.kev, v.malicious
		FROM project_vulns pv
		JOIN packages p ON p.id = pv.package_id
		JOIN vulnerabilities v ON v.id = pv.vuln_id
		WHERE pv.project_id = $1 AND pv.status IN ('open', 'held')`, projectID)
	if err != nil {
		return s, err
	}
	var ms []osv.GroupMember
	info := map[string]struct {
		sev      string
		kev, mal bool
		held     bool
	}{}
	for rows.Next() {
		var id int64
		var status, eco, name, ver, vid, sev string
		var aliasJS []byte
		var kev, mal bool
		if err := rows.Scan(&id, &status, &eco, &name, &ver, &vid, &sev, &aliasJS, &kev, &mal); err != nil {
			rows.Close()
			return s, err
		}
		var aliases []string
		json.Unmarshal(aliasJS, &aliases)
		k := fmt.Sprint(id)
		ms = append(ms, osv.GroupMember{Key: k, Package: eco + "|" + name + "|" + ver, ID: vid, Aliases: aliases})
		info[k] = struct {
			sev      string
			kev, mal bool
			held     bool
		}{sev, kev, mal, status == "held"}
	}
	rows.Close()
	for _, g := range osv.GroupByAlias(ms) {
		sev, kev, mal, held := "unknown", false, false, true
		for _, k := range g.Keys {
			x := info[k]
			sev = maxSeverity(sev, x.sev)
			kev, mal = kev || x.kev, mal || x.mal
			held = held && x.held
		}
		switch {
		case held: // 보류한 것은 세지 않는다
		case sev == "critical" || kev || mal:
			s.OpenUrgent++
		case sev == "high":
			s.OpenHigh++
		case sev == "unknown":
			s.OpenUnrated++
		default:
			s.OpenLower++
		}
	}
	return s, rows.Err()
}

func groupItems[R any](rs []R, f func(R) (key, eco, name, ver, id string, aliases, fixes []string, kev, mal bool, alerted time.Time), sevOf func(R) string) []Item {
	var ms []osv.GroupMember
	byKey := map[string]R{}
	for _, r := range rs {
		k, eco, name, ver, id, aliases, _, _, _, _ := f(r)
		byKey[k] = r
		ms = append(ms, osv.GroupMember{Key: k, Package: eco + "|" + name + "|" + ver, ID: id, Aliases: aliases})
	}
	var out []Item
	for _, g := range osv.GroupByAlias(ms) {
		var it Item
		var eco string
		var fixes []string
		it.Severity = "unknown"
		for _, k := range g.Keys {
			_, e, name, ver, _, _, fx, kev, mal, alerted := f(byKey[k])
			eco, it.Package, it.Version = e, name, ver
			fixes = append(fixes, fx...)
			it.KEV, it.Malicious = it.KEV || kev, it.Malicious || mal
			it.Severity = maxSeverity(it.Severity, sevOf(byKey[k]))
			if it.Alerted.IsZero() || (!alerted.IsZero() && alerted.Before(it.Alerted)) {
				it.Alerted = alerted
			}
		}
		it.ID = g.IDs[0]
		it.Eco = eco
		it.Fix = osv.LowestFixAbove(eco, it.Version, fixes)
		it.Version = osv.NormalizeVersion(eco, it.Version)
		out = append(out, it)
	}
	// 급한 것부터: 악성 > KEV > 긴급 > 높음 > 나머지
	rank := func(it Item) int {
		switch {
		case it.Malicious:
			return 0
		case it.KEV:
			return 1
		case it.Severity == "critical":
			return 2
		case it.Severity == "high":
			return 3
		}
		return 4
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank(out[i]) != rank(out[j]) {
			return rank(out[i]) < rank(out[j])
		}
		return out[i].Package < out[j].Package
	})
	return out
}

func maxSeverity(a, b string) string {
	order := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
	if order[b] > order[a] {
		return b
	}
	return a
}

// ---- 문구 ----

type texts struct {
	Lang                                                                string
	Critical, High, Unrated, Lower, KEV, Malicious, NoFix, Upgrade, Now string
	Kicker                                                              map[string]string
	More, Detail, WhyH, Why, UnknownH, Unknown                          string
	Unsub, Phish, LinkNote, NextRemind, FirstNote                       string
}

var ko = texts{
	Lang: "ko", Critical: "긴급", High: "높음", Unrated: "등급 미지정", Lower: "보통 이하", KEV: "실제 공격 중(KEV)", Malicious: "악성 패키지",
	NoFix: "수정 버전 없음", Upgrade: "수정 버전", Now: "현재",
	Kicker: map[string]string{"first": "첫 대조 결과", "new": "신규 취약점", "remind": "재알림", "fixed": "수정 버전 출시"},
	More:   "외 %d개 패키지는 상세 화면에서 볼 수 있습니다.", Detail: "상세 보기",
	WhyH: "이 메일을 받은 이유", Why: "이 주소가 Sentkat 에서 \"%s\" 프로젝트의 참여 인원으로 등록되어 있습니다. Sentkat 은 프로젝트가 쓰는 오픈소스 라이브러리에 새 취약점이 나오면 알려 주는 서비스입니다.",
	UnknownH: "모르는 메일인가요?", Unknown: "이 프로젝트를 모르거나 받기로 한 적이 없다면 아래 링크에서 알림 그만 받기, 이 주소 차단, 등록한 적 없음 신고를 할 수 있습니다. 계정은 필요 없습니다.",
	Unsub: "알림 그만 받기 · 차단 · 신고", Phish: "Sentkat 은 메일로 비밀번호, 토큰, 결제 정보를 묻지 않습니다.",
	LinkNote:   "상세는 프로젝트 참여 인원만 볼 수 있고, 이 메일 주소로 로그인하면 열립니다. 링크는 30일 동안 유효합니다.",
	NextRemind: "고치거나 보류하지 않으면 %d일마다 다시 알립니다.",
	FirstNote:  "처음 올린 목록을 지금까지 알려진 취약점 전부와 대조했습니다. 다음부터는 신규 취약점이 있을 때만 알립니다.",
}

var en = texts{
	Lang: "en", Critical: "Critical", High: "High", Unrated: "Unrated", Lower: "Medium or lower", KEV: "Actively exploited (KEV)", Malicious: "Malicious package",
	NoFix: "No fix yet", Upgrade: "fixed in", Now: "current",
	Kicker: map[string]string{"first": "First check", "new": "New vulnerabilities", "remind": "Reminder", "fixed": "Fix released"},
	More:   "%d more packages on the details page.", Detail: "View details",
	WhyH: "Why you got this", Why: "This address is registered on Sentkat as a person on the \"%s\" project. Sentkat emails when a new vulnerability affects an open-source library the project uses.",
	UnknownH: "Don't recognise this?", Unknown: "If you do not know this project or never agreed to these alerts, use the link below to stop alerts, block this address or report it. No account needed.",
	Unsub: "Stop alerts · block · report", Phish: "Sentkat never asks for passwords, tokens or payment details by email.",
	LinkNote:   "Details are visible only to people on the project: sign in with this address to open them. The link works for 30 days.",
	NextRemind: "Unless fixed or put on hold, we remind you every %d days.",
	FirstNote:  "We checked your first upload against every known vulnerability. From now on we email only when something new turns up.",
}

func textsFor(lang string) texts {
	if lang == "en" {
		return en
	}
	return ko
}

// Subject 는 설계 문서 "메일 제목" 규칙: [Sentkat] 등급 · 프로젝트 · 내용
func Subject(t texts, secs []Section, now time.Time) string {
	if len(secs) == 0 {
		return ""
	}
	s := secs[0]
	// 등급 자리: 담긴 것 중 가장 급한 등급(긴급 > 높음 > 등급 미지정 > 보통 이하)
	top := 3
	for _, x := range secs {
		for _, it := range x.Items {
			top = min(top, rank(it))
		}
	}
	level := []string{t.Critical, t.High, t.Unrated, t.Lower}[top]
	alias := s.Alias
	if len(secs) > 1 {
		if t.Lang == "en" {
			alias = fmt.Sprintf("%s and %d more projects", s.Alias, len(secs)-1)
		} else {
			alias = fmt.Sprintf("%s 외 %d개 프로젝트", s.Alias, len(secs)-1)
		}
	}
	total := 0
	for _, x := range secs {
		total += len(x.Items)
	}
	ko := t.Lang != "en"
	switch {
	case len(secs) == 1 && s.Kind == "new" && len(s.Items) == 1 && s.Items[0].Malicious:
		it := s.Items[0]
		if ko {
			return fmt.Sprintf("[Sentkat] 긴급 악성 패키지 · %s · %s %s", alias, it.Package, it.Version)
		}
		return fmt.Sprintf("[Sentkat] Critical, malicious package · %s · %s %s", alias, it.Package, it.Version)
	case s.Kind == "first":
		var c [4]int
		for _, x := range secs {
			for _, it := range x.Items {
				c[rank(it)]++
			}
		}
		u, h, n := c[0], c[1], c[2]
		extra := ""
		if n > 0 {
			if ko {
				extra = fmt.Sprintf(", 등급 미지정 %d건", n)
			} else {
				extra = fmt.Sprintf(", %d unrated", n)
			}
		}
		if ko {
			return fmt.Sprintf("[Sentkat] %s · %s · 첫 대조 결과 긴급 %d건, 높음 %d건%s", level, alias, u, h, extra)
		}
		return fmt.Sprintf("[Sentkat] %s · %s · first check: %d critical, %d high%s", level, alias, u, h, extra)
	case s.Kind == "remind":
		days := int(now.Sub(s.Items[0].Alerted).Hours()/24 + 0.5)
		if ko {
			return fmt.Sprintf("[Sentkat] %s %d일째 · %s · 수정 전 %d건", level, days, alias, total)
		}
		return fmt.Sprintf("[Sentkat] %s, day %d · %s · %d still open", level, days, alias, total)
	case s.Kind == "fixed":
		what := fmt.Sprintf("%d건", total)
		if !ko {
			what = fmt.Sprintf("%d issues", total)
		}
		if total == 1 {
			what = s.Items[0].Package + " " + s.Items[0].Fix
		}
		if ko {
			return fmt.Sprintf("[Sentkat] 수정 버전 출시 · %s · %s", alias, what)
		}
		return fmt.Sprintf("[Sentkat] Fix released · %s · %s", alias, what)
	}
	kev := 0
	for _, x := range secs {
		kev += x.kevCount()
	}
	if ko {
		if kev > 0 {
			return fmt.Sprintf("[Sentkat] %s · %s · 실제 공격 중 %d건 포함, 신규 %d건", level, alias, kev, total)
		}
		return fmt.Sprintf("[Sentkat] %s · %s · 신규 %d건", level, alias, total)
	}
	if kev > 0 {
		return fmt.Sprintf("[Sentkat] %s · %s · %d new, %d actively exploited", level, alias, total, kev)
	}
	return fmt.Sprintf("[Sentkat] %s · %s · %d new", level, alias, total)
}

// listed 는 메일에 이름을 적을 줄. 첫 대조는 긴급·KEV·악성만, 나머지는 전부.
// 같은 패키지(같은 버전)의 취약점은 한 줄로 묶고, 올릴 버전은 그 취약점들을 모두 고치는 버전(가장 높은 것)으로 적는다.
// 10개 패키지까지 적고 나머지는 '외 N개'.
func listed(s Section) (items []Item, more int) {
	// 올릴 버전은 이 알림에 담긴 그 패키지의 취약점 전부(이름을 적지 않는 높음 포함)를 고치는 버전.
	allFix := map[string]string{}
	for _, it := range s.Items {
		k := it.Package + "@" + it.Version
		if it.Fix != "" && (allFix[k] == "" || osv.Less(it.Eco, allFix[k], it.Fix)) {
			allFix[k] = it.Fix
		}
	}
	defer func() {
		for i := range items {
			if f := allFix[items[i].Package+"@"+items[i].Version]; f != "" {
				items[i].Fix = f
			}
		}
	}()
	idx := map[string]int{}
	for _, it := range s.Items {
		if s.Kind == "first" && !it.Urgent() {
			continue
		}
		k := it.Package + "@" + it.Version
		i, ok := idx[k]
		if !ok {
			it.Count = 1
			if it.Fix == "" {
				it.NoFixSome = 1
			}
			idx[k] = len(items)
			items = append(items, it) // 항목은 급한 순으로 정렬되어 있어 첫 줄이 대표가 된다
			continue
		}
		p := &items[i]
		p.Count++
		p.KEV, p.Malicious = p.KEV || it.KEV, p.Malicious || it.Malicious
		p.Severity = maxSeverity(p.Severity, it.Severity)
		if it.Fix == "" {
			p.NoFixSome++
		} else if p.Fix == "" || osv.Less(it.Eco, p.Fix, it.Fix) {
			p.Fix = it.Fix
		}
	}
	if len(items) > MaxListed {
		return items[:MaxListed], len(items) - MaxListed
	}
	return items, 0
}

func idText(t texts, it Item) string {
	s := it.ID
	if it.Count > 1 {
		if t.Lang == "en" {
			s += fmt.Sprintf(" and %d more", it.Count-1)
		} else {
			s += fmt.Sprintf(" 외 %d건", it.Count-1)
		}
	}
	return s
}

func noFixText(t texts, it Item) string {
	if it.Fix == "" || it.NoFixSome == 0 {
		return ""
	}
	if t.Lang == "en" {
		return fmt.Sprintf(" (%d with no fix yet)", it.NoFixSome)
	}
	return fmt.Sprintf(" (%d건은 수정 버전 없음)", it.NoFixSome)
}

type view struct {
	T        texts
	Sections []sectionView
	WhyText  string
	UnsubURL string
}

type sectionView struct {
	Section
	Kicker string
	List   []Item
	More   string
	Counts []countView
	Note   string
}

type countView struct {
	Label string
	N     int
	Red   bool
}

func buildView(t texts, secs []Section, tz *time.Location, unsubURL string) view {
	v := view{T: t, UnsubURL: unsubURL}
	aliases := make([]string, len(secs))
	for i, s := range secs {
		aliases[i] = s.Alias
		sv := sectionView{Section: s}
		when := s.CreatedAt.In(tz)
		if t.Lang == "en" {
			sv.Kicker = when.Format("Jan 2, 15:04 MST") + " · " + t.Kicker[s.Kind]
		} else {
			sv.Kicker = fmt.Sprintf("%d월 %d일 %s · %s", when.Month(), when.Day(), when.Format("15:04 MST"), t.Kicker[s.Kind])
		}
		list, more := listed(s)
		sv.List = list
		if more > 0 {
			sv.More = fmt.Sprintf(t.More, more)
		}
		switch s.Kind {
		case "first":
			sv.Counts = []countView{{t.Critical, s.OpenUrgent, true}, {t.High, s.OpenHigh, false}}
			if s.OpenUnrated > 0 {
				sv.Counts = append(sv.Counts, countView{t.Unrated, s.OpenUnrated, false})
			}
			sv.Counts = append(sv.Counts, countView{t.Lower, s.OpenLower, false})
			sv.Note = t.FirstNote
		case "new":
			var c [4]int
			for _, it := range s.Items {
				c[rank(it)]++
			}
			sv.Counts = []countView{{t.Critical, c[0], true}, {t.High, c[1], false}}
			if c[2] > 0 {
				sv.Counts = append(sv.Counts, countView{t.Unrated, c[2], false})
			}
			if c[3] > 0 { // 보통 이하도 메일로 받기를 켠 경우
				sv.Counts = append(sv.Counts, countView{t.Lower, c[3], false})
			}
		case "remind":
			if s.RemindDays > 0 {
				sv.Note = fmt.Sprintf(t.NextRemind, s.RemindDays)
			}
		}
		v.Sections = append(v.Sections, sv)
	}
	v.WhyText = fmt.Sprintf(t.Why, strings.Join(aliases, ", "))
	return v
}

func sevLabel(t texts, it Item) string {
	var parts []string
	switch {
	case it.Malicious:
		parts = append(parts, t.Malicious)
	case it.Urgent(): // 긴급이거나 실제 공격 중(KEV)이면 긴급으로 적는다(제목·알림 규칙과 같게)
		parts = append(parts, t.Critical)
	case it.Severity == "high":
		parts = append(parts, t.High)
	case it.Severity == "unknown":
		parts = append(parts, t.Unrated)
	default:
		parts = append(parts, t.Lower)
	}
	if it.KEV {
		parts = append(parts, t.KEV)
	}
	return strings.Join(parts, " · ")
}

var htmlTmpl = template.Must(template.New("mail").Funcs(template.FuncMap{"sev": sevLabel, "idText": idText, "noFix": noFixText}).Parse(`<!doctype html><html lang="{{.T.Lang}}"><body style="margin:0;background:#e9e9e9;font-family:-apple-system,'Apple SD Gothic Neo','Malgun Gothic',sans-serif;color:#111">
<div style="max-width:600px;margin:0 auto;background:#fff">
<div style="background:#111;color:#fff;padding:14px 24px;font-weight:800;font-size:18px">sentkat</div>
{{range .Sections}}
<div style="padding:24px 24px 8px;border-bottom:4px solid #111">
<p style="margin:0 0 6px;color:#555;font-size:14px">{{.Kicker}} · {{.Alias}}</p>
</div>
<div style="padding:16px 24px">
{{if .Counts}}<table role="presentation" style="width:100%;border-collapse:separate;border-spacing:8px 0;margin:0 -8px 12px"><tr>{{range .Counts}}<td style="background:{{if .Red}}#e4002b;color:#fff{{else}}#efefef;color:#222{{end}};border-radius:8px;padding:10px 12px"><div style="font-size:13px">{{.Label}}</div><div style="font-size:28px;font-weight:700">{{.N}}</div></td>{{end}}</tr></table>{{end}}
{{range .List}}<div style="border-left:4px solid {{if .Urgent}}#e4002b{{else}}#ff8fa3{{end}};padding:6px 0 6px 12px;margin:0 0 10px">
<div style="font-size:13px;color:#555">{{sev $.T .}} · {{idText $.T .}}</div>
<div style="font-size:15px;font-weight:600;word-break:break-all"><span style="display:inline-block;font-size:12px;font-weight:700;color:#222;background:#efefef;border-radius:4px;padding:1px 6px;margin-right:6px;vertical-align:1px">{{.Eco}}</span>{{.Package}}</div>
<div style="font-size:14px">{{$.T.Now}} {{.Version}} → {{if .Fix}}{{$.T.Upgrade}} {{.Fix}}{{noFix $.T .}}{{else}}<b style="color:#d0002a">{{$.T.NoFix}}</b>{{end}}</div>
</div>{{end}}
{{if .More}}<p style="font-size:14px;color:#555">{{.More}}</p>{{end}}
{{if .Note}}<p style="font-size:14px;color:#555">{{.Note}}</p>{{end}}
<p style="margin:16px 0"><a href="{{.DetailURL}}" style="background:#111;color:#fff;text-decoration:none;padding:12px 20px;border-radius:8px;font-weight:600">{{$.T.Detail}}</a></p>
<p style="font-size:13px;color:#555">{{$.T.LinkNote}}</p>
</div>
{{end}}
<div style="padding:16px 24px 24px;border-top:1px solid #e2e2e2;font-size:13px;color:#555;line-height:1.6">
<div style="font-weight:600;color:#111">{{.T.WhyH}}</div><div>{{.WhyText}}</div>
<div style="background:#f3f3f3;border-radius:8px;padding:10px 12px;margin:10px 0"><div style="font-weight:600;color:#111">{{.T.UnknownH}}</div><div>{{.T.Unknown}}</div><a href="{{.UnsubURL}}" style="color:#111;font-weight:600">{{.T.Unsub}}</a></div>
<div>{{.T.Phish}}</div>
</div></div></body></html>`))

func renderText(v view) string {
	var b strings.Builder
	for _, s := range v.Sections {
		fmt.Fprintf(&b, "%s · %s\n\n", s.Kicker, s.Alias)
		for _, c := range s.Counts {
			fmt.Fprintf(&b, "%s %d  ", c.Label, c.N)
		}
		if len(s.Counts) > 0 {
			b.WriteString("\n\n")
		}
		for _, it := range s.List {
			fix := v.T.NoFix
			if it.Fix != "" {
				fix = v.T.Upgrade + " " + it.Fix + noFixText(v.T, it)
			}
			fmt.Fprintf(&b, "- [%s] %s · %s %s %s → %s (%s)\n", sevLabel(v.T, it), it.Eco, it.Package, v.T.Now, it.Version, fix, idText(v.T, it))
		}
		if s.More != "" {
			b.WriteString(s.More + "\n")
		}
		if s.Note != "" {
			b.WriteString("\n" + s.Note + "\n")
		}
		fmt.Fprintf(&b, "\n%s: %s\n%s\n\n", v.T.Detail, s.DetailURL, v.T.LinkNote)
	}
	fmt.Fprintf(&b, "--\n%s\n%s\n\n%s\n%s: %s\n\n%s\n", v.T.WhyH, v.WhyText, v.T.Unknown, v.T.Unsub, v.UnsubURL, v.T.Phish)
	return b.String()
}
