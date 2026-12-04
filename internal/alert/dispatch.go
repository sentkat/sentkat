package alert

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/sentkat/sentkat/internal/mail"
)

const maxAttempts = 6

// Dispatcher 는 메일 큐를 같은 받는 사람끼리 묶어 한 통씩 보낸다.
type Dispatcher struct {
	DB         *sql.DB
	Mailer     mail.Mailer
	From       string
	BaseURL    string
	Secret     string
	DailyLimit int // 하루(UTC) 보낼 메일 수 상한, 0 이면 제한 없음
	Now        func() time.Time
	Log        *slog.Logger
}

type DispatchResult struct {
	Sent, Failed, Postponed, Skipped int
}

func (d *Dispatcher) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

type pending struct {
	id, channelID, alertID int64
	kind, chKind, email    string
	lang, tz               string
	attempts               int
	inactive               bool
}

func (d *Dispatcher) Run(ctx context.Context) (DispatchResult, error) {
	var res DispatchResult
	now := d.now()
	rows, err := d.DB.QueryContext(ctx, `
		SELECT o.id, o.kind, (o.payload->>'alert_id')::bigint, o.attempts,
		       c.id, c.kind, COALESCE(lower(c.email), ''), c.lang, c.timezone,
		       (c.verified_at IS NULL OR c.unsubscribed_at IS NOT NULL OR
		        (c.kind = 'email' AND EXISTS (SELECT 1 FROM blocked_emails b WHERE b.email_hash = sha256(convert_to(lower(c.email), 'UTF8')))))
		FROM outbox o JOIN channels c ON c.id = o.channel_id
		WHERE o.sent_at IS NULL AND o.send_after <= $1
		ORDER BY o.id LIMIT 1000`, now)
	if err != nil {
		return res, err
	}
	var ps []pending
	for rows.Next() {
		var p pending
		var alertID sql.NullInt64
		if err := rows.Scan(&p.id, &p.kind, &alertID, &p.attempts, &p.channelID, &p.chKind, &p.email, &p.lang, &p.tz, &p.inactive); err != nil {
			rows.Close()
			return res, err
		}
		p.alertID = alertID.Int64
		ps = append(ps, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}

	// 받는 사람(이메일 주소)마다 묶는다. 수신을 끊었거나 차단된 곳, 아직 없는 채널 종류는 건너뛴다.
	groups := map[string][]pending{}
	var order []string
	for _, p := range ps {
		switch {
		case p.inactive:
			d.finish(ctx, []int64{p.id}, "", "skipped: 참여 인원이 수신을 끊었거나 차단됨")
			res.Skipped++
			continue
		case p.chKind != "email":
			// TODO: 슬랙·디스코드 웹훅 발송
			d.finish(ctx, []int64{p.id}, "", "skipped: 웹훅 발송은 아직 없음")
			res.Skipped++
			continue
		}
		if _, ok := groups[p.email]; !ok {
			order = append(order, p.email)
		}
		groups[p.email] = append(groups[p.email], p)
	}

	sentToday := 0
	if d.DailyLimit > 0 {
		day := now.UTC().Truncate(24 * time.Hour)
		if err := d.DB.QueryRowContext(ctx,
			`SELECT count(DISTINCT mail_id) FROM outbox WHERE sent_at >= $1 AND mail_id IS NOT NULL`, day).Scan(&sentToday); err != nil {
			return res, err
		}
	}
	for i, email := range order {
		g := groups[email]
		ids := make([]int64, len(g))
		for j, p := range g {
			ids[j] = p.id
		}
		if d.DailyLimit > 0 && sentToday >= d.DailyLimit {
			// 하루 한도: 남은 받는 사람 것은 다음 UTC 자정으로 미룬다.
			next := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
			var rest []int64
			for _, e := range order[i:] {
				for _, p := range groups[e] {
					rest = append(rest, p.id)
				}
			}
			if _, err := d.DB.ExecContext(ctx,
				`UPDATE outbox SET send_after = $2 WHERE id = ANY($1::bigint[])`, int64Array(rest), next); err != nil {
				return res, err
			}
			res.Postponed += len(order) - i
			break
		}
		msg, err := d.render(ctx, g)
		if err != nil {
			return res, fmt.Errorf("메일 만들기(%v): %w", ids, err)
		}
		if msg.Subject == "" {
			d.finish(ctx, ids, "", "skipped: 보낼 항목이 없음")
			res.Skipped += len(ids)
			continue
		}
		mailID := fmt.Sprintf("outbox-%d", ids[0])
		msg.IdempotencyKey = mailID
		err = d.Mailer.Send(ctx, msg)
		if err == nil {
			d.finish(ctx, ids, mailID, "")
			res.Sent++
			sentToday++
			continue
		}
		var ra *mail.RetryAfterError
		attempts := g[0].attempts + 1
		switch {
		case errors.As(err, &ra):
			d.retry(ctx, ids, now.Add(ra.After), err)
		case attempts >= maxAttempts:
			d.finish(ctx, ids, "", "failed: "+err.Error())
			res.Failed++
		default:
			d.retry(ctx, ids, now.Add(time.Duration(attempts*attempts)*5*time.Minute), err)
		}
		if d.Log != nil {
			d.Log.Warn("메일 보내기 실패", "outbox", ids, "err", err)
		}
	}
	return res, nil
}

func (d *Dispatcher) finish(ctx context.Context, ids []int64, mailID, note string) {
	var mid, errText any
	if mailID != "" {
		mid = mailID
	}
	if note != "" {
		errText = note
	}
	if _, err := d.DB.ExecContext(ctx,
		`UPDATE outbox SET sent_at = $2, mail_id = $3, last_error = $4 WHERE id = ANY($1::bigint[])`,
		int64Array(ids), d.now(), mid, errText); err != nil && d.Log != nil {
		d.Log.Error("메일 큐 기록 실패", "err", err)
	}
}

func (d *Dispatcher) retry(ctx context.Context, ids []int64, at time.Time, cause error) {
	if _, err := d.DB.ExecContext(ctx,
		`UPDATE outbox SET attempts = attempts + 1, last_error = $3, send_after = $2 WHERE id = ANY($1::bigint[])`,
		int64Array(ids), at, cause.Error()); err != nil && d.Log != nil {
		d.Log.Error("메일 큐 기록 실패", "err", err)
	}
}

func (d *Dispatcher) render(ctx context.Context, g []pending) (mail.Message, error) {
	first := g[0]
	t := textsFor(first.lang)
	tz, err := time.LoadLocation(first.tz)
	if err != nil {
		tz = time.UTC
	}
	// 같은 메일 안에서는 급한 알림부터
	rank := map[string]int{"new": 0, "first": 1, "remind": 2, "fixed": 3}
	sort.SliceStable(g, func(i, j int) bool { return rank[g[i].kind] < rank[g[j].kind] })
	var secs []Section
	for _, p := range g {
		s, err := loadSection(ctx, d.DB, p.alertID, fmt.Sprintf("%s/a/%s", d.BaseURL, DetailToken(d.Secret, p.alertID, p.channelID)))
		if err != nil {
			return mail.Message{}, err
		}
		if len(s.Items) == 0 {
			continue // 그사이 프로젝트가 지워짐 등
		}
		secs = append(secs, s)
	}
	unsub := fmt.Sprintf("%s/u/%d/%s", d.BaseURL, first.channelID, UnsubToken(d.Secret, first.channelID))
	v := buildView(t, secs, tz, unsub)
	var html bytes.Buffer
	if err := htmlTmpl.Execute(&html, v); err != nil {
		return mail.Message{}, err
	}
	return mail.Message{
		From:    d.From,
		To:      first.email,
		Subject: strings.TrimSpace(Subject(t, secs, d.now())),
		HTML:    html.String(),
		Text:    renderText(v),
		Headers: map[string]string{"List-Unsubscribe": "<" + unsub + ">"},
	}, nil
}
