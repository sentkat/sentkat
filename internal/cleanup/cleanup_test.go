package cleanup

// 실제 PostgreSQL 이 필요하다(SENTKAT_TEST_DATABASE_URL, 없으면 건너뜀). 이 DB 의 테이블은 비워진다.

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/sentkat/sentkat/internal/db"
)

func TestRun(t *testing.T) {
	url := os.Getenv("SENTKAT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("SENTKAT_TEST_DATABASE_URL 이 없어 건너뜀")
	}
	conn, err := db.Open(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ex := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := conn.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ex(`TRUNCATE workspaces, users, packages RESTART IDENTITY CASCADE`)
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

	ex(`INSERT INTO users (username, email) VALUES ('me', 'me@example.com')`)
	ex(`INSERT INTO workspaces (name) VALUES ('w')`)
	ex(`INSERT INTO projects (workspace_id, alias) VALUES (1, 'p')`)
	// 참여 인원 넷: 확인됨, 링크 기간 안, 링크가 끝남(지움), 끝났지만 다시 보낸 링크가 살아 있음
	ex(`INSERT INTO channels (workspace_id, kind, email, verified_at) VALUES (1, 'email', 'ok@example.com', $1)`, now.Add(-30*24*time.Hour))
	ex(`INSERT INTO channels (workspace_id, kind, email) VALUES (1, 'email', 'wait@example.com'), (1, 'email', 'gone@example.com'), (1, 'email', 'again@example.com')`)
	ex(`INSERT INTO project_channels (project_id, channel_id) SELECT 1, id FROM channels`)
	ex(`INSERT INTO channel_verifications (channel_id, token_hash, expires_at) VALUES
		(2, 'a', $1), (3, 'b', $2), (4, 'c', $2)`, now.Add(2*24*time.Hour), now.Add(-time.Hour))
	ex(`UPDATE channel_verifications SET invalidated_at = $1 WHERE channel_id = 4`, now.Add(-2*time.Hour))
	ex(`INSERT INTO channel_verifications (channel_id, token_hash, expires_at) VALUES (4, 'd', $1)`, now.Add(6*24*time.Hour))
	ex(`INSERT INTO outbox (channel_id, kind, payload) VALUES (3, 'verify', '{}')`)

	// 세션: 열림(남김), 로그아웃(지움), 기간 끝남(지움)
	ex(`INSERT INTO sessions (user_id, token_hash, expires_at, revoked_at, user_agent) VALUES
		(1, 's1', $1, NULL, 'ua'), (1, 's2', $1, $2, 'ua'), (1, 's3', $2, NULL, 'ua')`, now.Add(24*time.Hour), now.Add(-time.Hour))

	res, err := Run(context.Background(), conn, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Channels != 1 || res.Sessions != 2 {
		t.Fatalf("지운 수 %+v", res)
	}
	if n := count(`SELECT count(*) FROM channels WHERE email = 'gone@example.com'`); n != 0 {
		t.Fatal("확인 기간이 끝난 주소가 남음")
	}
	if n := count(`SELECT count(*) FROM channels WHERE email IN ('ok@example.com', 'wait@example.com', 'again@example.com')`); n != 3 {
		t.Fatal("남아야 할 참여 인원이 지워짐")
	}
	if n := count(`SELECT count(*) FROM outbox`) + count(`SELECT count(*) FROM project_channels WHERE channel_id = 3`); n != 0 {
		t.Fatal("지운 주소의 대기 메일·프로젝트 연결이 남음")
	}
	if n := count(`SELECT count(*) FROM sessions`); n != 1 {
		t.Fatalf("세션 %d개", n)
	}
}
