// Package db 는 PostgreSQL 연결과 마이그레이션을 맡는다.
package db

import (
	"context"
	"database/sql"
	"fmt"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/sentkat/sentkat/migrations"
)

// Open 은 DB 에 연결하고 아직 적용되지 않은 마이그레이션을 적용한다.
func Open(ctx context.Context, url string) (*sql.DB, error) {
	db, err := sql.Open("pgx", url)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("DB 연결 실패: %w", err)
	}
	goose.SetBaseFS(migrations.FS)
	if err := goose.SetDialect("postgres"); err != nil {
		db.Close()
		return nil, err
	}
	if err := goose.UpContext(ctx, db, "."); err != nil {
		db.Close()
		return nil, fmt.Errorf("마이그레이션 실패: %w", err)
	}
	return db, nil
}

// packagesLock 은 packages 행을 지우는 쪽과 쓰는 쪽을 가르는 권고 잠금 번호.
const packagesLock = 0x53_4b_41_54_50_4b // "SKATPK"

// LockPackagesShared 는 packages 에 행을 넣고 그 행을 가리키는 동안 잡는다(업로드). 여럿이 함께 잡을 수 있다.
// 이미 있는 행은 INSERT … ON CONFLICT DO NOTHING 이 잠그지 않으므로, 지우는 쪽과 겹치면 목록에서 빠질 수 있다.
func LockPackagesShared(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, packagesLock)
	return err
}

// LockPackages 는 아무도 쓰지 않는 packages 행을 지우기 전에 잡는다. 트랜잭션 처음에 잡아야 업로드와 엇갈려 멈추지 않는다.
func LockPackages(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, packagesLock)
	return err
}
