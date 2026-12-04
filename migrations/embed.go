// Package migrations 는 DB 스키마 마이그레이션 SQL을 실행 파일 안에 넣는다.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
