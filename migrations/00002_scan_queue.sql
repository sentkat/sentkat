-- 대조 대기열: 업로드나 OSV 변경으로 다시 대조해야 하는 프로젝트를 표시한다.
-- 서버가 중간에 꺼져도 표시가 DB 에 남아 있어 다시 켜면 이어서 대조한다.

-- +goose Up
ALTER TABLE projects ADD COLUMN needs_scan boolean NOT NULL DEFAULT false;
CREATE INDEX projects_needs_scan ON projects (id) WHERE needs_scan;

-- +goose Down
DROP INDEX projects_needs_scan;
ALTER TABLE projects DROP COLUMN needs_scan;
