-- 프로젝트 기록: 목록 변경(추가·삭제·버전 변경), 취약점 발견·다시 걸림·해결, 알림 보냄, 보류·해제.
-- 일이 생긴 때의 모습을 data 에 그대로 적는다. 1년 지나면 정리 작업이 지우고, 프로젝트를 지우면 함께 지워진다.

-- +goose Up
CREATE TABLE project_events (
    id         bigserial PRIMARY KEY,
    project_id bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    at         timestamptz NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('upload', 'found', 'reopened', 'resolved', 'alert', 'hold', 'unhold', 'hold_end')),
    data       jsonb       NOT NULL DEFAULT '{}'
);
CREATE INDEX project_events_project_at ON project_events (project_id, at DESC);
CREATE INDEX project_events_at ON project_events (at);

-- +goose Down
DROP TABLE project_events;
