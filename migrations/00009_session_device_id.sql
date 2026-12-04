-- 같은 브라우저에서 다시 로그인하면 예전 세션을 닫고 하나만 남기려고, 브라우저마다 심는 기기 표시(쿠키)의 해시.

-- +goose Up
ALTER TABLE sessions ADD COLUMN device_hash bytea;
CREATE INDEX sessions_user_device ON sessions (user_id, device_hash) WHERE revoked_at IS NULL;

-- +goose Down
DROP INDEX sessions_user_device;
ALTER TABLE sessions DROP COLUMN device_hash;
