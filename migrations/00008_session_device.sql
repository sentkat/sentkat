-- 로그인된 기기 목록: 대략적인 위치(IP 로 추정한 글자만, IP 원본은 저장하지 않음)와 마지막 사용 시각.

-- +goose Up
ALTER TABLE sessions ADD COLUMN location text, ADD COLUMN last_seen_at timestamptz;

-- +goose Down
ALTER TABLE sessions DROP COLUMN location, DROP COLUMN last_seen_at;
