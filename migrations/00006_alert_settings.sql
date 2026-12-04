-- +goose Up
-- 알림 설정(워크스페이스 단위). 기본값은 지금까지의 동작과 같다.
ALTER TABLE workspaces
    ADD COLUMN remind_days int     NOT NULL DEFAULT 7 CHECK (remind_days IN (0, 3, 7, 14)), -- 0 = 재알림 끔
    ADD COLUMN remind_high boolean NOT NULL DEFAULT false,  -- 높음·등급 미지정도 재알림
    ADD COLUMN mail_lower  boolean NOT NULL DEFAULT false;  -- 보통 이하도 메일로

-- +goose Down
ALTER TABLE workspaces DROP COLUMN remind_days, DROP COLUMN remind_high, DROP COLUMN mail_lower;
