-- 지원 종료 알림을 3개월·2개월·1개월 전과 종료일에 보낸다(2개월 전 단계 추가).

-- +goose Up
ALTER TABLE eol_notices DROP CONSTRAINT eol_notices_stage_check;
ALTER TABLE eol_notices ADD CONSTRAINT eol_notices_stage_check CHECK (stage IN ('d90', 'd60', 'd30', 'd0'));

-- +goose Down
DELETE FROM eol_notices WHERE stage = 'd60';
ALTER TABLE eol_notices DROP CONSTRAINT eol_notices_stage_check;
ALTER TABLE eol_notices ADD CONSTRAINT eol_notices_stage_check CHECK (stage IN ('d90', 'd30', 'd0'));
