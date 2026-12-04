-- 알림 보내기: 어떤 항목을 이미 알렸는지, 메일 한 통으로 묶인 큐 항목이 무엇인지 기록한다.

-- +goose Up
-- 알림에 처음 담긴 시각. 비어 있으면 아직 알리지 않은 것.
-- 보통 이하는 알리지 않으므로 비어 있다가, 나중에 KEV 에 오르면 그때 알린다.
ALTER TABLE project_vulns ADD COLUMN alerted_at timestamptz;
CREATE INDEX project_vulns_pending ON project_vulns (project_id) WHERE status = 'open' AND alerted_at IS NULL;

-- 첫 대조의 알림 처리를 마쳤는지. 마친 뒤에 알릴 것이 생기면(예: 나중에 KEV 에 오름) '새로 걸림'으로 보낸다.
ALTER TABLE projects ADD COLUMN first_alert_done boolean NOT NULL DEFAULT false;

-- 같은 사람에게 가는 큐 항목은 메일 한 통으로 묶어 보낸다. 같은 mail_id 면 같은 메일.
ALTER TABLE outbox ADD COLUMN mail_id text;
CREATE INDEX outbox_sent_day ON outbox (sent_at) WHERE sent_at IS NOT NULL;

-- +goose Down
DROP INDEX outbox_sent_day;
ALTER TABLE projects DROP COLUMN first_alert_done;
ALTER TABLE outbox DROP COLUMN mail_id;
DROP INDEX project_vulns_pending;
ALTER TABLE project_vulns DROP COLUMN alerted_at;
