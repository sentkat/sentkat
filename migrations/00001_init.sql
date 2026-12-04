-- Sentkat 첫 스키마. 설계 문서의 "데이터 모델" 표와 같은 순서로 둔다.
-- 토큰·링크는 모두 해시(sha256)만 저장한다.

-- +goose Up

-- 계정과 로그인 -------------------------------------------------------------

CREATE TABLE users (
    id          bigserial PRIMARY KEY,
    email       text        NOT NULL UNIQUE,              -- 소문자로 정리해 저장
    lang        text        NOT NULL DEFAULT 'ko' CHECK (lang IN ('ko', 'en')),
    timezone    text        NOT NULL DEFAULT 'Asia/Seoul', -- 로그인한 브라우저에서 받음
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    id          bigserial PRIMARY KEY,
    user_id     bigint      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash  bytea       NOT NULL UNIQUE,
    user_agent  text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,                     -- 7일
    revoked_at  timestamptz                               -- 로그아웃, 모든 기기에서 로그아웃
);
CREATE INDEX sessions_user_open ON sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE login_tokens (
    id             bigserial PRIMARY KEY,
    email          text        NOT NULL,
    token_hash     bytea       NOT NULL UNIQUE,
    return_to      text,                                  -- 로그인 뒤 돌아갈 주소(알림 상세 등)
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,                  -- 15분
    used_at        timestamptz,
    invalidated_at timestamptz                            -- 같은 이메일로 새 링크를 보내면 찍음
);
CREATE INDEX login_tokens_email_open ON login_tokens (email) WHERE used_at IS NULL AND invalidated_at IS NULL;

-- 워크스페이스와 프로젝트 ---------------------------------------------------

CREATE TABLE workspaces (
    id          bigserial PRIMARY KEY,
    name        text        NOT NULL,
    plan        text        NOT NULL DEFAULT 'free',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
    user_id      bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    workspace_id bigint NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    role         text   NOT NULL DEFAULT 'owner' CHECK (role IN ('owner')),
    PRIMARY KEY (user_id, workspace_id)
);

CREATE TABLE projects (
    id              bigserial PRIMARY KEY,
    workspace_id    bigint      NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    alias           text        NOT NULL,                 -- 저장소 이름 대신 사용자가 정한 별칭
    created_by      bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_upload_at  timestamptz,
    last_list_hash  bytea,                                -- 직전 목록과 같으면 대조를 건너뜀
    first_checked_at timestamptz,                         -- 첫 대조를 마친 시각(첫 대조 결과 메일 기준)
    UNIQUE (workspace_id, alias)
);

CREATE TABLE upload_tokens (
    id               bigserial PRIMARY KEY,
    project_id       bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    token_hash       bytea       NOT NULL UNIQUE,
    last4            text        NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz,                          -- 비어 있으면 무기한
    revoked_at       timestamptz,                          -- 재발급·폐기 시 같은 트랜잭션에서 찍음
    last_used_at     timestamptz,
    last_used_source text,                                 -- gitlab-ci, github-actions, other
    last_rejected_at timestamptz,
    rejected_count   integer     NOT NULL DEFAULT 0
);
-- 프로젝트마다 열린 토큰은 하나뿐
CREATE UNIQUE INDEX upload_tokens_one_open ON upload_tokens (project_id) WHERE revoked_at IS NULL;

CREATE TABLE uploads (
    id            bigserial PRIMARY KEY,
    project_id    bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    token_id      bigint      REFERENCES upload_tokens (id) ON DELETE SET NULL,
    received_at   timestamptz NOT NULL DEFAULT now(),
    package_count integer     NOT NULL,
    source        text,
    skipped       boolean     NOT NULL DEFAULT false      -- 직전과 같은 목록이라 대조를 건너뜀
);
CREATE INDEX uploads_project_time ON uploads (project_id, received_at DESC);

-- 패키지 ----------------------------------------------------------------------

CREATE TABLE packages (
    id        bigserial PRIMARY KEY,
    ecosystem text NOT NULL CHECK (ecosystem IN ('PyPI', 'npm', 'Go', 'Maven')),
    name      text NOT NULL,                              -- 생태계 규칙으로 정리한 이름
    version   text NOT NULL,
    UNIQUE (ecosystem, name, version)
);
CREATE INDEX packages_eco_name ON packages (ecosystem, name);

CREATE TABLE project_packages (
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    package_id bigint NOT NULL REFERENCES packages (id),
    PRIMARY KEY (project_id, package_id)
);
CREATE INDEX project_packages_package ON project_packages (package_id);

-- 취약점 ----------------------------------------------------------------------

CREATE TABLE vulnerabilities (
    id           text        PRIMARY KEY,                 -- OSV ID (GHSA-..., PYSEC-..., MAL-...)
    aliases      text[]      NOT NULL DEFAULT '{}',       -- CVE 등. KEV와 잇는 데 씀
    summary      text,
    severity     text        NOT NULL DEFAULT 'unknown'
                 CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    malicious    boolean     NOT NULL DEFAULT false,      -- MAL- 항목, 긴급으로 알림
    kev          boolean     NOT NULL DEFAULT false,
    kev_added_on date,
    published    timestamptz,
    modified     timestamptz NOT NULL,
    withdrawn    timestamptz                               -- 철회되면 걸린 것을 조용히 닫음
);
CREATE INDEX vulnerabilities_aliases ON vulnerabilities USING gin (aliases);

CREATE TABLE vulnerability_affected (
    id             bigserial PRIMARY KEY,
    vuln_id        text   NOT NULL REFERENCES vulnerabilities (id) ON DELETE CASCADE,
    ecosystem      text   NOT NULL,
    name           text   NOT NULL,                        -- 생태계 규칙으로 정리한 이름
    ranges         jsonb  NOT NULL DEFAULT '[]',           -- OSV ranges 그대로
    versions       text[] NOT NULL DEFAULT '{}',
    fixed_versions text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX vulnerability_affected_pkg ON vulnerability_affected (ecosystem, name);
CREATE INDEX vulnerability_affected_vuln ON vulnerability_affected (vuln_id);

CREATE TABLE project_vulns (
    id               bigserial PRIMARY KEY,
    project_id       bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    vuln_id          text        NOT NULL REFERENCES vulnerabilities (id) ON DELETE CASCADE,
    package_id       bigint      NOT NULL REFERENCES packages (id),
    status           text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'held', 'resolved')),
    found_by         text        NOT NULL CHECK (found_by IN ('first', 'new')), -- 첫 대조에서 찾았는지
    first_seen_at    timestamptz NOT NULL DEFAULT now(),
    resolved_at      timestamptz,
    hold_reason      text,
    hold_until       timestamptz,                          -- 30일 또는 90일
    held_by          bigint      REFERENCES users (id) ON DELETE SET NULL,
    fix_available    boolean     NOT NULL DEFAULT false,
    fix_notified_at  timestamptz,                          -- '고친 버전 나옴' 보낸 시각
    last_reminded_at timestamptz,
    next_remind_at   timestamptz,                          -- 긴급·KEV만 채움
    UNIQUE (project_id, vuln_id, package_id)
);
CREATE INDEX project_vulns_project_status ON project_vulns (project_id, status);
CREATE INDEX project_vulns_remind ON project_vulns (next_remind_at) WHERE status = 'open';

-- 참여 인원·채널 ------------------------------------------------------------

CREATE TABLE channels (
    id               bigserial PRIMARY KEY,
    workspace_id     bigint      NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    kind             text        NOT NULL CHECK (kind IN ('email', 'slack', 'discord')),
    email            text,                                 -- 참여 인원(이메일), 소문자
    webhook_url_enc  bytea,                                -- 채널(웹훅), 암호화해 저장
    display          text,                                 -- 화면 표시용(#settlement-alerts 등)
    lang             text        NOT NULL DEFAULT 'ko' CHECK (lang IN ('ko', 'en')),
    timezone         text        NOT NULL DEFAULT 'Asia/Seoul',
    verified_at      timestamptz,
    unsubscribed_at  timestamptz,
    unsub_token_hash bytea       UNIQUE,
    created_by       bigint      REFERENCES users (id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'email' AND email IS NOT NULL) OR (kind <> 'email' AND webhook_url_enc IS NOT NULL))
);
CREATE UNIQUE INDEX channels_workspace_email ON channels (workspace_id, email) WHERE kind = 'email';

CREATE TABLE channel_verifications (
    id             bigserial PRIMARY KEY,
    channel_id     bigint      NOT NULL REFERENCES channels (id) ON DELETE CASCADE,
    token_hash     bytea       NOT NULL UNIQUE,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,                   -- 7일
    used_at        timestamptz,
    invalidated_at timestamptz
);

CREATE TABLE project_channels (
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    channel_id bigint NOT NULL REFERENCES channels (id) ON DELETE CASCADE,
    level      text   NOT NULL DEFAULT 'all' CHECK (level IN ('all')),
    PRIMARY KEY (project_id, channel_id)
);

CREATE TABLE blocked_emails (
    email_hash bytea       PRIMARY KEY,
    reason     text        NOT NULL CHECK (reason IN ('blocked', 'reported')),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE abuse_reports (
    id                 bigserial PRIMARY KEY,
    channel_id         bigint      REFERENCES channels (id) ON DELETE SET NULL,
    registrant_user_id bigint      REFERENCES users (id) ON DELETE CASCADE,
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX abuse_reports_registrant ON abuse_reports (registrant_user_id);

-- 지원 종료 -------------------------------------------------------------------

CREATE TABLE eol_products (
    product    text        PRIMARY KEY,                    -- endoflife.date 제품 이름
    label      text        NOT NULL,
    purls      text[]      NOT NULL DEFAULT '{}',          -- 패키지와 잇는 데 씀
    fetched_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE eol_cycles (
    product        text NOT NULL REFERENCES eol_products (product) ON DELETE CASCADE,
    cycle          text NOT NULL,                          -- 예: 4.0
    eol_date       date,
    extended_until date,                                   -- 유료 연장 지원
    latest         text,
    PRIMARY KEY (product, cycle)
);

CREATE TABLE eol_notices (
    id         bigserial PRIMARY KEY,
    project_id bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    product    text        NOT NULL,
    cycle      text        NOT NULL,
    stage      text        NOT NULL CHECK (stage IN ('d90', 'd30', 'd0')),
    sent_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, product, cycle, stage)
);

-- 알림 ------------------------------------------------------------------------

CREATE TABLE alerts (
    id         bigserial PRIMARY KEY,
    project_id bigint      NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind       text        NOT NULL CHECK (kind IN ('first', 'new', 'remind', 'fixed', 'eol')),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE alert_items (
    alert_id        bigint NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    project_vuln_id bigint REFERENCES project_vulns (id) ON DELETE CASCADE,
    eol_notice_id   bigint REFERENCES eol_notices (id) ON DELETE CASCADE,
    CHECK ((project_vuln_id IS NULL) <> (eol_notice_id IS NULL))
);
CREATE INDEX alert_items_alert ON alert_items (alert_id);

CREATE TABLE alert_links (
    id         bigserial PRIMARY KEY,
    alert_id   bigint      NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    channel_id bigint      NOT NULL REFERENCES channels (id) ON DELETE CASCADE,
    token_hash bytea       NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,                       -- 보낸 뒤 30일
    revoked_at timestamptz                                 -- 참여 인원에서 빠지면 찍음
);

CREATE TABLE outbox (
    id          bigserial PRIMARY KEY,
    channel_id  bigint      NOT NULL REFERENCES channels (id) ON DELETE CASCADE,
    kind        text        NOT NULL,                      -- first, new, remind, fixed, eol, verify, login, owner, expire
    payload     jsonb       NOT NULL,
    send_after  timestamptz NOT NULL DEFAULT now(),        -- 하루 한도를 넘으면 다음 날로 미룸
    sent_at     timestamptz,
    attempts    integer     NOT NULL DEFAULT 0,
    last_error  text,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX outbox_pending ON outbox (send_after) WHERE sent_at IS NULL;

-- 수신 상태 감시 --------------------------------------------------------------

CREATE TABLE sync_state (
    source          text PRIMARY KEY,                      -- osv:npm, osv:PyPI, kev, eol ...
    cursor          text,                                  -- OSV는 마지막으로 처리한 수정 시각
    last_success_at timestamptz,
    last_error      text
);

-- +goose Down
DROP TABLE sync_state;
DROP TABLE outbox;
DROP TABLE alert_links;
DROP TABLE alert_items;
DROP TABLE alerts;
DROP TABLE eol_notices;
DROP TABLE eol_cycles;
DROP TABLE eol_products;
DROP TABLE abuse_reports;
DROP TABLE blocked_emails;
DROP TABLE project_channels;
DROP TABLE channel_verifications;
DROP TABLE channels;
DROP TABLE project_vulns;
DROP TABLE vulnerability_affected;
DROP TABLE vulnerabilities;
DROP TABLE project_packages;
DROP TABLE packages;
DROP TABLE uploads;
DROP TABLE upload_tokens;
DROP TABLE projects;
DROP TABLE memberships;
DROP TABLE workspaces;
DROP TABLE login_tokens;
DROP TABLE sessions;
DROP TABLE users;
