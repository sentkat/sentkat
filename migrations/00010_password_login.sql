-- 직접 설치해 쓰는 판: 메일 링크 대신 아이디·비밀번호로 로그인한다.
--   - 처음 접속한 사람이 관리자 계정을 만들고, 그다음 계정은 관리자가 만든다.
--   - 계정 이메일은 선택. 넣으면 그 주소가 자기 프로젝트의 기본 알림 주소가 된다.
--   - 비밀번호는 bcrypt 해시만 저장한다. 10번 연달아 틀리면 15분 동안 잠근다.

-- +goose Up
ALTER TABLE users ALTER COLUMN email DROP NOT NULL;
ALTER TABLE users
    ADD COLUMN username             text,
    ADD COLUMN password_hash        text,
    ADD COLUMN is_admin             boolean     NOT NULL DEFAULT false,
    ADD COLUMN must_change_password boolean     NOT NULL DEFAULT false, -- 관리자가 정해 준 임시 비밀번호
    ADD COLUMN failed_logins        integer     NOT NULL DEFAULT 0,
    ADD COLUMN locked_until         timestamptz;
UPDATE users SET username = split_part(email, '@', 1) || '-' || id WHERE username IS NULL;
ALTER TABLE users ALTER COLUMN username SET NOT NULL;
CREATE UNIQUE INDEX users_username ON users (lower(username));

-- 메일 링크 로그인과 로그인 위치는 쓰지 않는다.
DROP TABLE login_tokens;
ALTER TABLE sessions DROP COLUMN location;

-- +goose Down
ALTER TABLE sessions ADD COLUMN location text;
CREATE TABLE login_tokens (
    id             bigserial PRIMARY KEY,
    email          text        NOT NULL,
    token_hash     bytea       NOT NULL UNIQUE,
    return_to      text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    invalidated_at timestamptz,
    lang           text        NOT NULL DEFAULT 'ko' CHECK (lang IN ('ko', 'en'))
);
CREATE INDEX login_tokens_email_open ON login_tokens (email) WHERE used_at IS NULL AND invalidated_at IS NULL;
DROP INDEX users_username;
ALTER TABLE users DROP COLUMN username, DROP COLUMN password_hash, DROP COLUMN is_admin,
    DROP COLUMN must_change_password, DROP COLUMN failed_logins, DROP COLUMN locked_until;
DELETE FROM users WHERE email IS NULL;
ALTER TABLE users ALTER COLUMN email SET NOT NULL;
