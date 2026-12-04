-- 로그인 링크를 요청한 화면의 언어. 링크를 다른 브라우저(메일 앱 등)에서 열어도 그 언어로 가입·로그인한다.

-- +goose Up
ALTER TABLE login_tokens ADD COLUMN lang text NOT NULL DEFAULT 'ko' CHECK (lang IN ('ko', 'en'));

-- +goose Down
ALTER TABLE login_tokens DROP COLUMN lang;
