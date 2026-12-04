-- 취약점 설명(details)과 참고 링크. 전체를 저장하지 않고, 누가 라이브러리 상세 화면을 처음 열 때 OSV 에서 받아 둔다.
-- modified 가 vulnerabilities.modified 와 다르면(원문이 바뀌면) 다시 받는다.

-- +goose Up
CREATE TABLE vuln_details (
    vuln_id    text        PRIMARY KEY REFERENCES vulnerabilities (id) ON DELETE CASCADE,
    details    text        NOT NULL DEFAULT '',
    refs       jsonb       NOT NULL DEFAULT '[]',   -- [{"type":"ADVISORY","url":"..."}]
    modified   timestamptz NOT NULL,
    fetched_at timestamptz NOT NULL
);

-- +goose Down
DROP TABLE vuln_details;
