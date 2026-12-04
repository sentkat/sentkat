// Package upload 는 CI 의 업로드 도구가 보내는 라이브러리 목록을 받는다.
//
// 규칙(설계 문서 "업로드 JSON"과 "결정 사항"):
//   - 토큰은 해시로 찾는다. 없는·만료된·폐기된 토큰은 401 과 이유를 돌려준다.
//   - 패키지 20,000개, 본문 4MB, 프로젝트당 시간당 20회.
//   - 허용한 필드(생태계·이름·버전) 외에는 저장하지 않는다.
//   - 직전과 같은 목록이면 저장·대조를 건너뛴다.
package upload

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/sentkat/sentkat/internal/db"
	"github.com/sentkat/sentkat/internal/history"
	"github.com/sentkat/sentkat/internal/osv"
	"github.com/sentkat/sentkat/internal/token"
)

const (
	MaxPackages     = 20000
	MaxBodyBytes    = 4 << 20  // 보낸 그대로의 크기
	MaxPlainBytes   = 32 << 20 // gzip 을 푼 뒤 크기(압축 폭탄 방지)
	MaxPerHour      = 20
	MaxFieldLen     = 512
	KeepUploadsRows = 30
)

type Handler struct {
	DB      *sql.DB
	BaseURL string
	Now     func() time.Time
}

func (h *Handler) Register(r gin.IRouter) {
	r.POST("/api/v1/uploads", h.handle)
}

type request struct {
	Format   int    `json:"format"`
	Tool     string `json:"tool"`
	Source   string `json:"source"`
	Packages []struct {
		Eco     string `json:"eco"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"packages"`
}

type pkg struct{ eco, name, version string }

type apiError struct {
	Status    int    `json:"-"`
	Code      string `json:"error"`
	Message   string `json:"message"`
	ManageURL string `json:"manage_url,omitempty"`
	Field     string `json:"field,omitempty"`
}

func (e *apiError) Error() string { return e.Code }

func fail(c *gin.Context, e *apiError) {
	if e.Status == http.StatusTooManyRequests {
		c.Header("Retry-After", "600")
	}
	c.AbortWithStatusJSON(e.Status, e)
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handler) handle(c *gin.Context) {
	ctx := c.Request.Context()

	// 1. 토큰 확인 (본문을 읽기 전에)
	raw, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	if !ok || strings.TrimSpace(raw) == "" {
		fail(c, &apiError{Status: 401, Code: "token_invalid", Message: "Authorization: Bearer <토큰> 헤더가 없습니다", ManageURL: h.BaseURL})
		return
	}
	tok, err := h.lookupToken(ctx, strings.TrimSpace(raw))
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) {
			fail(c, ae)
			return
		}
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}

	// 2. 횟수 제한
	if n, err := h.recentUploads(ctx, tok.projectID); err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	} else if n >= MaxPerHour {
		fail(c, &apiError{Status: 429, Code: "too_many_uploads", Message: fmt.Sprintf("프로젝트당 한 시간에 %d번까지 올릴 수 있습니다", MaxPerHour)})
		return
	}

	// 3. 본문 읽기와 검사
	pkgs, source, aerr := readBody(c.Request)
	if aerr != nil {
		fail(c, aerr)
		return
	}

	// 4. 저장
	skipped, err := h.store(ctx, tok, pkgs, source)
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"packages":    len(pkgs),
		"skipped":     skipped, // 직전과 같은 목록
		"project_url": fmt.Sprintf("%s/ko/projects/%d", h.BaseURL, tok.projectID),
	})
}

type tokenRow struct {
	id, projectID int64
}

func (h *Handler) lookupToken(ctx context.Context, raw string) (tokenRow, error) {
	var (
		t       tokenRow
		expires sql.NullTime
		revoked sql.NullTime
	)
	err := h.DB.QueryRowContext(ctx,
		`SELECT id, project_id, expires_at, revoked_at FROM upload_tokens WHERE token_hash = $1`,
		token.Hash(raw)).Scan(&t.id, &t.projectID, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return t, &apiError{Status: 401, Code: "token_invalid", Message: "토큰을 찾을 수 없습니다. 프로젝트 화면에서 토큰을 확인하세요", ManageURL: h.BaseURL}
	}
	if err != nil {
		return t, err
	}
	manage := fmt.Sprintf("%s/ko/projects/%d", h.BaseURL, t.projectID)
	reason := ""
	switch {
	case revoked.Valid:
		reason = "token_revoked"
	case expires.Valid && !h.now().Before(expires.Time):
		reason = "token_expired"
	}
	if reason != "" {
		if _, err := h.DB.ExecContext(ctx,
			`UPDATE upload_tokens SET last_rejected_at = $2, rejected_count = rejected_count + 1 WHERE id = $1`,
			t.id, h.now()); err != nil {
			return t, err
		}
		msg := map[string]string{
			"token_revoked": "폐기된 토큰입니다. 새 토큰을 발급해 CI 시크릿을 바꾸세요",
			"token_expired": "만료된 토큰입니다. 새 토큰을 발급해 CI 시크릿을 바꾸세요",
		}[reason]
		return t, &apiError{Status: 401, Code: reason, Message: msg, ManageURL: manage}
	}
	return t, nil
}

func (h *Handler) recentUploads(ctx context.Context, projectID int64) (int, error) {
	var n int
	err := h.DB.QueryRowContext(ctx,
		`SELECT count(*) FROM uploads WHERE project_id = $1 AND received_at > $2`,
		projectID, h.now().Add(-time.Hour)).Scan(&n)
	return n, err
}

func readBody(r *http.Request) ([]pkg, string, *apiError) {
	tooBig := &apiError{Status: 413, Code: "too_large", Message: fmt.Sprintf("본문은 %dMB, 패키지는 %d개까지입니다", MaxBodyBytes>>20, MaxPackages)}
	var body io.Reader = http.MaxBytesReader(nil, r.Body, MaxBodyBytes)
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return nil, "", &apiError{Status: 400, Code: "bad_request", Message: "gzip 본문을 풀 수 없습니다"}
		}
		defer zr.Close()
		body = io.LimitReader(zr, MaxPlainBytes+1)
	}
	data, err := io.ReadAll(body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, "", tooBig
		}
		return nil, "", &apiError{Status: 400, Code: "bad_request", Message: "본문을 읽을 수 없습니다"}
	}
	if len(data) > MaxPlainBytes {
		return nil, "", tooBig
	}

	var req request
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, "", &apiError{Status: 400, Code: "bad_request", Message: "JSON 형식이 아닙니다"}
	}
	if req.Format != 1 {
		return nil, "", &apiError{Status: 400, Code: "bad_request", Field: "format", Message: "format 은 1 이어야 합니다. 업로드 도구를 최신 버전으로 바꾸세요"}
	}
	if len(req.Packages) > MaxPackages {
		return nil, "", tooBig
	}
	// 빈 목록은 거절한다. CI 설정 실수로 빈 목록이 오면 저장된 목록이 통째로 비고 취약점이 모두 '해결됨'이 되기 때문.
	if len(req.Packages) == 0 {
		return nil, "", &apiError{Status: 400, Code: "empty_list", Field: "packages",
			Message: "라이브러리 목록이 비어 있습니다. 저장된 목록은 그대로 둡니다. 목록을 만드는 단계(Syft 등)가 프로젝트 폴더를 읽는지 확인하세요"}
	}

	seen := make(map[pkg]bool, len(req.Packages))
	out := make([]pkg, 0, len(req.Packages))
	for i, p := range req.Packages {
		field := fmt.Sprintf("packages[%d]", i)
		if !osv.Supported(p.Eco) {
			return nil, "", &apiError{Status: 400, Code: "bad_request", Field: field + ".eco", Message: "지원하는 생태계는 PyPI, npm, Go, Maven 입니다"}
		}
		name := osv.NormalizeName(p.Eco, p.Name)
		ver := osv.NormalizeVersion(p.Eco, p.Version)
		if name == "" || ver == "" || len(name) > MaxFieldLen || len(ver) > MaxFieldLen {
			return nil, "", &apiError{Status: 400, Code: "bad_request", Field: field, Message: "이름과 버전은 비어 있을 수 없고 " + strconv.Itoa(MaxFieldLen) + "자를 넘을 수 없습니다"}
		}
		k := pkg{p.Eco, name, ver}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.eco != b.eco {
			return a.eco < b.eco
		}
		if a.name != b.name {
			return a.name < b.name
		}
		return a.version < b.version
	})

	source := req.Source
	switch source {
	case "gitlab-ci", "github-actions":
	default:
		source = "other"
	}
	return out, source, nil
}

// listPackages 는 지금 저장된 목록.
func listPackages(ctx context.Context, tx *sql.Tx, projectID int64) ([]history.Pkg, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT p.ecosystem, p.name, p.version FROM project_packages pp JOIN packages p ON p.id = pp.package_id
		WHERE pp.project_id = $1`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []history.Pkg
	for rows.Next() {
		var p history.Pkg
		if err := rows.Scan(&p.Eco, &p.Name, &p.Ver); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func listHash(pkgs []pkg) []byte {
	h := sha256.New()
	for _, p := range pkgs {
		fmt.Fprintf(h, "%s\x00%s\x00%s\n", p.eco, p.name, p.version)
	}
	return h.Sum(nil)
}

func (h *Handler) store(ctx context.Context, t tokenRow, pkgs []pkg, source string) (skipped bool, err error) {
	now := h.now()
	hash := listHash(pkgs)

	tx, err := h.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	// 사용자·프로젝트 삭제가 아무도 안 쓰는 패키지 행을 지우는 동안에는 기다린다.
	if err := db.LockPackagesShared(ctx, tx); err != nil {
		return false, err
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE upload_tokens SET last_used_at = $2, last_used_source = $3 WHERE id = $1`,
		t.id, now, source); err != nil {
		return false, err
	}

	var last []byte
	// 같은 프로젝트에 업로드가 동시에 와도 차례로 처리되게 프로젝트 행을 잠근다.
	if err := tx.QueryRowContext(ctx,
		`SELECT last_list_hash FROM projects WHERE id = $1 FOR UPDATE`, t.projectID).Scan(&last); err != nil {
		return false, err
	}
	skipped = last != nil && string(last) == string(hash)

	if !skipped {
		ecos := make([]string, len(pkgs))
		names := make([]string, len(pkgs))
		vers := make([]string, len(pkgs))
		for i, p := range pkgs {
			ecos[i], names[i], vers[i] = p.eco, p.name, p.version
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO packages (ecosystem, name, version)
			SELECT * FROM unnest($1::text[], $2::text[], $3::text[])
			ON CONFLICT (ecosystem, name, version) DO NOTHING`, ecos, names, vers); err != nil {
			return false, fmt.Errorf("packages: %w", err)
		}
		// 프로젝트 기록: 이전 목록과 비교해 추가·삭제·버전 변경을 남긴다(처음이면 개수만).
		old, err := listPackages(ctx, tx, t.projectID)
		if err != nil {
			return false, err
		}
		var uploaded bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM uploads WHERE project_id = $1)`, t.projectID).Scan(&uploaded); err != nil {
			return false, err
		}
		cur := make([]history.Pkg, len(pkgs))
		for i, p := range pkgs {
			cur[i] = history.Pkg{Eco: p.eco, Name: p.name, Ver: p.version}
		}
		if d, ok := history.NewUpload(old, cur, source, !uploaded); ok {
			if err := history.Record(ctx, tx, t.projectID, now, history.Upload, d); err != nil {
				return false, err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM project_packages WHERE project_id = $1`, t.projectID); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO project_packages (project_id, package_id)
			SELECT $1, p.id
			FROM unnest($2::text[], $3::text[], $4::text[]) AS u(eco, name, version)
			JOIN packages p ON p.ecosystem = u.eco AND p.name = u.name AND p.version = u.version`,
			t.projectID, ecos, names, vers); err != nil {
			return false, fmt.Errorf("project_packages: %w", err)
		}
		// 대조는 needs_scan 표시를 보고 대조 작업이 뒤에서 한다(첫 대조인지는 그쪽에서 판단).
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE projects SET last_upload_at = $2, last_list_hash = $3, needs_scan = needs_scan OR $4 WHERE id = $1`,
		t.projectID, now, hash, !skipped); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO uploads (project_id, token_id, received_at, package_count, source, skipped) VALUES ($1, $2, $3, $4, $5, $6)`,
		t.projectID, t.id, now, len(pkgs), source, skipped); err != nil {
		return false, err
	}
	// 업로드 기록은 프로젝트마다 최근 30건만 둔다.
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM uploads WHERE project_id = $1 AND id NOT IN (
			SELECT id FROM uploads WHERE project_id = $1 ORDER BY received_at DESC, id DESC LIMIT $2)`,
		t.projectID, KeepUploadsRows); err != nil {
		return false, err
	}
	return skipped, tx.Commit()
}
