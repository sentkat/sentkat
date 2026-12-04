// Package uploader 는 CI 안에서 라이브러리 목록을 만들어 서버로 보낸다.
//
//   - 목록은 Syft 로 만들거나(--sbom 이 없을 때), 이미 만든 SBOM 파일(Syft·CycloneDX·SPDX JSON)을 읽는다.
//   - 보내는 것은 생태계·이름·버전 세 가지뿐이다. 파일 경로, 저장소 주소, 작성자 정보는 버린다.
//   - 사내 패키지는 이름 접두어로 빼고 보낸다(--exclude).
//   - 업로드가 실패해도 기본으로는 빌드를 멈추지 않는다(종료 코드 0). --strict 면 1.
package uploader

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// Package 는 서버로 보내는 한 줄.
type Package struct {
	Eco     string `json:"eco"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// FromPURL 은 purl 을 우리 형식으로 바꾼다. 지원하지 않는 종류면 ok=false.
// 예: pkg:npm/%40babel/core@7.0.0, pkg:maven/org.yaml/snakeyaml@1.33, pkg:golang/golang.org/x/net@v0.17.0, pkg:pypi/django@4.2.7
func FromPURL(purl string) (Package, bool) {
	s, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return Package{}, false
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 { // qualifiers, subpath 는 버린다
		s = s[:i]
	}
	typ, rest, ok := strings.Cut(s, "/")
	if !ok {
		return Package{}, false
	}
	at := strings.LastIndex(rest, "@")
	if at <= 0 {
		return Package{}, false
	}
	path, ver := rest[:at], rest[at+1:]
	ver, err := url.PathUnescape(ver)
	if err != nil {
		return Package{}, false
	}
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if parts[i], err = url.PathUnescape(p); err != nil {
			return Package{}, false
		}
	}
	var p Package
	switch strings.ToLower(typ) {
	case "npm":
		p = Package{"npm", strings.Join(parts, "/"), ver}
	case "pypi":
		p = Package{"PyPI", strings.Join(parts, "/"), ver}
	case "golang":
		p = Package{"Go", strings.Join(parts, "/"), ver}
	case "maven":
		if len(parts) != 2 {
			return Package{}, false
		}
		p = Package{"Maven", parts[0] + ":" + parts[1], ver}
	default:
		return Package{}, false
	}
	if !usableVersion(p.Version) {
		return Package{}, false
	}
	return p, true
}

// usableVersion 은 대조할 수 없는 버전을 걸러낸다(Go 의 (devel), 풀리지 않은 Maven 속성 등).
func usableVersion(v string) bool {
	v = strings.TrimSpace(v)
	return v != "" && v != "(devel)" && !strings.EqualFold(v, "unknown") && !strings.Contains(v, "${")
}

// PURLsFromJSON 은 SBOM JSON 어디에 있든 purl 을 모은다.
// Syft JSON 과 CycloneDX 는 "purl" 필드, SPDX 는 externalRefs[].referenceLocator 에 있다.
func PURLsFromJSON(r io.Reader) ([]string, error) {
	var v any
	dec := json.NewDecoder(r)
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("SBOM JSON 을 읽을 수 없음: %w", err)
	}
	var out []string
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				if s, ok := val.(string); ok && (k == "purl" || k == "referenceLocator") && strings.HasPrefix(s, "pkg:") {
					out = append(out, s)
					continue
				}
				walk(val)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return out, nil
}

// Summary 는 CI 로그에 남기는 숫자.
type Summary struct {
	Sent        int
	ByEco       map[string]int
	Excluded    int
	Unsupported int
}

// Reduce 는 purl 목록을 보낼 패키지로 줄인다(중복 제거, 사내 패키지 제외, 정렬).
func Reduce(purls []string, exclude []string) ([]Package, Summary) {
	sum := Summary{ByEco: map[string]int{}}
	seen := map[Package]bool{}
	var out []Package
	for _, u := range purls {
		p, ok := FromPURL(u)
		if !ok {
			sum.Unsupported++
			continue
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		if excluded(p.Name, exclude) {
			sum.Excluded++
			continue
		}
		out = append(out, p)
		sum.ByEco[p.Eco]++
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Eco != out[j].Eco {
			return out[i].Eco < out[j].Eco
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	sum.Sent = len(out)
	return out, sum
}

func excluded(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if p = strings.TrimSpace(p); p != "" && strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// RunSyft 는 Syft 로 디렉터리를 훑어 purl 을 모은다. 네트워크로 무언가를 보내지 않게 업데이트 확인을 끈다.
func RunSyft(ctx context.Context, syft, dir string) ([]string, error) {
	cmd := exec.CommandContext(ctx, syft, "scan", "dir:"+dir, "-o", "syft-json", "-q")
	cmd.Env = append(os.Environ(), "SYFT_CHECK_FOR_APP_UPDATE=false")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("syft 실행 실패: %v: %s", err, strings.TrimSpace(errb.String()))
	}
	return PURLsFromJSON(&out)
}

// Source 는 CI 종류를 환경 변수로 알아낸다.
func Source() string {
	switch {
	case os.Getenv("GITLAB_CI") != "":
		return "gitlab-ci"
	case os.Getenv("GITHUB_ACTIONS") != "":
		return "github-actions"
	}
	return "other"
}

// Body 는 업로드 JSON(format 1).
func Body(pkgs []Package, tool, source string) ([]byte, error) {
	if pkgs == nil {
		pkgs = []Package{}
	}
	return json.Marshal(map[string]any{"format": 1, "tool": tool, "source": source, "packages": pkgs})
}

// Result 는 서버 응답.
type Result struct {
	Status     int
	Packages   int    `json:"packages"`
	Skipped    bool   `json:"skipped"`
	ProjectURL string `json:"project_url"`
	Error      string `json:"error"`
	Message    string `json:"message"`
	ManageURL  string `json:"manage_url"`
	Field      string `json:"field"`
}

// Send 는 gzip 으로 압축해 보낸다. 네트워크 오류나 서버 오류(5xx)는 두 번 더 시도한다.
func Send(ctx context.Context, server, token string, body []byte) (Result, error) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write(body)
	w.Close()
	endpoint := strings.TrimRight(server, "/") + "/api/v1/uploads"
	client := &http.Client{Timeout: 60 * time.Second}
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return Result{}, ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * 2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(gz.Bytes()))
		if err != nil {
			return Result{}, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		req.Header.Set("User-Agent", "sentkat-uploader")
		resp, err := client.Do(req)
		if err != nil {
			last = err
			continue
		}
		var r Result
		json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r)
		resp.Body.Close()
		r.Status = resp.StatusCode
		if resp.StatusCode >= 500 {
			last = fmt.Errorf("서버 오류 HTTP %d", resp.StatusCode)
			continue
		}
		return r, nil
	}
	return Result{}, last
}
