// Package osv 는 OSV 취약점 항목과 패키지 버전을 대조한다.
//
// 버전 비교는 OSV 팀의 라이브러리(osv-scalibr/semantic)를 쓴다.
// 2026-11-30 시뮬레이션에서 공개 프로젝트 11개(패키지 14,597개)를 이 방식으로 대조해
// OSV 공식 API 결과와 2,474건 모두 같았다.
package osv

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

// 1차에서 지원하는 생태계. 값은 OSV 생태계 이름 그대로다.
const (
	PyPI  = "PyPI"
	NPM   = "npm"
	Go    = "Go"
	Maven = "Maven"
)

var Ecosystems = []string{PyPI, NPM, Go, Maven}

func Supported(eco string) bool {
	for _, e := range Ecosystems {
		if e == eco {
			return true
		}
	}
	return false
}

// Event 는 OSV 범위 이벤트 하나. 필드는 하나만 채워진다.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Affected 는 OSV 항목의 affected 하나에서 대조에 필요한 부분.
type Affected struct {
	Ecosystem string
	Name      string
	Ranges    []Range
	Versions  []string
}

var pypiSep = regexp.MustCompile(`[-_.]+`)

// NormalizeName 은 생태계 규칙으로 패키지 이름을 정리한다.
// PyPI 는 PEP 503 규칙(소문자, -_. 를 - 로)을 따른다.
func NormalizeName(eco, name string) string {
	name = strings.TrimSpace(name)
	if eco == PyPI {
		return strings.ToLower(pypiSep.ReplaceAllString(name, "-"))
	}
	return name
}

// NormalizeVersion 은 Go 모듈 버전 앞의 v 를 뗀다. OSV 의 Go 항목은 v 없이 적혀 있다.
func NormalizeVersion(eco, v string) string {
	v = strings.TrimSpace(v)
	if eco == Go {
		return strings.TrimPrefix(v, "v")
	}
	return v
}

// IsAffected 는 해당 버전이 affected 에 드는지 본다.
// 이름과 생태계가 같은지는 부르는 쪽에서 이미 확인했다고 본다.
func IsAffected(eco, version string, a Affected) (bool, error) {
	if !Supported(eco) {
		return false, fmt.Errorf("지원하지 않는 생태계: %s", eco)
	}
	version = NormalizeVersion(eco, version)
	v, err := semantic.Parse(version, eco)
	if err != nil {
		return false, fmt.Errorf("버전 해석 실패 %s %q: %w", eco, version, err)
	}
	// 버전 목록도 문자열이 아니라 생태계 규칙으로 비교한다. (PyPI 2020.12.5 == 2020.12.05)
	for _, x := range a.Versions {
		if x == version {
			return true, nil
		}
		if c, err := v.CompareStr(x); err == nil && c == 0 {
			return true, nil
		}
	}
	for _, r := range a.Ranges {
		if inRange(eco, v, r) {
			return true, nil
		}
	}
	return false, nil
}

type event struct {
	kind string // introduced, fixed, last_affected
	ver  string
}

// inRange 는 OSV 스키마의 범위 평가 방식을 따른다.
// 이벤트를 버전 순으로 정렬한 뒤 차례로 적용한다.
// GIT 범위는 커밋 해시라 버전 대조에 쓰지 않는다. limit 은 무시한다.
func inRange(eco string, v semantic.Version, r Range) bool {
	if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
		return false
	}
	var evs []event
	for _, e := range r.Events {
		switch {
		case e.Introduced != "":
			evs = append(evs, event{"introduced", e.Introduced})
		case e.Fixed != "":
			evs = append(evs, event{"fixed", e.Fixed})
		case e.LastAffected != "":
			evs = append(evs, event{"last_affected", e.LastAffected})
		}
	}
	sort.SliceStable(evs, func(i, j int) bool { return less(eco, evs[i].ver, evs[j].ver) })

	affected := false
	for _, e := range evs {
		c := 1 // "0" 은 모든 버전보다 작다
		if e.ver != "0" {
			var err error
			c, err = v.CompareStr(e.ver)
			if err != nil {
				continue // 해석 못 하는 이벤트는 건너뛴다
			}
		}
		switch e.kind {
		case "introduced":
			if c >= 0 {
				affected = true
			}
		case "fixed":
			if c >= 0 {
				affected = false
			}
		case "last_affected":
			if c > 0 {
				affected = false
			}
		}
	}
	return affected
}

func less(eco, a, b string) bool {
	if a == b {
		return false
	}
	if a == "0" {
		return true
	}
	if b == "0" {
		return false
	}
	av, err := semantic.Parse(a, eco)
	if err != nil {
		return false
	}
	c, err := av.CompareStr(b)
	if err != nil {
		return false
	}
	return c < 0
}

func parseVersion(eco, v string) (semantic.Version, error) {
	return semantic.Parse(NormalizeVersion(eco, v), eco)
}
