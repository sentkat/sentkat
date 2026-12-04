package osv

import (
	"encoding/json"
	"strings"
	"time"
)

// Record 는 우리 DB 에 남길 만큼만 정리한 OSV 항목.
// 설명문(details)과 참고 링크는 저장하지 않는다.
type Record struct {
	ID        string
	Aliases   []string
	Summary   string
	Severity  string // critical, high, medium, low, unknown
	Malicious bool   // MAL- 항목
	Published *time.Time
	Modified  time.Time
	Withdrawn *time.Time
	Affected  []RecordAffected // 지원하는 생태계만
}

type RecordAffected struct {
	Ecosystem     string
	Name          string // NormalizeName 을 거친 이름
	Ranges        []Range
	Versions      []string
	FixedVersions []string
}

type rawRecord struct {
	ID        string     `json:"id"`
	Aliases   []string   `json:"aliases"`
	Summary   string     `json:"summary"`
	Published *time.Time `json:"published"`
	Modified  time.Time  `json:"modified"`
	Withdrawn *time.Time `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges   []Range  `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
}

// ParseRecord 는 OSV JSON 한 건을 Record 로 바꾼다.
func ParseRecord(b []byte) (Record, error) {
	var r rawRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return Record{}, err
	}
	rec := Record{
		ID:        r.ID,
		Aliases:   nonNil(r.Aliases),
		Summary:   r.Summary,
		Published: r.Published,
		Modified:  r.Modified,
		Withdrawn: r.Withdrawn,
		Malicious: strings.HasPrefix(r.ID, "MAL-"),
	}
	rec.Severity = severity(r)
	for _, a := range r.Affected {
		eco := a.Package.Ecosystem
		if !Supported(eco) {
			continue
		}
		ra := RecordAffected{
			Ecosystem: eco,
			Name:      NormalizeName(eco, a.Package.Name),
			Ranges:    a.Ranges,
			Versions:  nonNil(a.Versions),
		}
		if ra.Ranges == nil {
			ra.Ranges = []Range{}
		}
		ra.FixedVersions = []string{}
		for _, rg := range a.Ranges {
			if rg.Type != "ECOSYSTEM" && rg.Type != "SEMVER" {
				continue
			}
			for _, e := range rg.Events {
				if e.Fixed != "" {
					ra.FixedVersions = append(ra.FixedVersions, e.Fixed)
				}
			}
		}
		rec.Affected = append(rec.Affected, ra)
	}
	return rec, nil
}

// severity 순서: 악성 패키지는 긴급 → GitHub 검토 등급 → CVSS v3 점수 → 알 수 없음.
// CVSS v4 만 있는 항목은 아직 계산하지 않고 '알 수 없음'으로 둔다.
func severity(r rawRecord) string {
	if strings.HasPrefix(r.ID, "MAL-") {
		return "critical"
	}
	switch strings.ToUpper(r.DatabaseSpecific.Severity) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MODERATE", "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	}
	for _, s := range r.Severity {
		if s.Type == "CVSS_V3" {
			if score, err := CVSS3Score(s.Score); err == nil {
				return SeverityFromScore(score)
			}
		}
	}
	return "unknown"
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
