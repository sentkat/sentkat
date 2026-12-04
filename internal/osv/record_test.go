package osv

import "testing"

func TestCVSS3Score(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H":     10.0, // Log4Shell
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":     9.8,
		"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N":     4.3,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N":     4.2,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H":     7.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N":     0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:H": 9.8, // 기본 점수 외 항목은 무시
	}
	for v, want := range cases {
		got, err := CVSS3Score(v)
		if err != nil || got != want {
			t.Errorf("%s: %v %v, 기대 %v", v, got, err, want)
		}
	}
	if _, err := CVSS3Score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"); err == nil {
		t.Error("v4 벡터는 오류여야 함")
	}
}

func TestParseRecord(t *testing.T) {
	ghsa := []byte(`{
	  "id": "GHSA-jfh8-c2jp-5v3q", "modified": "2026-09-10T03:50:42Z", "published": "2021-12-10T00:40:56Z",
	  "aliases": ["CVE-2021-44228"], "summary": "Remote code injection in Log4j",
	  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
	  "database_specific": {"severity": "CRITICAL"},
	  "affected": [
	    {"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
	     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}]},
	    {"package": {"ecosystem": "Debian:11", "name": "apache-log4j2"}, "versions": ["2.13.0-1"]}
	  ]}`)
	r, err := ParseRecord(ghsa)
	if err != nil {
		t.Fatal(err)
	}
	if r.Severity != "critical" || r.Malicious || len(r.Affected) != 1 || r.Affected[0].FixedVersions[0] != "2.15.0" {
		t.Fatalf("파싱 결과가 다름: %+v", r)
	}

	pysec := []byte(`{"id": "PYSEC-2021-1", "modified": "2026-01-01T00:00:00Z",
	  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"}],
	  "affected": [{"package": {"ecosystem": "PyPI", "name": "Django_Rest.Framework"}, "versions": ["3.0"]}]}`)
	r, _ = ParseRecord(pysec)
	if r.Severity != "medium" || r.Affected[0].Name != "django-rest-framework" || len(r.Aliases) != 0 || r.Aliases == nil {
		t.Fatalf("CVSS 로 등급 계산·이름 정리 실패: %+v", r)
	}

	mal := []byte(`{"id": "MAL-2026-1", "modified": "2026-01-01T00:00:00Z",
	  "affected": [{"package": {"ecosystem": "npm", "name": "evil-pkg"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}], "versions": ["1.0.0"]}]}`)
	r, _ = ParseRecord(mal)
	if r.Severity != "critical" || !r.Malicious {
		t.Fatalf("악성 패키지는 긴급: %+v", r)
	}

	go4 := []byte(`{"id": "GO-2026-1", "modified": "2026-01-01T00:00:00Z", "withdrawn": "2026-02-01T00:00:00Z",
	  "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
	  "affected": [{"package": {"ecosystem": "Go", "name": "example.com/m"}}]}`)
	r, _ = ParseRecord(go4)
	if r.Severity != "unknown" || r.Withdrawn == nil {
		t.Fatalf("v4 만 있으면 알 수 없음, 철회 시각 유지: %+v", r)
	}
}
