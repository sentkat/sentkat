package osv

import "testing"

func ev(kind, v string) Event {
	switch kind {
	case "i":
		return Event{Introduced: v}
	case "f":
		return Event{Fixed: v}
	default:
		return Event{LastAffected: v}
	}
}

func TestIsAffected(t *testing.T) {
	log4j := Affected{Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{ev("i", "2.13.0"), ev("f", "2.15.0")}}}}
	twoWindows := Affected{Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{ev("f", "1.5"), ev("i", "2.0"), ev("i", "1.0"), ev("f", "2.3")}}}}
	lastAffected := Affected{Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{ev("i", "1.0"), ev("l", "1.2")}}}}
	malicious := Affected{Ranges: []Range{{Type: "SEMVER", Events: []Event{ev("i", "0")}}}, Versions: []string{"35.3.6"}}
	certifi := Affected{Versions: []string{"2020.12.05", "2020.11.08"}, Ranges: []Range{
		{Type: "GIT", Events: []Event{ev("i", "0"), ev("f", "bd8153872e9c6fc98f4023df9c2deaffea2fa463")}},
		{Type: "ECOSYSTEM", Events: []Event{ev("i", "2021.5.30"), ev("f", "2024.7.4")}},
	}}
	gitOnly := Affected{Ranges: []Range{{Type: "GIT", Events: []Event{ev("i", "0")}}}}
	netty := Affected{Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{ev("i", "0"), ev("f", "4.1.68.Final")}}}}
	xnet := Affected{Ranges: []Range{{Type: "SEMVER", Events: []Event{ev("i", "0"), ev("f", "0.0.0-20220127200216-cd36cc0744dd")}}}}

	cases := []struct {
		name string
		eco  string
		ver  string
		a    Affected
		want bool
	}{
		{"log4j 범위 안", Maven, "2.14.1", log4j, true},
		{"log4j 고친 버전은 제외", Maven, "2.15.0", log4j, false},
		{"log4j 시작 버전 포함", Maven, "2.13.0", log4j, true},
		{"log4j 범위 전", Maven, "2.12.4", log4j, false},
		{"두 구간 사이는 제외(이벤트 순서 뒤섞임)", PyPI, "1.7", twoWindows, false},
		{"두 번째 구간 안", PyPI, "2.1", twoWindows, true},
		{"last_affected 경계 포함", PyPI, "1.2", lastAffected, true},
		{"last_affected 다음은 제외", PyPI, "1.2.1", lastAffected, false},
		{"악성 패키지: introduced 0 이면 모든 버전", NPM, "1.0.0", malicious, true},
		{"PyPI 버전 목록은 생태계 규칙으로 비교", PyPI, "2020.12.5", certifi, true},
		{"PyPI 목록에도 범위에도 없음", PyPI, "2020.1.1", certifi, false},
		{"GIT 범위만 있으면 버전으로 판단하지 않음", NPM, "1.0.0", gitOnly, false},
		{"Maven .Final 버전", Maven, "4.1.60.Final", netty, true},
		{"Maven .Final 고친 버전", Maven, "4.1.68.Final", netty, false},
		{"Go 의사 버전, 앞의 v 무시", Go, "v0.0.0-20210226172049-e18ecbb05110", xnet, true},
		{"Go 의사 버전 고친 뒤", Go, "v0.0.0-20220722155237-a158d28d115b", xnet, false},
	}
	for _, c := range cases {
		got, err := IsAffected(c.eco, c.ver, c.a)
		if err != nil {
			t.Errorf("%s: 오류 %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: %s %s 결과 %v, 기대 %v", c.name, c.eco, c.ver, got, c.want)
		}
	}
}

func TestIsAffectedUnsupported(t *testing.T) {
	if _, err := IsAffected("RubyGems", "1.0.0", Affected{}); err == nil {
		t.Fatal("지원하지 않는 생태계는 오류여야 함")
	}
}

func TestNormalizeName(t *testing.T) {
	cases := map[[2]string]string{
		{PyPI, "Django_Rest.Framework"}: "django-rest-framework",
		{PyPI, " Jinja2 "}:              "jinja2",
		{NPM, "@babel/core"}:            "@babel/core",
		{Maven, "org.yaml:snakeyaml"}:   "org.yaml:snakeyaml",
	}
	for in, want := range cases {
		if got := NormalizeName(in[0], in[1]); got != want {
			t.Errorf("%v: %q, 기대 %q", in, got, want)
		}
	}
}
