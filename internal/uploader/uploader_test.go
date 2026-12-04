package uploader

import (
	"strings"
	"testing"
)

func TestFromPURL(t *testing.T) {
	cases := map[string]Package{
		"pkg:npm/%40babel/core@7.23.2":                                        {"npm", "@babel/core", "7.23.2"},
		"pkg:npm/lodash@4.17.15":                                              {"npm", "lodash", "4.17.15"},
		"pkg:pypi/django@4.2.7":                                               {"PyPI", "django", "4.2.7"},
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar":       {"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		"pkg:golang/golang.org/x/net@v0.17.0":                                 {"Go", "golang.org/x/net", "v0.17.0"},
		"pkg:golang/github.com/Azure/azure-sdk-for-go@v35.0.0%2Bincompatible": {"Go", "github.com/Azure/azure-sdk-for-go", "v35.0.0+incompatible"},
		"pkg:golang/stdlib@1.22.1":                                            {"Go", "stdlib", "1.22.1"},
	}
	for in, want := range cases {
		got, ok := FromPURL(in)
		if !ok || got != want {
			t.Errorf("%s → %+v %v, 기대 %+v", in, got, ok, want)
		}
	}
	for _, bad := range []string{
		"pkg:gem/rails@7.0.0",                          // 지원하지 않는 생태계
		"pkg:golang/example.com/m@(devel)",             // Go 의 개발 중 모듈
		"pkg:maven/com.example/app@${project.version}", // 풀리지 않은 속성
		"pkg:npm/noversion",
		"not-a-purl",
	} {
		if p, ok := FromPURL(bad); ok {
			t.Errorf("%s 는 건너뛰어야 함: %+v", bad, p)
		}
	}
}

func TestPURLsFromJSONAndReduce(t *testing.T) {
	// Syft JSON, CycloneDX, SPDX 모양을 한데 섞어도 purl 만 모은다.
	sbom := `{
	  "artifacts": [{"name":"lodash","purl":"pkg:npm/lodash@4.17.15","locations":[{"path":"/secret/repo/path/yarn.lock"}]}],
	  "components": [{"purl":"pkg:npm/lodash@4.17.15"}, {"purl":"pkg:maven/com.mycorp/internal-lib@1.0"}],
	  "packages": [{"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/django@4.2.7"}]}],
	  "other": [{"purl":"pkg:gem/rails@7.0.0"}]
	}`
	purls, err := PURLsFromJSON(strings.NewReader(sbom))
	if err != nil {
		t.Fatal(err)
	}
	pkgs, sum := Reduce(purls, []string{"com.mycorp:"})
	if len(pkgs) != 2 || pkgs[0].Eco != "PyPI" || pkgs[1].Name != "lodash" {
		t.Fatalf("줄인 목록: %+v", pkgs)
	}
	if sum.Excluded != 1 || sum.Unsupported != 1 || sum.Sent != 2 {
		t.Fatalf("요약: %+v", sum)
	}
	body, _ := Body(pkgs, "t", "other")
	if strings.Contains(string(body), "secret") || strings.Contains(string(body), "path") {
		t.Fatalf("경로가 새어 나감: %s", body)
	}
}
