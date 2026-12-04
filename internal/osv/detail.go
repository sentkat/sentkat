package osv

import "encoding/json"

// Ref 는 OSV 항목의 참고 링크.
type Ref struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Detail 은 화면에 보여 줄 설명문과 참고 링크. Record 에는 넣지 않는다(전체 DB 를 작게 두려고).
type Detail struct {
	Details string `json:"details"`
	Refs    []Ref  `json:"references"`
}

// ParseDetail 은 OSV JSON 한 건에서 설명문과 참고 링크만 꺼낸다.
func ParseDetail(b []byte) (Detail, error) {
	var d Detail
	err := json.Unmarshal(b, &d)
	return d, err
}
