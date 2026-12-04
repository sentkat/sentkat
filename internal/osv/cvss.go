package osv

import (
	"fmt"
	"math"
	"strings"
)

// CVSS3Score 는 CVSS v3.0/v3.1 벡터의 기본 점수를 계산한다(FIRST CVSS v3.1 명세의 식).
func CVSS3Score(vector string) (float64, error) {
	parts := strings.Split(vector, "/")
	if len(parts) == 0 || !strings.HasPrefix(parts[0], "CVSS:3.") {
		return 0, fmt.Errorf("CVSS v3 벡터가 아님: %q", vector)
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if ok {
			m[k] = v
		}
	}
	w := func(metric string, table map[string]float64) (float64, error) {
		x, ok := table[m[metric]]
		if !ok {
			return 0, fmt.Errorf("CVSS 항목 %s 값이 잘못됨: %q", metric, vector)
		}
		return x, nil
	}
	changed := m["S"] == "C"
	if m["S"] != "C" && m["S"] != "U" {
		return 0, fmt.Errorf("CVSS 항목 S 값이 잘못됨: %q", vector)
	}
	av, err := w("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if err != nil {
		return 0, err
	}
	ac, err := w("AC", map[string]float64{"L": 0.77, "H": 0.44})
	if err != nil {
		return 0, err
	}
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, err := w("PR", prTable)
	if err != nil {
		return 0, err
	}
	ui, err := w("UI", map[string]float64{"N": 0.85, "R": 0.62})
	if err != nil {
		return 0, err
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, err := w("C", cia)
	if err != nil {
		return 0, err
	}
	i, err := w("I", cia)
	if err != nil {
		return 0, err
	}
	a, err := w("A", cia)
	if err != nil {
		return 0, err
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, nil
	}
	expl := 8.22 * av * ac * pr * ui
	if changed {
		return roundUp(math.Min(1.08*(impact+expl), 10)), nil
	}
	return roundUp(math.Min(impact+expl, 10)), nil
}

// roundUp 은 v3.1 명세의 Roundup: 소수 첫째 자리로 올림(부동소수 오차 보정 포함).
func roundUp(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

// SeverityFromScore 는 CVSS 점수를 단계로 바꾼다.
func SeverityFromScore(s float64) string {
	switch {
	case s >= 9:
		return "critical"
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	case s > 0:
		return "low"
	}
	return "unknown"
}
