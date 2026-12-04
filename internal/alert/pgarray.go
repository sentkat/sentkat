package alert

import (
	"database/sql/driver"
	"fmt"
	"strconv"
	"strings"
)

// int64Array 는 PostgreSQL bigint[] 를 database/sql 로 주고받는다("{1,2,3}" 형식).
type int64Array []int64

func (a int64Array) Value() (driver.Value, error) {
	parts := make([]string, len(a))
	for i, v := range a {
		parts[i] = strconv.FormatInt(v, 10)
	}
	return "{" + strings.Join(parts, ",") + "}", nil
}

func (a *int64Array) Scan(src any) error {
	var s string
	switch v := src.(type) {
	case string:
		s = v
	case []byte:
		s = string(v)
	case nil:
		*a = nil
		return nil
	default:
		return fmt.Errorf("bigint[] 로 읽을 수 없는 값: %T", src)
	}
	s = strings.Trim(s, "{}")
	*a = (*a)[:0]
	if s == "" {
		return nil
	}
	for _, p := range strings.Split(s, ",") {
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return err
		}
		*a = append(*a, n)
	}
	return nil
}
