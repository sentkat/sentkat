package web

import (
	"fmt"
	"strconv"
)

// PageSize 는 프로젝트 화면에 한 번에 보이는 패키지 카드 수.
const PageSize = 10

// pager 는 목록을 쪽으로 나눈 결과. From·To 는 잘라 쓸 범위(To 는 포함하지 않음).
type pager struct {
	Page, Pages, Total, From, To int
	Nums                         []int // 쪽 번호 링크. 0 은 '…'
}

// paginate 는 ?page= 값을 읽어 쪽을 정한다. 잘못된 값이나 범위 밖은 가장 가까운 쪽으로.
func paginate(raw string, total, size int) pager {
	p := pager{Total: total, Pages: max(1, (total+size-1)/size)}
	p.Page, _ = strconv.Atoi(raw)
	p.Page = min(max(p.Page, 1), p.Pages)
	p.From = (p.Page - 1) * size
	p.To = min(p.From+size, total)
	// 첫 쪽, 마지막 쪽, 지금 쪽 앞뒤 2쪽만 번호로 보이고 사이는 '…'
	for n := 1; n <= p.Pages; n++ {
		if n == 1 || n == p.Pages || (n >= p.Page-2 && n <= p.Page+2) {
			p.Nums = append(p.Nums, n)
		} else if len(p.Nums) > 0 && p.Nums[len(p.Nums)-1] != 0 {
			p.Nums = append(p.Nums, 0)
		}
	}
	return p
}

// pageQuery 는 보류·해제 뒤 보던 쪽으로 돌아가게 ?page=N 을 만든다. 1쪽이거나 잘못된 값이면 붙이지 않는다.
func pageQuery(raw string) string {
	if n, err := strconv.Atoi(raw); err == nil && n > 1 {
		return fmt.Sprintf("?page=%d", n)
	}
	return ""
}
