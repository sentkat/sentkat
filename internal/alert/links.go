package alert

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strings"
)

// 메일 속 링크 토큰은 비밀 값으로 서명해 만든다. 같은 알림·참여 인원이면 늘 같은 값이라
// 다시 만들어도 되고, DB 에는 해시만 남긴다(상세 링크는 alert_links, 수신 거부는 계산으로 확인).

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func sign(secret, msg string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(msg))
	return strings.ToLower(b32.EncodeToString(m.Sum(nil))[:32])
}

// DetailToken 은 알림 상세 링크(/a/{토큰})의 토큰.
func DetailToken(secret string, alertID, channelID int64) string {
	return sign(secret, fmt.Sprintf("alert:%d:%d", alertID, channelID))
}

// UnsubToken 은 수신 거부·차단·신고 링크(/u/{채널}/{토큰})의 토큰. 채널마다 고정.
func UnsubToken(secret string, channelID int64) string {
	return sign(secret, fmt.Sprintf("unsub:%d", channelID))
}

// CheckUnsub 는 수신 거부 링크가 맞는지 시간 차 없이 비교한다.
func CheckUnsub(secret string, channelID int64, token string) bool {
	return hmac.Equal([]byte(UnsubToken(secret, channelID)), []byte(token))
}
