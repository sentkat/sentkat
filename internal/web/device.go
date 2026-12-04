package web

import "strings"

// device 는 User-Agent 에서 "macOS · Chrome" 같은 짧은 이름을 만든다. 모르면 빈 문자열.
func device(ua string) string {
	var os, browser string
	switch {
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad"):
		os = "iOS"
	case strings.Contains(ua, "Android"):
		os = "Android"
	case strings.Contains(ua, "Windows"):
		os = "Windows"
	case strings.Contains(ua, "CrOS"):
		os = "ChromeOS"
	case strings.Contains(ua, "Mac OS X") || strings.Contains(ua, "Macintosh"):
		os = "macOS"
	case strings.Contains(ua, "Linux"):
		os = "Linux"
	}
	switch {
	case strings.Contains(ua, "Edg/") || strings.Contains(ua, "EdgiOS") || strings.Contains(ua, "EdgA"):
		browser = "Edge"
	case strings.Contains(ua, "Whale/"):
		browser = "Whale"
	case strings.Contains(ua, "SamsungBrowser"):
		browser = "Samsung Internet"
	case strings.Contains(ua, "OPR/"):
		browser = "Opera"
	case strings.Contains(ua, "Firefox/") || strings.Contains(ua, "FxiOS"):
		browser = "Firefox"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	}
	switch {
	case os != "" && browser != "":
		return os + " · " + browser
	case os != "":
		return os
	}
	return browser
}
