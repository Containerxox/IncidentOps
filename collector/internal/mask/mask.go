// Package mask 는 S3·Slack·CloudWatch·Ops Agent·애플리케이션 로그로 나가는 문자열에서 비밀을 가린다.
//
// 1차 방어는 비밀을 아예 읽지 않는 것이다(Secret 권한 없음, 환경변수 미수집). 이 패키지는 실수로 남은 값을 줄이는 2차 방어다.
package mask

import (
	"regexp"
)

type rule struct {
	re   *regexp.Regexp
	repl string
}

// 순서가 중요하다: 긴 형식(URL, 키 블록)을 먼저 가리고 일반 규칙을 나중에 적용한다.
var rules = []rule{
	// 개인 키 블록
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), "<private-key>"},
	// Slack Webhook URL, SQS URL(계정 ID 포함)
	{regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+`), "<slack-webhook-url>"},
	{regexp.MustCompile(`https://sqs\.[a-z0-9-]+\.amazonaws\.com/\S+`), "<sqs-url>"},
	// 토큰류
	{regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]+`), "<slack-token>"},
	{regexp.MustCompile(`\bxapp-[A-Za-z0-9-]+`), "<slack-app-token>"},
	{regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`), "<github-token>"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), "<jwt>"},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "<aws-access-key-id>"},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} <redacted>"},
	// DB URL 비밀번호: scheme://user:pass@host
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^:/\s@]+):[^@\s]+@`), "${1}:<redacted>@"},
	// 키=값, "키": "값" 형태(장비 키 헤더 X-Device-Key 포함)
	{regexp.MustCompile(`(?i)("?(?:x-device-key|device[_-]?key|api[_-]?key|access[_-]?key|secret(?:[_-]?access[_-]?key)?|` +
		`password|passwd|pwd|token|authorization|credentials?)"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}]+)`), "${1}<redacted>"},
	// 이메일(관리자 계정 등 개인정보)
	{regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`), "<email>"},
}

// digits 는 연속 숫자. Go 정규식(RE2)에는 lookbehind 가 없으므로 "정확히 12자리"는 길이로 판단한다.
var digits = regexp.MustCompile(`[0-9]+`)

// Text 는 문자열 하나를 마스킹한다.
func Text(s string) string {
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	// 12자리 AWS 계정 ID(ARN·ECR 주소 안 포함). 13자리 이상·11자리 이하는 그대로 둔다.
	return digits.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) == 12 {
			return "<acct>"
		}
		return m
	})
}

// Err 는 오류 문자열을 마스킹한다(nil 이면 ""). 로그에 오류를 넘길 때 쓴다: 마스킹 로그 Handler 와 겹치는 이중 방어다.
func Err(err error) string {
	if err == nil {
		return ""
	}
	return Text(err.Error())
}

// Cut 은 마스킹한 뒤 rune 기준 n 자로 자른다. 먼저 자르면 비밀이 잘린 조각으로 남아 규칙에 걸리지 않을 수 있다.
func Cut(s string, n int) string {
	s = Text(s)
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// Value 는 JSON 으로 해석한 값(map[string]any, []any, string) 안의 모든 문자열 값을 마스킹한 사본을 돌려준다. 키는 바꾸지 않는다.
func Value(v any) any {
	switch x := v.(type) {
	case string:
		return Text(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = Value(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = Value(e)
		}
		return out
	case map[string]string:
		return Strings(x)
	case []string:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = Text(e)
		}
		return out
	default:
		return v
	}
}

// Strings 는 라벨 같은 문자열 맵의 값을 마스킹한 사본을 돌려준다.
func Strings(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = Text(v)
	}
	return out
}
