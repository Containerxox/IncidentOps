package mask

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// 가짜 값은 GitHub 비밀 검사 오탐을 피하려고 나눠 쓴다.
var (
	fakeKey  = "AKIA" + "ABCDEFGHIJKLMNOP"
	fakeAcct = "1234" + "5678" + "9012"
)

func TestTextRemovesSecrets(t *testing.T) {
	cases := []struct{ raw, leaked string }{
		{"X-Device-Key: 9f8e7d6c5b4a", "9f8e7d6c5b4a"},
		{`{"password": "hunter2!"}`, "hunter2!"},
		{"token=abc.def.ghi&x=1", "abc.def.ghi"},
		{"Authorization: Bearer eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl", "c2lnbmF0dXJl"},
		{"key " + fakeKey + " used", fakeKey},
		{"postgresql://pguser:S3cret@db.internal:5432/pg", "S3cret"},
		{"https://hooks." + "slack.com/services/T000/B000/abcdef123", "abcdef123"},
		{"xox" + "b-1111-2222-abcd", "1111-2222-abcd"},
		{"gh" + "p_abcdefghijklmnopqrstuvwxyz0123", "abcdefghijklmnopqrstuvwxyz0123"},
		{"arn:aws:iam::" + fakeAcct + ":role/x", fakeAcct},
		{"queue https://sqs.ap-northeast-2.amazonaws.com/" + fakeAcct + "/pg-dev-jobs.fifo", "pg-dev-jobs.fifo"},
		{"admin=admin.user@example.com", "admin.user@example.com"},
		{"-----BEGIN RSA " + "PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"},
	}
	for _, c := range cases {
		if got := Text(c.raw); strings.Contains(got, c.leaked) {
			t.Errorf("Text(%q) = %q, 비밀 %q 가 남았다", c.raw, got, c.leaked)
		}
	}
}

func TestTextKeepsDiagnostics(t *testing.T) {
	s := "Back-off restarting failed container inference-worker; OOMKilled exitCode=137 restartCount=5 at 2026-12-19T03:00:00Z"
	if got := Text(s); got != s {
		t.Fatalf("진단 문구가 바뀌었다: %q", got)
	}
}

// Python 의 lookbehind 규칙을 길이 판단으로 바꿨으므로 경계 사례를 따로 확인한다.
func TestAccountIDBoundaries(t *testing.T) {
	cases := map[string]string{
		fakeAcct:                       "<acct>",
		fakeAcct + "3":                 fakeAcct + "3", // 13자리는 계정 ID 가 아니다
		"12345678901":                  "12345678901",  // 11자리
		"a" + fakeAcct + "b":           "a<acct>b",
		fakeAcct + " " + fakeAcct:      "<acct> <acct>", // 연속 두 개(겹침 매칭 문제 없음)
		"ecr " + fakeAcct + ".dkr.ecr": "ecr <acct>.dkr.ecr",
	}
	for in, want := range cases {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValueRecursive(t *testing.T) {
	in := map[string]any{"logs": []any{"password=abc"}, "n": 3.0, "nested": map[string]any{"m": "X-Device-Key=zz"}}
	out := Value(in).(map[string]any)
	if out["logs"].([]any)[0] != "password=<redacted>" || out["nested"].(map[string]any)["m"] != "X-Device-Key=<redacted>" || out["n"] != 3.0 {
		t.Fatalf("재귀 마스킹 결과: %#v", out)
	}
	if in["logs"].([]any)[0] != "password=abc" {
		t.Fatal("원본이 바뀌면 안 된다(사본을 돌려줘야 한다)")
	}
	if Strings(map[string]string{"description": "token=xyz"})["description"] != "token=<redacted>" {
		t.Fatal("라벨 맵 마스킹")
	}
}

func TestLogHandlerMasks(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(NewHandler(slog.NewJSONHandler(&buf, nil)))
	log.With("url", "https://hooks."+"slack.com/services/T1/B1/zzz").
		Info("call failed password=pw1", "err", errors.New("401 token=tk2"), "acct", fakeAcct,
			slog.Group("g", "header", "X-Device-Key: dk3"), "n", 5)
	got := buf.String()
	for _, leaked := range []string{"zzz", "pw1", "tk2", fakeAcct, "dk3"} {
		if strings.Contains(got, leaked) {
			t.Errorf("로그에 %q 가 남았다: %s", leaked, got)
		}
	}
	if !strings.Contains(got, `"n":5`) {
		t.Errorf("숫자 속성은 그대로 남아야 한다: %s", got)
	}
}
