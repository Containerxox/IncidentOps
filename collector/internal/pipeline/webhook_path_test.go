package pipeline_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/Containerxox/IncidentOps/collector/internal/mask"
	"github.com/Containerxox/IncidentOps/collector/internal/opsagent"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

// C2: Terraform 의 실제 버킷 이름으로 시험한다. 마스킹 예외는 없다.
const (
	acct   = "123456789012"
	bucket = "incidentops-evidence-yh"
	uri    = "s3://" + bucket + "/incidents/2026/12/INC-001/"
)

func sent(t *testing.T, e *tk.Env) opsagent.Payload {
	t.Helper()
	var p opsagent.Payload
	if json.Unmarshal(e.Transport.Calls()[0].Body, &p) != nil {
		t.Fatal("본문 JSON")
	}
	return p
}

// T1·T2: 증거 경로는 열 수 있는 원래 값이고, 계정 ID·비밀은 위치와 관계없이 가린다.
func TestWebhookKeepsEvidencePath(t *testing.T) {
	e := tk.NewEnv(t)
	e.Pipeline.Bucket = bucket
	e.Pipeline.AWSHints = "RDS arn:aws:rds:ap-northeast-2:" + acct + ":db:x"
	e.Evidence.Bundle.Highlights = []string{"AccessDenied on s3://pg-dev-models-" + acct + "/v1/", "arn:aws:iam::210987654321:role/x token=abc123 password=pw1"}
	e.Notify(tk.OOM(tk.Label("alertname", "IO-oom "+acct)))
	p := sent(t, e)
	if strings.Count(p.Description, uri) != 1 {
		t.Fatal(p.Description)
	}
	rest := strings.Replace(p.Description, uri, "", 1)
	for _, s := range []string{acct, "210987654321", "abc123", "pw1"} {
		if strings.Contains(rest, s) {
			t.Errorf("경로 밖에 %q 가 남았다: %s", s, rest)
		}
	}
	p.Description = ""
	if raw, _ := json.Marshal(p); strings.Contains(string(raw), acct) {
		t.Fatal("설명 밖의 필드", string(raw))
	}
	if !strings.Contains(rest, "<acct>") {
		t.Fatal("요약은 마스킹된 채 남아야 한다")
	}
}

// 순서와 T4: 아주 긴 요약·라벨에서도 사건, 경로, 안내가 남는다.
func TestWebhookOrderAndLongBody(t *testing.T) {
	for name, long := range map[string]func(e *tk.Env) []tk.Opt{
		"요약": func(e *tk.Env) []tk.Opt {
			for i := 0; i < 12; i++ {
				e.Evidence.Bundle.Highlights = append(e.Evidence.Bundle.Highlights, strings.Repeat("가", 2000))
			}
			return nil
		},
		"라벨": func(*tk.Env) []tk.Opt { return []tk.Opt{tk.Label("alertname", strings.Repeat("나", 6000))} },
	} {
		e := tk.NewEnv(t)
		e.Pipeline.Bucket = bucket
		e.Notify(tk.OOM(long(e)...))
		d := sent(t, e).Description
		if n := len([]rune(d)); n > 4000 {
			t.Fatal(name, "길이", n)
		}
		pos := -1
		for _, s := range []string{"Incident INC-001 key=dev/pg-dev/parking-guardian/inference-worker/oom", uri + "\n", "Read manifest.json first. Read-only", "Highlights:"} {
			i := strings.Index(d, s)
			if i <= pos {
				t.Fatalf("%s: %q 의 위치 %d (앞 %d)", name, s, i, pos)
			}
			pos = i
		}
	}
}

// T3: S3 기록·Slack 에도 온전한 경로가 남고, 계정 ID 는 S3·Slack·앱 로그 어디에도 없다. 실패 경로(예외 스레드)도 본다.
func TestEvidencePathAndMaskingElsewhere(t *testing.T) {
	for name, resp := range map[string][]any{"성공": nil, "거절": {400}, "결과 불명": {503}} {
		var logs bytes.Buffer
		e := tk.NewEnv(t)
		e.Pipeline.Log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		e.Pipeline.Bucket, e.Transport.Responses = bucket, resp
		e.Evidence.Bundle.Highlights = []string{mask.Text("arn:aws:iam::" + acct + ":role/x")} // 실제 수집기는 마스킹한 요약을 돌려준다
		e.Notify(tk.OOM(tk.Label("alertname", "IO-oom "+acct)))
		if !strings.Contains(sent(t, e).Description, uri) {
			t.Fatal(name, "전제: 웹훅에는 경로가 있다")
		}
		inv := e.JSON("incidents/2026/12/INC-001/investigation.json")
		if inv == nil || inv["payload"] == nil || !strings.Contains(e.Raw("incidents/2026/12/INC-001/investigation.json"), uri) {
			t.Fatal(name, "investigation.json 의 본문 기록", inv)
		}
		keys, err := e.Store.List(e.Ctx, "")
		if err != nil || len(keys) < 4 {
			t.Fatal(name, keys, err)
		}
		for _, k := range keys {
			if strings.Contains(e.Raw(k), acct) {
				t.Errorf("%s: S3 %s 에 계정 ID", name, k)
			}
		}
		if posts := e.Slack.Posts(); resp != nil && (len(posts) == 0 || !strings.Contains(posts[0].Text, uri)) {
			t.Errorf("%s: Slack 예외 보고의 증거 경로 %v", name, posts)
		}
		for _, p := range e.Slack.Posts() {
			if strings.Contains(p.Text, acct) {
				t.Errorf("%s: Slack %s", name, p.Text)
			}
		}
		if strings.Contains(logs.String(), acct) {
			t.Errorf("%s: 로그 %s", name, logs.String())
		}
	}
}
