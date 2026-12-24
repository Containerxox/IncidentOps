package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFromEnv(t *testing.T) {
	env := map[string]string{"IO_BUCKET": "b", "IO_COOLDOWN": "45m", "IO_WORKERS": "4", "IO_WEBHOOK_RETRY_5XX": "true"}
	s, err := FromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if s.Bucket != "b" || s.Cooldown != 45*time.Minute || s.Workers != 4 || !s.WebhookRetry5xx || s.QueueSize != 100 {
		t.Fatalf("%+v", s)
	}
	for _, bad := range []map[string]string{{"IO_WEBHOOK_AUTH": "basic"}, {"IO_WORKERS": "0"}, {"IO_COOLDOWN": "x"}, {"IO_REQUEST_DEADLINE": "12s"}} {
		if _, err := FromEnv(func(k string) string { return bad[k] }); err == nil {
			t.Errorf("거부해야 한다: %v", bad)
		}
	}
}

func TestSecretFileReloads(t *testing.T) {
	p := filepath.Join(t.TempDir(), "collector-token")
	f := &SecretFile{Path: p}
	if f.Get() != "" {
		t.Fatal("파일이 없으면 빈 값(수신 API 는 모두 거부)")
	}
	_ = os.WriteFile(p, []byte("one\n"), 0o600)
	if f.Get() != "one" {
		t.Fatal("읽기")
	}
	_ = os.WriteFile(p, []byte("two"), 0o600)
	_ = os.Chtimes(p, time.Now().Add(time.Minute), time.Now().Add(time.Minute))
	if f.Get() != "two" {
		t.Fatal("교체된 토큰을 다시 읽어야 한다")
	}
}

// D45: 환경변수에는 Secrets Manager 비밀 이름만 받는다. 값(토큰·URL)처럼 보이면 거부한다.
func TestSecretNames(t *testing.T) {
	s, err := FromEnv(func(string) string { return "" })
	if err != nil || s.SecretOpsAgentWebhook != "incidentops/dev/ops-agent-webhook" || s.SecretSlackBot != "incidentops/dev/slack-bot" {
		t.Fatalf("기본값은 Terraform var.secret_names 와 같다: %+v %v", s, err)
	}
	env := map[string]string{"IO_SECRET_OPS_AGENT_WEBHOOK": "incidentops/dev/wh2", "IO_SECRET_SLACK_BOT": "arn:aws:secretsmanager:ap-northeast-2:111122223333:secret:incidentops/dev/slack-bot-AbCdEf"}
	if s, err = FromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("ARN 의 콜론은 이름 형식이 아니다(이름만 쓴다)", s.SecretSlackBot)
	}
	for _, bad := range []map[string]string{
		{"IO_SECRET_SLACK_BOT": "xoxb-1234-abcd"},
		{"IO_SECRET_OPS_AGENT_WEBHOOK": "https://hooks.example/abc"},
		{"IO_SECRET_OPS_AGENT_WEBHOOK": `{"url":"x"}`},
		{"IO_SECRET_SLACK_BOT": "has space"},
	} {
		if _, err := FromEnv(func(k string) string { return bad[k] }); err == nil {
			t.Errorf("값처럼 보이는 입력은 거부: %v", bad)
		}
	}
	env = map[string]string{"IO_SECRET_OPS_AGENT_WEBHOOK": "incidentops/dev/wh2"}
	if s, err = FromEnv(func(k string) string { return env[k] }); err != nil || s.SecretOpsAgentWebhook != "incidentops/dev/wh2" {
		t.Fatal(s.SecretOpsAgentWebhook, err)
	}
}
