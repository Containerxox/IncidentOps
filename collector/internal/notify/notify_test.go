package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"

	"github.com/Containerxox/IncidentOps/collector/internal/secret"
)

func TestSlackPostMasksAndThreads(t *testing.T) {
	var got []map[string]string
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		got = append(got, b)
		auth = r.Header.Get("Authorization")
		if b["channel"] == "C-nope" {
			_, _ = w.Write([]byte(`{"ok":false,"error":"not_in_channel"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"ts":"1700000000.000100"}`))
	}))
	defer srv.Close()
	s := &Slack{Bot: secret.Static("bot-token"), Channel: "C000", BaseURL: srv.URL}
	tok, err := s.Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts, err := s.Post(context.Background(), tok, "INC-001 password=pw", "")
	if err != nil || ts != "1700000000.000100" {
		t.Fatal(ts, err)
	}
	if _, err := s.Post(context.Background(), tok, "reply", ts); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got[0]["text"], "pw") || got[1]["thread_ts"] != ts || auth != "Bearer bot-token" {
		t.Fatalf("%v %s", got, auth)
	}
	s.Channel = "C-nope"
	if _, err := s.Post(context.Background(), tok, "x", ""); err == nil || !strings.Contains(err.Error(), "not_in_channel") {
		t.Fatalf("Slack 오류는 실패로 돌려준다: %v", err)
	}
}

// D45: 토큰이 없거나 조회에 실패하면 Slack 에 요청을 보내지 않는다(빈 Bearer 로 보내지 않는다).
func TestSlackNoTokenNoRequest(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n++; _, _ = w.Write([]byte(`{"ok":true,"ts":"1"}`)) }))
	defer srv.Close()
	s := &Slack{Bot: secret.Static(""), Channel: "C000", BaseURL: srv.URL}
	if _, err := s.Token(context.Background()); err == nil {
		t.Fatal("빈 토큰은 조회 실패")
	}
	if _, err := s.Post(context.Background(), "", "x", ""); err == nil || n != 0 {
		t.Fatal("토큰 없이 요청하지 않는다", err, n)
	}
	if _, err := (&Slack{}).Token(context.Background()); err == nil {
		t.Fatal("설정이 없으면 실패")
	}
}

// CloudWatch 요약: 증거 경로는 온전하고, 계정 ID 는 계속 가린다.
func TestCloudWatchEvidencePath(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	cl := cloudwatchlogs.New(cloudwatchlogs.Options{Region: "ap-northeast-2", BaseEndpoint: aws.String(srv.URL),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "fake", SecretAccessKey: "fake"}, nil
		})})
	c := &CloudWatch{Client: cl, Group: "g", Stream: "s"}
	if err := c.Put(context.Background(), map[string]any{"evidence": "s3://incidentops-evidence-yh/incidents/2026/12/INC-001/",
		"highlights": []string{"arn:aws:iam::123456789012:role/x"}}, time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "123456789012") || !strings.Contains(got, "s3://incidentops-evidence-yh/incidents/2026/12/INC-001/") {
		t.Fatal(got)
	}
}
