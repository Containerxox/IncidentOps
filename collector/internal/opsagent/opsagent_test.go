package opsagent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/secret"
)

type fakeTransport struct {
	mu    sync.Mutex
	resp  []any // int(상태 코드) 또는 error. 다 쓰면 200
	body  []byte
	calls int
}

func (f *fakeTransport) Do(_ context.Context, _ string, _ map[string]string, _ []byte) (int, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if len(f.resp) == 0 {
		return 200, f.body, nil
	}
	r := f.resp[0]
	f.resp = f.resp[1:]
	if err, ok := r.(error); ok {
		return 0, nil, err
	}
	return r.(int), []byte(`{"message":"x"}`), nil
}

func client(tr Transport, retry5xx bool) (*Client, *[]time.Duration) {
	var sleeps []time.Duration
	return &Client{
		URL: secret.Static("https://webhook.example/x"), Secret: secret.Static("s3cr3t"),
		Transport: tr, MaxAttempts: 3, Retry5xx: retry5xx,
		Sleep: func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil },
		Now:   func() time.Time { return time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC) },
	}, &sleeps
}

func creds(t *testing.T, cl *Client) Creds {
	t.Helper()
	cr, err := cl.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return cr
}

func TestRetryPolicy(t *testing.T) {
	notSent := &NotSentError{errors.New("connection refused")}
	amb := &AmbiguousError{errors.New("timeout")}
	cases := []struct {
		name     string
		resp     []any
		retry5xx bool
		status   string
		calls    int
	}{
		{"성공", nil, false, StatusSent, 1},
		{"미전송 후 성공", []any{notSent}, false, StatusSent, 2},
		{"미전송 3회 -> failed", []any{notSent, notSent, notSent}, false, StatusFailed, 3},
		{"429 후 성공", []any{429}, false, StatusSent, 2},
		{"429 3회 -> failed", []any{429, 429, 429}, false, StatusFailed, 3},
		{"응답 없음 -> 재시도 없이 ambiguous", []any{amb}, false, StatusAmbiguous, 1},
		{"503 -> 재시도 없이 ambiguous(기본)", []any{503}, false, StatusAmbiguous, 1},
		{"502 -> 재시도 없이 ambiguous(기본)", []any{502}, false, StatusAmbiguous, 1},
		{"500 -> 재시도 없이 ambiguous(기본)", []any{500}, false, StatusAmbiguous, 1},
		{"Retry5xx: 503 후 성공", []any{503}, true, StatusSent, 2},
		{"Retry5xx: 503 3회 -> ambiguous", []any{503, 503, 503}, true, StatusAmbiguous, 3},
		{"401 -> rejected", []any{401}, false, StatusRejected, 1},
		{"400 -> rejected", []any{400}, false, StatusRejected, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := &fakeTransport{resp: c.resp}
			cl, _ := client(tr, c.retry5xx)
			out := cl.Trigger(context.Background(), creds(t, cl), Payload{IncidentID: "INC-001"})
			if out.Status != c.status || tr.calls != c.calls {
				t.Fatalf("status=%s calls=%d, want %s %d (%s)", out.Status, tr.calls, c.status, c.calls, out.Detail)
			}
		})
	}
}

func TestBackoffAndMissingConfig(t *testing.T) {
	tr := &fakeTransport{resp: []any{&NotSentError{errors.New("x")}, &NotSentError{errors.New("x")}}}
	cl, sleeps := client(tr, false)
	cl.Trigger(context.Background(), creds(t, cl), Payload{})
	if len(*sleeps) != 2 || (*sleeps)[0] != time.Second || (*sleeps)[1] != 2*time.Second {
		t.Fatalf("대기 %v", *sleeps)
	}
	before := tr.calls
	cl.Secret = secret.Static("")
	if _, err := cl.Prepare(context.Background()); !errors.Is(err, secret.ErrUnavailable) {
		t.Fatalf("비밀이 없으면 Prepare 가 실패해야 한다: %v", err)
	}
	// 인증 정보 없이 Trigger 가 불려도 보내지 않고, 최종 거부(rejected)가 아니라 요청 미전송(failed + not_sent)이다
	if out := cl.Trigger(context.Background(), Creds{}, Payload{}); out.Status != StatusFailed || out.Attempts != 0 || tr.calls != before ||
		len(out.History) != 1 || out.History[0].Error != "not_sent:no credentials" {
		t.Fatalf("비밀이 없으면 보내지 않는다: %+v", out)
	}
}

func TestResponseIDIsOnlyCandidate(t *testing.T) {
	tr := &fakeTransport{body: []byte(`{"taskId":"t-123"}`)}
	cl, _ := client(tr, false)
	if out := cl.Trigger(context.Background(), creds(t, cl), Payload{}); out.ResponseID != "t-123" || out.Status != StatusSent {
		t.Fatalf("%+v", out)
	}
	tr.body = []byte(`not json`)
	if out := cl.Trigger(context.Background(), creds(t, cl), Payload{}); out.ResponseID != "" {
		t.Fatalf("%+v", out)
	}
}

func TestSignatureAndPayload(t *testing.T) {
	st := incident.NewState(incident.Key{Environment: "dev", Cluster: "pg-dev", Namespace: "parking-guardian", Workload: "inference-worker", FaultClass: "oom"}, "INC-001",
		[]incident.Alert{{Fingerprint: "f", Labels: map[string]string{"alertname": "IO-oom", "severity": "critical"}}},
		time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC))
	p := BuildPayload(st, "password=topsecret <b> "+strings.Repeat("가", 500), "2026-12-19T03:00:00.000Z", 200)
	if p.Priority != "HIGH" || p.Action != "created" || p.EventType != "incident" ||
		!strings.HasPrefix(p.Title, "[INC-001] oom: parking-guardian/inference-worker (dev/pg-dev)") ||
		p.Data["s3_prefix"] != "incidents/2026/12/INC-001/" {
		t.Fatalf("%+v", p)
	}
	if strings.Contains(p.Description, "topsecret") || len([]rune(p.Description)) > 200 {
		t.Fatalf("설명 마스킹·길이: %d", len([]rune(p.Description)))
	}
	body := p.Encode()
	if !strings.Contains(string(body), "<b>") {
		t.Fatal("HTML 이스케이프 없이 그대로 보낸다")
	}
	var back Payload
	if json.Unmarshal(body, &back) != nil || back.IncidentID != "INC-001" {
		t.Fatal("본문 JSON")
	}
	// 서명은 결정적이고, 본문이 1바이트라도 바뀌면 달라진다
	s1 := Sign("s3cr3t", "2026-12-19T03:00:00.000Z", body)
	if s1 != Sign("s3cr3t", "2026-12-19T03:00:00.000Z", body) || s1 == Sign("s3cr3t", "2026-12-19T03:00:00.000Z", append(body, ' ')) {
		t.Fatal("서명")
	}
	cl, _ := client(nil, false)
	h := cl.headers(body, "s3cr3t")
	if h["x-amzn-event-signature"] != Sign("s3cr3t", h["x-amzn-event-timestamp"], body) {
		t.Fatal("헤더 서명")
	}
	cl.Auth = "bearer"
	if cl.headers(body, "tok")["Authorization"] != "Bearer tok" {
		t.Fatal("bearer")
	}
}

// 실제 net/http 로 "요청이 나갔는가"에 따른 분류를 확인한다.
func TestHTTPTransportClassification(t *testing.T) {
	ctx := context.Background()

	// 1) 연결 거부: 요청을 쓰지 못했다 -> NotSent
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	tr := &HTTPTransport{Timeout: 2 * time.Second}
	if _, _, err := tr.Do(ctx, "http://"+addr+"/", nil, []byte("{}")); !isNotSent(err) {
		t.Fatalf("연결 거부 -> NotSent: %v", err)
	}

	// 2) 요청을 다 읽은 뒤 응답하지 않음 -> timeout -> Ambiguous
	block := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		<-block
	}))
	defer slow.Close()
	defer close(block)
	tr = &HTTPTransport{Timeout: 300 * time.Millisecond}
	if _, _, err := tr.Do(ctx, slow.URL, nil, []byte("{}")); !isAmbiguous(err) {
		t.Fatalf("응답 대기 timeout -> Ambiguous: %v", err)
	}

	// 3) 요청을 읽고 연결을 끊음 -> Ambiguous
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		hj, _ := w.(http.Hijacker)
		c, _, _ := hj.Hijack()
		c.Close()
	}))
	defer hang.Close()
	if _, _, err := tr.Do(ctx, hang.URL, nil, []byte("{}")); !isAmbiguous(err) {
		t.Fatalf("응답 전 끊김 -> Ambiguous: %v", err)
	}

	// 4) 응답을 받음 -> 상태 코드 그대로
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"e":1}`))
	}))
	defer ok.Close()
	if code, _, err := tr.Do(ctx, ok.URL, nil, []byte("{}")); err != nil || code != 503 {
		t.Fatalf("%d %v", code, err)
	}
}

func isNotSent(err error) bool   { var e *NotSentError; return errors.As(err, &e) }
func isAmbiguous(err error) bool { var e *AmbiguousError; return errors.As(err, &e) }
