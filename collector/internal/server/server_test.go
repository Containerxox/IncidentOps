package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/pipeline"
	"github.com/Containerxox/IncidentOps/collector/internal/server"
	"github.com/Containerxox/IncidentOps/collector/internal/store"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

const token = "collector-test-token"

func handler(e *tk.Env) *server.Handler {
	return &server.Handler{Mgr: e.Mgr, Token: func() string { return token }, Deadline: 8 * time.Second,
		Dispatch: func(ev []incident.Event) {
			for _, j := range pipeline.JobsFor(ev) {
				e.Pipeline.Run(e.Ctx, j.StateKey, j.IncidentID)
			}
		}}
}

func body(alerts ...incident.RawAlert) []byte {
	b, _ := json.Marshal(map[string]any{"version": "4", "status": "firing", "receiver": "incidentops-collector", "groupKey": "g", "alerts": alerts})
	return b
}

func call(h http.Handler, raw []byte, auth string) (int, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, "/v1/alerts", bytes.NewReader(raw))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestAuthRejected(t *testing.T) {
	e := tk.NewEnv(t)
	h := handler(e)
	for _, auth := range []string{"", "Bearer", "Bearer wrong", "Basic " + token, "Bearer " + token + "x"} {
		if code, _ := call(h, body(tk.OOM()), auth); code != 401 {
			t.Errorf("%q -> %d", auth, code)
		}
	}
	if len(e.Store.Keys()) != 0 {
		t.Fatal("인증 실패 요청은 상태를 만들지 않는다")
	}
	h.Token = func() string { return "" } // Secret 파일이 없으면 모두 거부(열린 채로 시작하지 않는다)
	if code, _ := call(h, body(tk.OOM()), "Bearer "); code != 401 {
		t.Fatal(code)
	}
}

func TestBadRequests(t *testing.T) {
	h := handler(tk.NewEnv(t))
	for _, raw := range []string{`{not json`, `{"version":"3","alerts":[]}`, `{"version":"4"}`, `[1,2]`, `{"version":"4","alerts":[{"status":"weird"}]}`} {
		if code, _ := call(h, []byte(raw), "Bearer "+token); code != 400 {
			t.Errorf("%s -> %d", raw, code)
		}
	}
}

func TestBodyLimits(t *testing.T) {
	h := handler(tk.NewEnv(t))
	h.MaxBody = 100
	if code, _ := call(h, body(tk.OOM()), "Bearer "+token); code != 413 {
		t.Fatal(code)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/alerts", bytes.NewReader(body(tk.OOM())))
	req.ContentLength = -1 // 길이를 모르는 chunked 본문
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 411 {
		t.Fatal(rec.Code)
	}
}

// 저장소 오류는 503 -> Alertmanager 가 다시 보낸다. 재전송은 정상 처리된다.
func TestStoreErrorReturns503ThenRetrySucceeds(t *testing.T) {
	e := tk.NewEnv(t)
	h := handler(e)
	fail := true
	e.Store.Hook = func(op, key string) error {
		if fail && op == "get" {
			fail = false
			return errors.Join(store.ErrUnavailable, errors.New("timeout"))
		}
		return nil
	}
	if code, _ := call(h, body(tk.OOM()), "Bearer "+token); code != 503 {
		t.Fatal(code)
	}
	code, out := call(h, body(tk.OOM()), "Bearer "+token)
	if code != 200 || out["events"].([]any)[0].(map[string]any)["kind"] != "created" {
		t.Fatal(code, out)
	}
}

// 응답을 못 받은 Alertmanager 가 같은 알림을 다시 보내도 결과가 같다(웹훅 1회).
func TestRetryIsIdempotent(t *testing.T) {
	e := tk.NewEnv(t)
	h := handler(e)
	_, b1 := call(h, body(tk.OOM()), "Bearer "+token)
	_, b2 := call(h, body(tk.OOM()), "Bearer "+token)
	k1 := b1["events"].([]any)[0].(map[string]any)["kind"]
	k2 := b2["events"].([]any)[0].(map[string]any)["kind"]
	if k1 != "created" || k2 != "updated" || len(e.Transport.Calls()) != 1 {
		t.Fatal(k1, k2, len(e.Transport.Calls()))
	}
}

// 상태 기록 마감(Deadline)을 넘기면 503 으로 재전송을 받는다(Alertmanager timeout 10s 안에 반드시 응답).
func TestDeadlineExceededReturns503(t *testing.T) {
	e := tk.NewEnv(t)
	h := handler(e)
	h.Deadline = 50 * time.Millisecond
	e.Store.Hook = func(op, key string) error { time.Sleep(100 * time.Millisecond); return nil }
	start := time.Now()
	code, _ := call(h, body(tk.OOM()), "Bearer "+token)
	if code != 503 || time.Since(start) > 2*time.Second {
		t.Fatal(code, time.Since(start))
	}
}

// 웹훅이 막혀 있어도 수신 응답은 바로 돌아온다(작업 큐가 따로 처리).
func TestResponseDoesNotWaitForWebhook(t *testing.T) {
	e := tk.NewEnv(t)
	e.Transport.Gate = make(chan struct{})
	q := pipeline.NewQueue(10, 2, time.Minute, func(ctx context.Context, j pipeline.Job) { e.Pipeline.Run(ctx, j.StateKey, j.IncidentID) }, nil)
	q.Start(context.Background())
	h := handler(e)
	h.Dispatch = func(ev []incident.Event) {
		for _, j := range pipeline.JobsFor(ev) {
			q.Submit(j)
		}
	}
	start := time.Now()
	code, _ := call(h, body(tk.OOM()), "Bearer "+token)
	if code != 200 || time.Since(start) > time.Second {
		t.Fatal(code, time.Since(start))
	}
	close(e.Transport.Gate)
	for range 200 {
		if len(e.Transport.Calls()) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = q.Shutdown(context.Background())
	if len(e.Transport.Calls()) != 1 {
		t.Fatal(len(e.Transport.Calls()))
	}
}

func TestRealHTTPServer(t *testing.T) {
	e := tk.NewEnv(t)
	srv := httptest.NewServer(handler(e))
	defer srv.Close()
	r, err := http.Get(srv.URL + "/healthz")
	if err != nil || r.StatusCode != 200 {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/alerts", bytes.NewReader(body(tk.OOM())))
	req.Header.Set("Authorization", "Bearer "+token)
	r, err = http.DefaultClient.Do(req)
	if err != nil || r.StatusCode != 200 {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(r.Body).Decode(&out)
	if out["events"].([]any)[0].(map[string]any)["incident_id"] != "INC-001" {
		t.Fatal(out)
	}
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/v1/alerts", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer nope")
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 401 {
		t.Fatal(r.StatusCode)
	}
	if r, _ := http.Get(srv.URL + "/v1/alerts"); r.StatusCode != 404 {
		t.Fatal("GET 은 허용하지 않는다", r.StatusCode)
	}
}
