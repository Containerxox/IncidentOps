// Package leaktest 는 "모든 출구" 누출 점검이다(2026-12-19 개정 요청 8).
// 모든 입력 경로(알림 라벨, Pod 상태·로그, Event, Loki, Prometheus 오류, 웹훅 응답, 잘못된 요청)에 가짜 비밀을 넣고
// 모든 출구(S3 의 모든 객체, Slack, CloudWatch 요약, 웹훅 본문, HTTP 응답, 애플리케이션 로그)에 하나도 없는지 확인한다.
// 로그는 마스킹 Handler 를 끈 상태로 받는다: 호출 지점의 마스킹만으로도 안전해야 한다(이중 방어의 한쪽 확인).
package leaktest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	appsv1 "k8s.io/api/apps/v1"

	"github.com/Containerxox/IncidentOps/collector/internal/evidence"
	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/pipeline"
	"github.com/Containerxox/IncidentOps/collector/internal/server"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

// secretText 는 가짜 비밀 11종을 담은 문자열이다. needles 는 출구에 있으면 안 되는 조각이다.
var secretText = strings.Join([]string{
	"password=hunter2xx",
	"xoxb-111-222-secretslack",
	"AKIAABCDEFGHIJKLMNOP",
	"ghp_" + strings.Repeat("a1", 18),
	"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlYWJj",
	"X-Device-Key: devkey123",
	"postgres://pg:dbpass77@db.internal:5432/pg",
	"https://hooks.slack.com/services/T000/B000/hookpath",
	"arn:aws:iam::123456789012:role/x",
	"admin@example.com",
	"Authorization: Bearer abcdefghijklmnop",
}, " ")

var needles = []string{"hunter2xx", "secretslack", "AKIAABCDEFGHIJ", "ghp_a1a1", "c2lnbmF0dXJl", "devkey123", "dbpass77", "hooks.slack.com/services/T000",
	"123456789012", "admin@example.com", "abcdefghijklmnop"}

type kube struct {
	*evidence.KubeClient
}

func (kube) PodLog(context.Context, string, string, string, bool, int64, int64) (string, error) {
	return "Traceback: " + secretText, nil
}

type prom struct{}

func (prom) Query(_ context.Context, expr string) ([]evidence.Sample, error) {
	if strings.Contains(expr, "restarts") {
		return nil, errors.New("query failed " + secretText)
	}
	return []evidence.Sample{{Metric: map[string]string{"pod": "inference-worker-1", "note": secretText}, Value: "1"}}, nil
}

func (prom) QueryRange(context.Context, string, time.Time, time.Time, time.Duration) ([]evidence.Series, error) {
	return nil, errors.New("range failed " + secretText)
}

type loki struct{}

func (loki) QueryRange(context.Context, string, time.Time, time.Time, int) ([]string, error) {
	return []string{`{"level":"error","msg":"` + secretText + `"}`}, nil
}

// syncBuf 는 여러 goroutine 이 쓰는 로그 버퍼다.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func kubeClient() kube {
	r := int32(1)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "inference-worker-1", Namespace: "parking-guardian", Labels: map[string]string{"app": "inference-worker"}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "w", Env: []corev1.EnvVar{{Name: "DB_PASSWORD", Value: "hunter2xx"}}}}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: "w", RestartCount: 2,
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: secretText}}}}}}
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "inference-worker", Namespace: "parking-guardian"},
		Spec:   appsv1.DeploymentSpec{Replicas: &r, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "inference-worker"}}},
		Status: appsv1.DeploymentStatus{Conditions: []appsv1.DeploymentCondition{{Type: "Available", Status: "False", Reason: "x", Message: secretText}}}}
	ev := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "e1", Namespace: "parking-guardian"}, Type: "Warning", Reason: "BackOff", Message: secretText,
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "inference-worker-1"}}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		evidence.GVRApplication: "ApplicationList", evidence.GVRScaledObject: "ScaledObjectList", evidence.GVRNodePool: "NodePoolList"})
	return kube{&evidence.KubeClient{Core: fake.NewClientset(pod, dep, ev), Dynamic: dyn}}
}

func TestNoSecretLeavesCollector(t *testing.T) {
	logs := &syncBuf{}
	log := slog.New(slog.NewJSONHandler(logs, nil)) // 마스킹 Handler 없음
	prev := slog.Default()
	slog.SetDefault(log)
	defer slog.SetDefault(prev)

	e := tk.NewEnv(t)
	e.Mgr.Log, e.Pipeline.Log, e.Watcher.Log = log, log, log
	e.Pipeline.Evidence = &evidence.Collector{Kube: kubeClient(), Prom: prom{}, Loki: loki{}, Now: e.Clock.Now, Log: log,
		Cfg: evidence.Config{TargetNamespace: "parking-guardian", KedaNamespace: "keda", KarpenterNamespace: "karpenter", ArgoNamespace: "argocd"}}
	e.Transport.Responses = []any{503} // 불확실 -> 예외 스레드(Slack 출구), 응답 본문에도 비밀
	e.Transport.Body = []byte(`{"message":"` + secretText + `","taskId":"t-1"}`)

	h := &server.Handler{Mgr: e.Mgr, Token: func() string { return "tok" }, Deadline: 8 * time.Second, Log: log,
		Dispatch: func(ev []incident.Event) {
			for _, j := range pipeline.JobsFor(ev) {
				e.Pipeline.Run(e.Ctx, j.StateKey, j.IncidentID)
			}
		}}
	post := func(alerts ...incident.RawAlert) (int, string) {
		b, _ := json.Marshal(map[string]any{"version": "4", "status": "firing", "alerts": alerts})
		req := httptest.NewRequest(http.MethodPost, "/v1/alerts", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	var responses []string
	code, body := post(tk.OOM(tk.Label("description", secretText), tk.Label("summary", secretText)))
	if code != 200 {
		t.Fatal(code, body)
	}
	responses = append(responses, body)
	bad := tk.OOM()
	bad.Status = "firing " + secretText // 잘못된 요청: 400 응답 본문에 입력값이 섞인다
	code, body = post(bad)
	if code != 400 {
		t.Fatal(code, body)
	}
	responses = append(responses, body)
	e.External(tk.StateKey("oom", "inference-worker"), "INC-001", func(s *incident.State) { // L4 가 상세를 담아 예외를 추가한 경우
		s.AddNotice(incident.Notice{ID: "approval_request_failed", Kind: "approval_request_failed", Detail: secretText})
	})
	e.Clock.Advance(11 * time.Minute)
	e.Tick()
	e.Tick()

	if e.Slack.Roots() != 1 || len(e.Transport.Calls()) != 1 || len(e.Summary.Items) != 1 {
		t.Fatalf("모든 출구가 실제로 쓰였는지 확인: slack=%d webhook=%d cw=%d", len(e.Slack.Posts()), len(e.Transport.Calls()), len(e.Summary.Items))
	}
	exits := map[string]string{"logs": logs.String(), "http": strings.Join(responses, "\n")}
	for _, k := range e.Store.Keys() {
		exits["s3:"+k] = e.Raw(k)
	}
	for i, p := range e.Slack.Posts() {
		exits[fmt.Sprintf("slack[%d]", i)] = p.Text
	}
	for i, c := range e.Transport.Calls() {
		exits[fmt.Sprintf("webhook[%d]", i)] = string(c.Body)
	}
	for i, m := range e.Summary.Items {
		b, _ := json.Marshal(m)
		exits[fmt.Sprintf("cloudwatch[%d]", i)] = string(b)
	}
	if len(exits) < 10 || !strings.Contains(exits["logs"], "evidence source failed") {
		t.Fatal("출구 수집이 너무 적다", len(exits))
	}
	for name, text := range exits {
		for _, n := range needles {
			if strings.Contains(text, n) {
				t.Errorf("%s 에 %q 가 남았다", name, n)
			}
		}
	}
}
