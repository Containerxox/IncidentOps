package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

// 2026-12-19 개정 시험: 장애 종류별 수집 범위, 의미 없는 요청 제거, HTTP 5xx 비율, 큐 지표, 노드 메트릭, Loki 범위, 마스킹 순서.

// recKube 는 Kubernetes 호출을 기록한다.
type recKube struct {
	Kube
	mu   sync.Mutex
	deps []string
	logs int
}

func (k *recKube) GetDeployment(ctx context.Context, ns, name string) (*appsv1.Deployment, error) {
	k.mu.Lock()
	k.deps = append(k.deps, name)
	k.mu.Unlock()
	return k.Kube.GetDeployment(ctx, ns, name)
}

func (k *recKube) Deps() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	d := append([]string(nil), k.deps...)
	sort.Strings(d)
	return d
}

// recProm 은 질의를 기록하고 values(질의 이름 일부 -> 결과)로 답한다.
type recProm struct {
	mu     sync.Mutex
	exprs  []string
	answer func(expr string) []Sample
}

func (p *recProm) Query(_ context.Context, expr string) ([]Sample, error) {
	p.mu.Lock()
	p.exprs = append(p.exprs, expr)
	p.mu.Unlock()
	if p.answer != nil {
		return p.answer(expr), nil
	}
	return []Sample{}, nil
}

func (p *recProm) QueryRange(_ context.Context, expr string, _, _ time.Time, _ time.Duration) ([]Series, error) {
	p.mu.Lock()
	p.exprs = append(p.exprs, expr)
	p.mu.Unlock()
	return []Series{}, nil
}

func (p *recProm) Exprs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.exprs...)
}

type recLoki struct {
	mu      sync.Mutex
	queries map[string]int
}

func (l *recLoki) QueryRange(_ context.Context, q string, _, _ time.Time, limit int) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.queries == nil {
		l.queries = map[string]int{}
	}
	l.queries[q] = limit
	if strings.Contains(q, "info|unknown") {
		return []string{`10.0.0.1 - - "GET / HTTP/1.1" 200 512`}, nil
	}
	return []string{`{"level":"error","event":"job_failed"}`}, nil
}

func (l *recLoki) Queries() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]int{}
	for k, v := range l.queries {
		out[k] = v
	}
	return out
}

func relayDeployment() *appsv1.Deployment {
	r := int32(1)
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "relay", Namespace: ns},
		Spec: appsv1.DeploymentSpec{Replicas: &r, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "relay"}}}}
}

func newKubeWith(extra ...runtime.Object) *logKube {
	k := newKube()
	k.KubeClient.Core = fake.NewClientset(append(objects(), extra...)...)
	return k
}

func classState(fc, wl string) *incident.State {
	st := state(fc, wl)
	if fc == "karpenter-limit" {
		st.Key.Namespace = "cluster"
	}
	return st
}

// 12개 장애 종류 × 실제 조회 대상. 없는 Deployment(pipeline, NodePool 이름, 노드 이름)를 조회하지 않는다.
func TestPlanPerClass(t *testing.T) {
	cases := []struct {
		fc, wl string
		deps   []string
	}{
		{"image-pull", "inference-worker", []string{"inference-worker"}},
		{"oom", "inference-worker", []string{"inference-worker"}},
		{"crash", "inference-worker", []string{"inference-worker"}},
		{"not-ready", "inference-worker", []string{"inference-worker"}},
		{"rollout-stalled", "inference-worker", []string{"inference-worker"}},
		{"http-probe", "frontend", []string{"frontend"}},
		{"signal", "backend", []string{"backend"}},
		{"signal", "pipeline", []string{"inference-worker", "relay"}},
		{"keda-max", "inference-worker", []string{"inference-worker"}},
		{"keda-error", "inference-worker", []string{"inference-worker"}},
		{"node-not-ready", "ip-10-0-1-1", nil},
		{"node-pressure", "ip-10-0-1-1", nil},
		{"karpenter-limit", "general", nil},
	}
	for _, c := range cases {
		t.Run(c.fc+"/"+c.wl, func(t *testing.T) {
			k := &recKube{Kube: newKubeWith(relayDeployment())}
			p := &recProm{}
			col := collector(k, p)
			col.Loki = &recLoki{}
			col.Collect(context.Background(), classState(c.fc, c.wl))
			got := k.Deps()
			want := append([]string(nil), c.deps...)
			sort.Strings(want)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("Deployment 조회 %v, 기대 %v", got, want)
			}
			for _, e := range p.Exprs() {
				bad := []string{`deployment="pipeline"`, `(pipeline)-.*`, `(general)-.*`, `(ip-10-0-1-1)-.*`, `namespace="cluster"`}
				for _, b := range bad {
					if strings.Contains(e, b) {
						t.Errorf("의미 없는 질의 %q: %s", b, e)
					}
				}
			}
			q := PlanFor(classState(c.fc, c.wl).Key, ns, PlanOptions{}).Instant
			_, hasRestarts := q["restarts_15m"]
			if hasRestarts != (len(c.deps) > 0) {
				t.Errorf("Deployment 공통 질의는 실제 Deployment 가 있을 때만: %v", hasRestarts)
			}
		})
	}
}

func TestPipelineSignalTargets(t *testing.T) {
	k := &recKube{Kube: newKubeWith(relayDeployment())}
	l := &recLoki{}
	col := collector(k, &recProm{})
	col.Loki = l
	b := col.Collect(context.Background(), state("signal", "pipeline"))
	for _, f := range []string{"deployment.inference-worker", "deployment.relay", "loki_app.inference-worker", "loki_app.relay", "notes"} {
		if _, ok := b.Files[f]; !ok {
			t.Errorf("파일 %s 가 없다: %v", f, b.Names())
		}
	}
	for q := range l.Queries() {
		if strings.Contains(q, `app="backend"`) || strings.Contains(q, `app="pipeline"`) {
			t.Fatal("backend·pipeline 로그는 기본 대상이 아니다", q)
		}
	}
	for _, e := range b.Errors {
		if strings.Contains(e, "pipeline") {
			t.Fatal("pipeline Deployment 없음 오류가 생기면 안 된다", e)
		}
	}
	q := PromQueries("signal", ns, "pipeline")
	for _, name := range []string{"e2e_p95", "e2e_count_5m", "queue_wait_p95", "worker_process_p95", "inference_stage_p95", "relay_publish_delay_p95",
		"queue_messages", "oldest_open_job_age_seconds", "oldest_pending_publish_age_seconds", "jobs_by_status", "worker_messages_rate"} {
		if q[name] == "" {
			t.Errorf("질의 %s 없음", name)
		}
	}
}

func sample(v string, labels ...string) Sample {
	m := map[string]string{}
	for i := 0; i+1 < len(labels); i += 2 {
		m[labels[i]] = labels[i+1]
	}
	return Sample{Metric: m, Value: v}
}

func hasHL(b Bundle, s string) bool {
	for _, h := range b.Highlights {
		if strings.Contains(h, s) {
			return true
		}
	}
	return false
}

func TestKedaQueueEvidence(t *testing.T) {
	q := PromQueries("keda-max", ns, "inference-worker")
	for _, name := range []string{"queue_messages", "queue_depth_age_seconds", "oldest_open_job_age_seconds", "queue_wait_p95", "jobs_by_status",
		"worker_messages_rate", "hpa_current", "hpa_max", "ready_replicas", "available_replicas", "spec_replicas",
		"scaler_value", "scaler_active", "scaler_latency_seconds", "scaler_errors_15m", "object_errors_15m", "sqs_api_errors_15m"} {
		if q[name] == "" {
			t.Errorf("질의 %s 없음", name)
		}
	}
	if !strings.Contains(q["queue_messages"], "pg_queue_messages") || strings.Contains(strings.Join(values(q), " "), "ApproximateAgeOfOldestMessage") {
		t.Fatal("실제로 있는 메트릭만 쓴다(SQS 메시지 나이는 Prometheus 에 없다)")
	}
	p := &recProm{answer: func(e string) []Sample {
		switch {
		case strings.Contains(e, "pg_queue_messages)"):
			return []Sample{sample("12", "queue", "main", "state", "visible"), sample("3", "queue", "main", "state", "not_visible"), sample("1", "queue", "dlq", "state", "visible")}
		case strings.Contains(e, "pg_oldest_open_job_age_seconds"):
			return []Sample{sample("340")}
		case strings.Contains(e, "status_current_replicas"):
			return []Sample{sample("2")}
		case strings.Contains(e, "spec_max_replicas"):
			return []Sample{sample("2")}
		case strings.Contains(e, "replicas_ready"):
			return []Sample{sample("2")}
		case strings.Contains(e, "pg_queue_depth_last_success"):
			return []Sample{sample("400")}
		}
		return []Sample{}
	}}
	b := collector(newKube(), p).Collect(context.Background(), state("keda-max", "inference-worker"))
	for _, s := range []string{"main 대기 12", "main 처리 중(in-flight) 3", "dlq 대기 1", "가장 오래된 미완료 작업 340초(DB 기준. SQS 가장 오래된 메시지 나이와 다른 지표)",
		"Worker HPA 2/2, Ready 2", "큐 깊이 측정이 400초 전"} {
		if !hasHL(b, s) {
			t.Errorf("요약 %q 없음: %v", s, b.Highlights)
		}
	}
}

func values(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// 0 으로 나누기 방지(분모 > 0), 5xx 없는 route 는 비율 0, 감지 규칙과 같은 조건(healthz·readyz 제외), 표본 부족 표시.
func TestHttp5xxRatio(t *testing.T) {
	q := PromQueries("signal", ns, "backend")
	for name, e := range q {
		if strings.Contains(name, "route_") || strings.Contains(name, "overall_") {
			if !strings.Contains(e, `route!~".*/(healthz|readyz)"`) || !strings.Contains(e, `namespace="parking-guardian"`) {
				t.Errorf("%s 가 감지 규칙 조건과 다르다: %s", name, e)
			}
		}
	}
	if !strings.Contains(q["route_5xx_ratio"], "> 0)") || !strings.Contains(q["route_5xx_ratio"], " or ") || !strings.Contains(q["overall_5xx_ratio"], "> 0)") {
		t.Fatal("분모 0 방지와 5xx 없는 route 의 0 비율", q["route_5xx_ratio"])
	}
	if strings.Contains(q["route_5xx_rate"], " / ") {
		t.Fatal("5xx 요청률은 비율과 따로 둔다")
	}
	p := &recProm{answer: func(e string) []Sample {
		switch {
		case strings.HasPrefix(e, "sum by (route) (increase(") && strings.Contains(e, `status=~"5.."`):
			return []Sample{sample("30", "route", "/api/v1/a"), sample("1", "route", "/api/v1/b")}
		case strings.HasPrefix(e, "sum by (route) (increase("):
			return []Sample{sample("100", "route", "/api/v1/a"), sample("3", "route", "/api/v1/b"), sample("0", "route", "/api/v1/c")}
		case strings.HasPrefix(e, "sum(increase(") && strings.Contains(e, `status=~"5.."`):
			return []Sample{sample("31")}
		case strings.HasPrefix(e, "sum(increase("):
			return []Sample{sample("103")}
		case strings.HasPrefix(e, "sum(rate(") && strings.Contains(e, " / "):
			return []Sample{sample("0.30097")}
		case strings.HasPrefix(e, "sum(rate("):
			return []Sample{sample("0.343")}
		}
		return []Sample{}
	}}
	b := collector(newKube(), p).Collect(context.Background(), state("signal", "backend"))
	for _, s := range []string{"5xx 31 / 전체 103건, 0.34 req/s, 비율 30.1%", "route /api/v1/a: 5xx 30 / 100건 (30.0%)", "route /api/v1/b: 5xx 1 / 3건 (표본 부족, 기준 20건)"} {
		if !hasHL(b, s) {
			t.Errorf("요약 %q 없음: %v", s, b.Highlights)
		}
	}
	for _, h := range b.Highlights {
		if strings.Contains(h, "NaN") || strings.Contains(h, "Inf") || strings.Contains(h, "/api/v1/c") {
			t.Fatal(h)
		}
	}
	// 요청이 전혀 없으면 비율을 만들지 않는다
	p0 := &recProm{answer: func(e string) []Sample {
		if strings.HasPrefix(e, "sum(increase(") || strings.HasPrefix(e, "sum(rate(") && !strings.Contains(e, " / ") {
			return []Sample{sample("0")}
		}
		return []Sample{}
	}}
	b = collector(newKube(), p0).Collect(context.Background(), state("signal", "backend"))
	if !hasHL(b, "HTTP 요청 없음(최근 5분)") || hasHL(b, "%") {
		t.Fatal(b.Highlights)
	}
}

func TestNodeMetricsAndJournalFlag(t *testing.T) {
	q := PromQueries("node-not-ready", "cluster", "ip-10-0-1-1")
	for _, name := range []string{"node_memory_available_bytes", "node_memory_total_bytes", "node_root_fs_avail_bytes", "node_root_fs_size_bytes", "node_oom_kills_30m"} {
		if !strings.Contains(q[name], `node_uname_info{nodename="ip-10-0-1-1"}`) {
			t.Errorf("%s 는 nodename 으로 연결한다: %s", name, q[name])
		}
	}
	l := &recLoki{}
	col := collector(newKube(), &recProm{})
	col.Loki = l
	b := col.Collect(context.Background(), state("node-not-ready", "ip-10-0-1-1"))
	if len(l.Queries()) != 0 || !strings.Contains(dump(b), "I8") {
		t.Fatal("I8 전에는 journal 을 질의하지 않고 이유를 남긴다", l.Queries())
	}
	col.Cfg.NodeJournal = true
	b = col.Collect(context.Background(), state("node-not-ready", "ip-10-0-1-1"))
	want := `{namespace="node-journal", level=~"error|warn"} | node="ip-10-0-1-1"`
	if _, ok := l.Queries()[want]; !ok {
		t.Fatal(l.Queries())
	}
	if _, ok := b.Files["loki_node_journal"]; !ok || strings.Contains(dump(b), "I8(단계 10) 적용 전") {
		t.Fatal(b.Names())
	}
}

// error·warn 을 먼저 확보하고 info·unknown(nginx 접근 로그, Worker 작업 처리 과정)도 맥락으로 남긴다.
func TestLokiPriorityAndContext(t *testing.T) {
	l := &recLoki{}
	col := collector(newKube(), &recProm{})
	col.Loki = l
	b := col.Collect(context.Background(), state("http-probe", "frontend"))
	qs := l.Queries()
	if qs[`{namespace="parking-guardian", app="frontend", level=~"error|warn"}`] != 100 || qs[`{namespace="parking-guardian", app="frontend", level=~"info|unknown"}`] != 100 {
		t.Fatal(qs)
	}
	la, _ := b.Files["loki_app"].(map[string]any)
	ctxPart, _ := la["context"].(map[string]any)
	if la["priority"] == nil || ctxPart == nil || !strings.Contains(dump(b), `GET / HTTP/1.1`) {
		t.Fatal(la)
	}
	for q := range qs {
		if strings.Contains(q, "debug") {
			t.Fatal("debug 는 받지 않는다", q)
		}
	}
}

// 요청 5: 마스킹한 뒤 자른다. 먼저 자르면 키 일부가 규칙에 걸리지 않고 남는다. 로그에도 원본 오류를 넘기지 않는다.
func TestCallMasksBeforeCutAndLogs(t *testing.T) {
	var buf bytes.Buffer
	key := "AKIAABCDEFGHIJKLMNOP"
	p := fakeProm{instant: func(context.Context, string) ([]Sample, error) {
		return nil, errors.New(strings.Repeat("x", 190) + " " + key + " password=pp9")
	}}
	col := collector(newKube(), p)
	col.Log = slog.New(slog.NewJSONHandler(&buf, nil)) // 마스킹 Handler 를 일부러 끈다: 호출 지점의 마스킹만으로 안전해야 한다
	b := col.Collect(context.Background(), state("crash", "inference-worker"))
	out := strings.Join(b.Errors, "\n") + buf.String()
	for _, s := range []string{"AKIAABCDE", "pp9"} {
		if strings.Contains(out, s) {
			t.Fatalf("%q 가 남았다", s)
		}
	}
	if !strings.Contains(buf.String(), "evidence source failed") {
		t.Fatal("로그가 남아야 한다")
	}
}

// appObj 는 Argo Application 이다. hist 는 (revision, deployedAt) 쌍을 오래된 것부터 준다.
func appObj(sync, rev, health string, hist ...string) *unstructured.Unstructured {
	h := []any{}
	for i := 0; i+1 < len(hist); i += 2 {
		h = append(h, map[string]any{"revision": hist[i], "deployedAt": hist[i+1]})
	}
	return crd(schema.GroupVersionKind{Group: "argoproj.io", Version: "v1alpha1", Kind: "Application"}, "argocd", "parking-guardian", map[string]any{
		"status": map[string]any{"sync": map[string]any{"status": sync, "revision": rev}, "health": map[string]any{"status": health}, "history": h}})
}

func recoveryKube(app *unstructured.Unstructured, objs ...runtime.Object) *KubeClient {
	var dyn *dynfake.FakeDynamicClient
	if app != nil {
		dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{GVRApplication: "ApplicationList"}, app)
	} else {
		dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{GVRApplication: "ApplicationList"})
	}
	return &KubeClient{Core: fake.NewClientset(objs...), Dynamic: dyn}
}

func workerDep(gen, observed int64, updated, available int32) *appsv1.Deployment {
	r := int32(1)
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "inference-worker", Namespace: ns, Generation: gen},
		Spec: appsv1.DeploymentSpec{Replicas: &r, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "inference-worker"}}},
		Status: appsv1.DeploymentStatus{ObservedGeneration: observed, UpdatedReplicas: updated, AvailableReplicas: available,
			Conditions: []appsv1.DeploymentCondition{{Type: "Progressing", Status: corev1.ConditionTrue, Reason: "NewReplicaSetAvailable",
				LastUpdateTime: metav1.NewTime(t0.Add(25 * time.Minute))}}}}
}

// workerPod 는 created 에 만들어지고 readyAt 에 Ready 가 된(readyAt 이 0 이면 Ready 아님) Pod 다.
func workerPod(name, uid string, created, readyAt time.Duration) *corev1.Pod {
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, UID: uidOf(uid), Labels: map[string]string{"app": "inference-worker", "pod-template-hash": "abc12"},
		CreationTimestamp: metav1.NewTime(t0.Add(created)), OwnerReferences: ownedBy("ReplicaSet", "inference-worker-abc12")}}
	st := corev1.ConditionFalse
	if readyAt > 0 {
		st = corev1.ConditionTrue
	}
	p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: st, LastTransitionTime: metav1.NewTime(t0.Add(readyAt))}}
	return p
}

func ownedBy(kind, name string) []metav1.OwnerReference {
	yes := true
	return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: uidOf("uid-" + name), Controller: &yes}}
}

// Pod 삭제: 명령 성공(실행 시각)과 실제 재생성·Ready 를 구분한다.
func TestRecoveryPodDeleteNeedsNewReadyPod(t *testing.T) {
	st := state("oom", "inference-worker")
	st.LastAction = &incident.LastAction{ActionID: "a", Kind: "pod_delete", Status: "executed", ExecutedAt: incident.TS(t0.Add(10 * time.Minute)), PodUID: "uid-old"}
	col := collector(newKube(), &recProm{})
	cases := []struct {
		name string
		objs []runtime.Object
		want string // 비어 있으면 적용
	}{
		{"삭제한 Pod 가 아직 있음", []runtime.Object{workerDep(1, 1, 1, 1), workerPod("old", "uid-old", 0, time.Minute)}, "삭제한 Pod 가 아직 남아 있다"},
		{"실행 전 Pod 만 있음", []runtime.Object{workerDep(1, 1, 1, 1), workerPod("other", "uid-2", 5*time.Minute, 6*time.Minute)}, "새로 만들어진 Ready Pod 없음"},
		{"새 Pod 가 Ready 아님", []runtime.Object{workerDep(1, 1, 1, 0), workerPod("new", "uid-3", 11*time.Minute, 0)}, "Pod 재생성 대기"},
		{"Deployment 는 정상인데 새 Pod 가 Ready 아님", []runtime.Object{workerDep(1, 1, 1, 1), workerPod("new", "uid-3", 11*time.Minute, 0)}, "새로 만들어진 Ready Pod 없음"},
		{"새 Pod Ready", []runtime.Object{workerDep(1, 1, 1, 1), workerPod("new", "uid-3", 11*time.Minute, 13*time.Minute)}, ""},
	}
	for _, c := range cases {
		col.Kube = recoveryKube(nil, c.objs...)
		ok, at, d, err := col.Applied(context.Background(), st)
		if err != nil {
			t.Fatal(c.name, err)
		}
		if c.want == "" {
			if !ok || !at.Equal(t0.Add(13*time.Minute)) {
				t.Fatal(c.name, "적용 시각은 새 Pod 가 Ready 가 된 시각", ok, at)
			}
			continue
		}
		if ok || !strings.Contains(d, c.want) {
			t.Fatal(c.name, ok, d)
		}
	}
	col.Kube = recoveryKube(nil)
	if _, _, _, err := col.Applied(context.Background(), st); !errors.Is(err, ErrUncertain) {
		t.Fatal("Deployment 가 없으면 판단 불가", err)
	}
	nodeSt := state("node-not-ready", "ip-10-0-1-1.ec2.internal")
	nodeSt.LastAction = st.LastAction
	if _, _, _, err := col.Applied(context.Background(), nodeSt); !errors.Is(err, ErrUncertain) {
		t.Fatal("노드 장애에는 Pod 재생성 기준이 없다", err)
	}
}

// PR 병합: 병합 시점, 과거 배포 이력, 현재 Sync 상태·Revision, 롤링 업데이트를 구분한다.
func TestRecoveryMergeUsesCurrentSyncAndRevision(t *testing.T) {
	st := state("oom", "inference-worker")
	st.LastAction = &incident.LastAction{ActionID: "a", Kind: "pr_merge", Status: "executed", ExecutedAt: incident.TS(t0.Add(10 * time.Minute)), MergeSHA: "m1", ArgoApp: "parking-guardian"}
	done := workerDep(3, 3, 1, 1)
	cases := []struct {
		name string
		app  *unstructured.Unstructured
		dep  *appsv1.Deployment
		want string // "" = 적용, "!" 로 시작하면 ErrUncertain
	}{
		{"병합만 됨", appObj("Synced", "old", "Healthy", "old", "2026-12-19T02:00:00Z"), done, "동기화하지 않음"},
		{"Revision 은 m1 이지만 OutOfSync", appObj("OutOfSync", "m1", "Healthy", "old", "2026-12-19T02:00:00Z"), done, "동기화 진행 중"},
		{"Synced 인데 history 기록 전", appObj("Synced", "m1", "Healthy", "old", "2026-12-19T02:00:00Z"), done, "배포 기록이 아직 없음"},
		{"동기화 뒤 롤링 진행 중", appObj("Synced", "m1", "Progressing", "old", "x", "m1", "2026-12-19T03:20:00Z"), workerDep(3, 2, 0, 1), "롤링 업데이트 진행 중"},
		{"m1 배포 뒤 m2 배포", appObj("Synced", "m2", "Healthy", "m1", "2026-12-19T03:20:00Z", "m2", "2026-12-19T03:30:00Z"), done, "!다른 Revision m2"},
		{"m1 배포 뒤 다른 커밋으로 동기화 중", appObj("OutOfSync", "m3", "Healthy", "m1", "2026-12-19T03:20:00Z"), done, "!다른 Revision m3"},
		{"Argo 앱 없음", nil, done, "!Argo 앱 parking-guardian 없음"},
		{"적용", appObj("Synced", "m1", "Healthy", "old", "x", "m1", "2026-12-19T03:20:00Z"), done, ""},
	}
	col := collector(newKube(), &recProm{})
	for _, c := range cases {
		col.Kube = recoveryKube(c.app, c.dep)
		ok, at, d, err := col.Applied(context.Background(), st)
		switch {
		case c.want == "":
			if !ok || err != nil || !at.Equal(t0.Add(25*time.Minute)) {
				t.Fatal(c.name, "롤아웃 완료 시각", ok, at, err)
			}
		case strings.HasPrefix(c.want, "!"):
			if ok || !errors.Is(err, ErrUncertain) || !strings.Contains(err.Error(), c.want[1:]) {
				t.Fatal(c.name, ok, err)
			}
		default:
			if ok || err != nil || !strings.Contains(d, c.want) {
				t.Fatal(c.name, ok, d, err)
			}
		}
	}
	// Deployment 를 확인하지 않는 앱(예: KEDA 설정)은 Synced 에 더해 Health 가 Healthy 여야 한다.
	st.LastAction.ArgoApp = "platform"
	platform := func(health string) *unstructured.Unstructured {
		a := appObj("Synced", "m1", health, "m1", "2026-12-19T03:20:00Z")
		a.SetName("platform")
		return a
	}
	col.Kube = recoveryKube(platform("Degraded"))
	if ok, _, d, err := col.Applied(context.Background(), st); ok || err != nil || !strings.Contains(d, "Health=Degraded") {
		t.Fatal(ok, d, err)
	}
	col.Kube = recoveryKube(platform("Healthy"))
	if ok, at, _, err := col.Applied(context.Background(), st); !ok || err != nil || !at.Equal(incident.ParseTime("2026-12-19T03:20:00Z")) {
		t.Fatal("Synced·Healthy 면 동기화 시각 기준", ok, at, err)
	}
}

// 알림 조회는 검증된 사건 키를 쓴다. 다른 워크로드의 같은 장애를 현재 사건으로 판단하지 않는다.
func TestAlertsQueryUsesIncidentKey(t *testing.T) {
	st := state("oom", "inference-worker")
	st.Labels = map[string]string{"alertname": "IO-oom", "namespace": "other-ns", "workload": "relay", "fault_class": "crash"} // 키와 다른 라벨
	q := AlertsQuery(st)
	if q != `ALERTS{alertstate="firing",alertname="IO-oom",fault_class="oom",namespace="parking-guardian",workload="inference-worker"}` {
		t.Fatal(q)
	}
	fresh := func(expr string) []Sample {
		if expr == RuleFreshnessQuery {
			return []Sample{sample("30")}
		}
		return nil
	}
	// Prometheus 가 relay 의 같은 장애만 firing: 현재 사건은 firing 이 아니다(결과 라벨도 다시 대조).
	other := &recProm{answer: func(expr string) []Sample {
		if expr == RuleFreshnessQuery {
			return []Sample{sample("30")}
		}
		return []Sample{sample("1", "alertname", "IO-oom", "namespace", ns, "workload", "relay", "fault_class", "oom")}
	}}
	if f, err := collector(newKube(), other).Firing(context.Background(), st); f || err != nil {
		t.Fatal("다른 워크로드의 알림", f, err)
	}
	same := &recProm{answer: func(expr string) []Sample {
		if expr == RuleFreshnessQuery {
			return []Sample{sample("30")}
		}
		return []Sample{sample("1", "alertname", "IO-oom", "namespace", ns, "workload", "inference-worker", "fault_class", "oom")}
	}}
	if f, err := collector(newKube(), same).Firing(context.Background(), st); !f || err != nil {
		t.Fatal(f, err)
	}
	if f, err := collector(newKube(), &recProm{answer: fresh}).Firing(context.Background(), st); f || err != nil {
		t.Fatal("규칙이 평가되고 있고 결과가 없으면 firing 아님", f, err)
	}
}

// Prometheus 결과가 없거나 불확실하면 정상으로 단정하지 않는다(규칙 평가 지표 없음·오래됨·조회 실패).
func TestFiringUncertainWithoutRuleEvaluation(t *testing.T) {
	st := state("oom", "inference-worker")
	if !strings.Contains(RuleFreshnessQuery, `rule_group=~".*;incidentops\\.faults"`) {
		t.Fatal(RuleFreshnessQuery)
	}
	if _, err := collector(newKube(), &recProm{}).Firing(context.Background(), st); !errors.Is(err, ErrUncertain) {
		t.Fatal("평가 지표 없음", err)
	}
	stale := &recProm{answer: func(string) []Sample { return []Sample{sample("900")} }}
	if _, err := collector(newKube(), stale).Firing(context.Background(), st); !errors.Is(err, ErrUncertain) {
		t.Fatal("15분 동안 평가 없음", err)
	}
	down := fakeProm{instant: func(context.Context, string) ([]Sample, error) { return nil, errors.New("connection refused") }}
	if _, err := collector(newKube(), down).Firing(context.Background(), st); err == nil || errors.Is(err, ErrUncertain) {
		t.Fatal("조회 실패는 오류(일시적)", err)
	}
}

func TestFileOrderGroupsByBaseName(t *testing.T) {
	k := &recKube{Kube: newKubeWith(relayDeployment())}
	col := collector(k, &recProm{})
	col.Cfg.TotalMaxBytes = 4000 // 작은 한도: 기본 이름 순서(alert, notes, deployment.*)가 로그보다 먼저 남는다
	b := col.Collect(context.Background(), state("signal", "pipeline"))
	if _, ok := b.Files["alert"]; !ok {
		t.Fatal(b.Names())
	}
	raw, _ := json.Marshal(b.Errors)
	if !strings.Contains(string(raw), "loki_app") {
		t.Fatal("로그가 먼저 빠진다", string(raw))
	}
}

func uidOf(s string) types.UID { return types.UID(s) }
