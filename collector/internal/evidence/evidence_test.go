package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

const ns = "parking-guardian"

var t0 = time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)

// 민감 값: 증거 어디에도 나오면 안 된다
var secrets = []string{"plaintext-db-pass", "DB_PASSWORD", "db-credentials", "--api-key=argsecret", "probe-exec-secret",
	"X-Probe-Auth", "last-applied-secret", "pull-secret-name", "secret-volume-name", "https://sqs.example/queue-url", "helm-values-secret"}

func container() corev1.Container {
	return corev1.Container{
		Name: "inference-worker", Image: "repo/worker:1",
		Env:           []corev1.EnvVar{{Name: "DB_PASSWORD", Value: "plaintext-db-pass"}},
		EnvFrom:       []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "db-credentials"}}}},
		Args:          []string{"--api-key=argsecret"},
		Resources:     corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("512Mi")}},
		LivenessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"sh", "-c", "probe-exec-secret"}}}, PeriodSeconds: 10},
		ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/healthz", Port: intstr.FromInt32(8080),
			HTTPHeaders: []corev1.HTTPHeader{{Name: "X-Probe-Auth", Value: "x"}}}}},
		VolumeMounts: []corev1.VolumeMount{{Name: "secret-volume-name", MountPath: "/s"}},
	}
}

func objects() []runtime.Object {
	podSpec := corev1.PodSpec{NodeName: "ip-10-0-1-1", Containers: []corev1.Container{container()},
		ImagePullSecrets: []corev1.LocalObjectReference{{Name: "pull-secret-name"}},
		Volumes:          []corev1.Volume{{Name: "secret-volume-name", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "db-credentials"}}}}}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "inference-worker-7d9f-abc", Namespace: ns, UID: "u-1", Labels: map[string]string{"app": "inference-worker"},
			Annotations: map[string]string{"kubectl.kubernetes.io/last-applied-configuration": "last-applied-secret"}},
		Spec: podSpec,
		Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{
			Name: "inference-worker", Ready: false, RestartCount: 4, Image: "repo/worker:1",
			State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: "back-off"}},
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137}},
		}}},
	}
	other := pod.DeepCopy()
	other.Name, other.UID, other.Spec.NodeName = "other-pod", "u-2", "ip-10-0-9-9"
	other.Labels = map[string]string{"app": "backend"}
	other.Status.ContainerStatuses[0].Ready, other.Status.ContainerStatuses[0].RestartCount = true, 0
	other.Status.ContainerStatuses[0].State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	other.Status.ContainerStatuses[0].LastTerminationState = corev1.ContainerState{}
	replicas := int32(1)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "inference-worker", Namespace: ns,
			Annotations: map[string]string{"deployment.kubernetes.io/revision": "7", "kubectl.kubernetes.io/last-applied-configuration": "last-applied-secret"}},
		Spec: appsv1.DeploymentSpec{Replicas: &replicas, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "inference-worker"}},
			Template: corev1.PodTemplateSpec{Spec: podSpec}},
		Status: appsv1.DeploymentStatus{Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionFalse, Reason: "MinimumReplicasUnavailable"}}},
	}
	ev := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "e1", Namespace: ns}, Type: "Warning", Reason: "BackOff",
		Message: "Back-off restarting failed container, token=abc123", Count: 3, LastTimestamp: metav1.NewTime(t0.Add(-2 * time.Minute)),
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "inference-worker-7d9f-abc"}}
	unrelated := &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "e2", Namespace: ns}, Type: "Warning", Reason: "Other",
		Message: "unrelated", InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "other-pod"}}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "ip-10-0-1-1", Labels: map[string]string{"topology.kubernetes.io/zone": "ap-northeast-2a", "secret-label": "no"}},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Reason: "KubeletNotReady"}}}}
	return []runtime.Object{pod, other, dep, ev, unrelated, node}
}

func crd(gvk schema.GroupVersionKind, namespace, name string, body map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: body}
	u.SetGroupVersionKind(gvk)
	u.SetNamespace(namespace)
	u.SetName(name)
	return u
}

// logKube 는 로그 내용을 바꿀 수 있게 PodLog 만 덮어쓴다(fake clientset 의 로그는 고정 문자열이다).
type logKube struct {
	*KubeClient
	mu    sync.Mutex
	calls []bool
	log   func(previous bool) string
}

func (k *logKube) PodLog(_ context.Context, _, _, _ string, previous bool, _, _ int64) (string, error) {
	k.mu.Lock()
	k.calls = append(k.calls, previous)
	k.mu.Unlock()
	return k.log(previous), nil
}

func newKube() *logKube {
	scheme := runtime.NewScheme()
	app := crd(schema.GroupVersionKind{Group: "argoproj.io", Version: "v1alpha1", Kind: "Application"}, "argocd", "parking-guardian", map[string]any{
		"spec": map[string]any{"source": map[string]any{"helm": map[string]any{"values": "helm-values-secret"}}},
		"status": map[string]any{"sync": map[string]any{"status": "Synced", "revision": "abc123"}, "health": map[string]any{"status": "Degraded"},
			"history": []any{map[string]any{"revision": "abc123", "deployedAt": "2026-12-19T02:50:00Z"}}}})
	so := crd(schema.GroupVersionKind{Group: "keda.sh", Version: "v1alpha1", Kind: "ScaledObject"}, ns, "inference-worker", map[string]any{
		"spec": map[string]any{"minReplicaCount": int64(0), "maxReplicaCount": int64(3),
			"triggers": []any{map[string]any{"type": "aws-sqs-queue", "metadata": map[string]any{"queueURL": "https://sqs.example/queue-url"}}}},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Active", "status": "True"}}}})
	pool := crd(schema.GroupVersionKind{Group: "karpenter.sh", Version: "v1", Kind: "NodePool"}, "", "general", map[string]any{
		"spec": map[string]any{"limits": map[string]any{"cpu": "8"}}, "status": map[string]any{"resources": map[string]any{"cpu": "8"}}})
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		GVRApplication: "ApplicationList", GVRScaledObject: "ScaledObjectList", GVRNodePool: "NodePoolList"}, app, so, pool)
	return &logKube{KubeClient: &KubeClient{Core: fake.NewClientset(objects()...), Dynamic: dyn},
		log: func(previous bool) string {
			if previous {
				return "Traceback ... MemoryError\nX-Device-Key: deadbeef1234\n"
			}
			return "starting\n"
		}}
}

type fakeProm struct {
	instant func(ctx context.Context, expr string) ([]Sample, error)
	ranged  func(ctx context.Context, expr string) ([]Series, error)
}

func (p fakeProm) Query(ctx context.Context, expr string) ([]Sample, error) {
	if p.instant != nil {
		return p.instant(ctx, expr)
	}
	return []Sample{}, nil
}

func (p fakeProm) QueryRange(ctx context.Context, expr string, _, _ time.Time, _ time.Duration) ([]Series, error) {
	if p.ranged != nil {
		return p.ranged(ctx, expr)
	}
	return []Series{}, nil
}

type fakeLoki struct{}

func (fakeLoki) QueryRange(context.Context, string, time.Time, time.Time, int) ([]string, error) {
	return []string{`{"level":"error","msg":"password=lokipass"}`}, nil
}

func collector(k Kube, p Prom) *Collector {
	return &Collector{Kube: k, Prom: p, Loki: fakeLoki{}, Now: func() time.Time { return t0 },
		Cfg: Config{TargetNamespace: ns, KedaNamespace: "keda", KarpenterNamespace: "karpenter", ArgoNamespace: "argocd",
			ConfigRepoURL: "https://github.com/Containerxox/Parking-guardian-config"}}
}

func state(fc, wl string) *incident.State {
	k := incident.Key{Environment: "dev", Cluster: "pg-dev", Namespace: ns, Workload: wl, FaultClass: fc}
	if incident.IsNodeClass(fc) {
		k.Namespace = "cluster"
	}
	return incident.NewState(k, "INC-001", []incident.Alert{{Fingerprint: "f", Status: "firing",
		Labels: map[string]string{"alertname": "IO-" + fc, "severity": "critical"}}}, t0)
}

func dump(b Bundle) string {
	s, _ := json.Marshal(b.Files)
	return string(s)
}

// 요청 7: Kubernetes API 로 받은 전체 객체에는 env 등이 있지만, 증거로 저장되는 것은 요약뿐이다.
func TestWorkloadScopeAndNoSensitiveFields(t *testing.T) {
	k := newKube()
	b := collector(k, fakeProm{}).Collect(context.Background(), state("oom", "inference-worker"))
	for _, f := range []string{"alert", "deployment", "pods", "events", "logs", "metrics", "changes", "loki_app"} {
		if _, ok := b.Files[f]; !ok {
			t.Errorf("파일 %s 가 없다", f)
		}
	}
	d := dump(b)
	for _, s := range secrets {
		if strings.Contains(d, s) {
			t.Errorf("증거에 민감 값 %q 가 저장됐다", s)
		}
	}
	if !strings.Contains(d, `"512Mi"`) || !strings.Contains(d, `"/healthz"`) || !strings.Contains(d, `"exec"`) {
		t.Error("진단에 필요한 값(limit, probe 형태)은 남아야 한다")
	}
	if len(k.calls) != 2 { // current + previous (재시작한 컨테이너)
		t.Fatal("로그 호출", k.calls)
	}
	ok := false
	for _, h := range b.Highlights {
		ok = ok || strings.Contains(h, "OOMKilled")
	}
	if !ok {
		t.Fatal(b.Highlights)
	}
	if !strings.Contains(d, "/commit/abc123") || strings.Contains(d, "unrelated") || strings.Contains(d, "other-pod") {
		t.Fatal("Argo 커밋 링크·다른 Pod 이벤트 제외", d)
	}
}

func TestEvidenceMasked(t *testing.T) {
	b := collector(newKube(), fakeProm{}).Collect(context.Background(), state("oom", "inference-worker"))
	d := dump(b)
	for _, s := range []string{"deadbeef1234", "token=abc123", "lokipass"} {
		if strings.Contains(d, s) {
			t.Errorf("%q 가 마스킹되지 않았다", s)
		}
	}
	if !strings.Contains(d, "abc123") {
		t.Error("커밋 SHA 는 남는다")
	}
}

func TestPartialFailureRecorded(t *testing.T) {
	p := fakeProm{instant: func(context.Context, string) ([]Sample, error) {
		return nil, errors.New("connection refused to http://prom:9090 password=pp")
	}}
	b := collector(newKube(), p).Collect(context.Background(), state("oom", "inference-worker"))
	if _, ok := b.Files["deployment"]; !ok {
		t.Fatal("다른 소스는 계속 수집한다")
	}
	found := false
	for _, e := range b.Errors {
		found = found || strings.HasPrefix(e, "prom:")
		if strings.Contains(e, "password=pp") {
			t.Fatal("오류 문구도 마스킹한다", e)
		}
	}
	if !found {
		t.Fatal(b.Errors)
	}
}

func TestKedaScaledObjectWithoutTriggerMetadata(t *testing.T) {
	b := collector(newKube(), fakeProm{}).Collect(context.Background(), state("keda-max", "inference-worker"))
	so, _ := json.Marshal(b.Files["scaledobject"])
	if !strings.Contains(string(so), `"maxReplicaCount":3`) || strings.Contains(string(so), "queue-url") || !strings.Contains(string(so), "aws-sqs-queue") {
		t.Fatal(string(so))
	}
	if _, ok := b.Files["loki_keda"]; !ok {
		t.Fatal("KEDA 로그")
	}
}

func TestNodeScope(t *testing.T) {
	b := collector(newKube(), fakeProm{}).Collect(context.Background(), state("node-not-ready", "ip-10-0-1-1"))
	d := dump(b)
	if _, ok := b.Files["deployment"]; ok || !strings.Contains(d, "inference-worker-7d9f-abc") || strings.Contains(d, "other-pod") ||
		strings.Contains(d, "secret-label") || !strings.Contains(d, "ap-northeast-2a") {
		t.Fatal(d)
	}
	b = collector(newKube(), fakeProm{}).Collect(context.Background(), state("node-pressure", "ip-missing"))
	found := false
	for _, e := range b.Errors {
		found = found || strings.Contains(e, "node: ip-missing 없음")
	}
	if !found {
		t.Fatal(b.Errors)
	}
}

func TestKarpenterScope(t *testing.T) {
	b := collector(newKube(), fakeProm{}).Collect(context.Background(), state("karpenter-limit", "general"))
	d := dump(b)
	if !strings.Contains(d, `"nodepools"`) && !strings.Contains(d, `"general"`) {
		t.Fatal(d)
	}
	if _, ok := b.Files["changes"].(map[string]any)["karpenter-config"]; ok {
		t.Fatal("fake 에 없는 앱은 비어 있다")
	}
}

func TestPromQueriesPerClass(t *testing.T) {
	if _, ok := PromQueries("oom", ns, "inference-worker")["memory_limit"]; !ok {
		t.Fatal("oom")
	}
	if !strings.Contains(PromQueries("http-probe", ns, "frontend")["probe_success"], "probe_success") {
		t.Fatal("http-probe")
	}
	// 개정: 노드 조건 2개 + node-exporter 메모리·루트 디스크·커널 OOM 5개(이전 기대값 2)
	if q := PromQueries("node-pressure", "cluster", "n1"); len(q) != 7 {
		t.Fatal(q)
	}
	if RangeQueries("crash", ns, "x") != nil || len(RangeQueries("oom", ns, "x")) != 2 || len(RangeQueries("oom", ns, "inference-worker")) != 3 { // C4: 처리량 1개 추가
		t.Fatal("range 질의는 oom 만")
	}
}

// 요청 3: OOM 은 query_range 로 메모리 사용량과 limit 의 시간별 추이를 남기고, 최대 사용률을 요약한다.
func TestOOMMemoryTrend(t *testing.T) {
	var exprs []string
	var mu sync.Mutex
	p := fakeProm{ranged: func(_ context.Context, expr string) ([]Series, error) {
		mu.Lock()
		exprs = append(exprs, expr)
		mu.Unlock()
		m := map[string]string{"pod": "inference-worker-7d9f-abc", "container": "inference-worker"}
		if strings.Contains(expr, "pg_worker_messages_total") { // C4
			return []Series{}, nil
		}
		if strings.Contains(expr, "resource_limits") {
			return []Series{{Metric: m, Values: [][2]any{{1.0, "536870912"}, {2.0, "536870912"}}}}, nil
		}
		return []Series{{Metric: m, Values: [][2]any{{1.0, "209715200"}, {2.0, "503316480"}, {3.0, "NaN"}}}}, nil
	}}
	b := collector(newKube(), p).Collect(context.Background(), state("oom", "inference-worker"))
	mr, ok := b.Files["metrics_range"].(map[string]any)
	if !ok || len(exprs) != 3 { // 메모리 2 + 처리량 1(C4)
		t.Fatal(b.Files["metrics_range"], exprs)
	}
	series := mr["series"].(map[string]any)
	if _, ok := series["memory_working_set"]; !ok || mr["step"] != "30s" || mr["window"] != "30m0s" {
		t.Fatal(mr)
	}
	found := false
	for _, h := range b.Highlights {
		found = found || strings.Contains(h, "최대 480Mi / limit 512Mi (94%)")
	}
	if !found {
		t.Fatal(b.Highlights)
	}
	b = collector(newKube(), p).Collect(context.Background(), state("crash", "inference-worker"))
	if _, ok := b.Files["metrics_range"]; ok {
		t.Fatal("oom 외에는 추이를 모으지 않는다(범위 유지)")
	}
}

func TestSizeLimits(t *testing.T) {
	k := newKube()
	k.log = func(bool) string { return strings.Repeat("x", 400_000) }
	c := collector(k, fakeProm{})
	c.Cfg.FileMaxBytes = 50_000
	b := c.Collect(context.Background(), state("oom", "inference-worker"))
	lb, _ := json.Marshal(b.Files["logs"])
	if len(lb) > 50_000 {
		t.Fatal(len(lb))
	}
	found := false
	for _, e := range b.Errors {
		found = found || strings.Contains(e, "크기 제한")
	}
	if !found {
		t.Fatal(b.Errors)
	}
	c.Cfg.FileMaxBytes, c.Cfg.TotalMaxBytes = 256*1024, 3000
	b = c.Collect(context.Background(), state("oom", "inference-worker"))
	if _, ok := b.Files["alert"]; !ok {
		t.Fatal("작고 중요한 파일이 먼저 남는다")
	}
}

// 느린 소스 하나가 전체 수집을 막지 않는다(호출별 timeout). 동시 호출 수는 Concurrency 를 넘지 않는다.
func TestSlowSourceTimeoutAndConcurrencyLimit(t *testing.T) {
	var cur, peak atomic.Int32
	p := fakeProm{instant: func(ctx context.Context, expr string) ([]Sample, error) {
		n := cur.Add(1)
		defer cur.Add(-1)
		for {
			pk := peak.Load()
			if n <= pk || peak.CompareAndSwap(pk, n) {
				break
			}
		}
		if strings.Contains(expr, "memory_limit") || strings.Contains(expr, "resource_limits") {
			<-ctx.Done() // 응답하지 않는 소스
			return nil, ctx.Err()
		}
		time.Sleep(20 * time.Millisecond)
		return []Sample{{Value: "1"}}, nil
	}}
	c := collector(newKube(), p)
	c.Cfg.CallTimeout, c.Cfg.Concurrency = 200*time.Millisecond, 2
	start := time.Now()
	b := c.Collect(context.Background(), state("oom", "inference-worker"))
	if el := time.Since(start); el > 3*time.Second {
		t.Fatal("느린 소스가 수집 전체를 붙잡았다", el)
	}
	if peak.Load() > 2 {
		t.Fatal("동시 호출 제한", peak.Load())
	}
	m := b.Files["metrics"].(map[string]any)
	if _, ok := m["restarts_15m"]; !ok {
		t.Fatal("다른 질의는 성공해야 한다", m)
	}
	found := false
	for _, e := range b.Errors {
		found = found || e == "prom:memory_limit: timeout"
	}
	if !found {
		t.Fatal(b.Errors)
	}
}

// 수집 도중 상위 context 가 취소되면(종료) 빨리 끝난다.
func TestCollectCanceled(t *testing.T) {
	p := fakeProm{instant: func(ctx context.Context, _ string) ([]Sample, error) { <-ctx.Done(); return nil, ctx.Err() }}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	collector(newKube(), p).Collect(ctx, state("oom", "inference-worker"))
	if time.Since(start) > 2*time.Second {
		t.Fatal("취소를 따르지 않았다")
	}
}
