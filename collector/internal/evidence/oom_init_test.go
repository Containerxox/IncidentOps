package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// C4 시험: oom 처리량 추이와 init 컨테이너 증거.

// T5: 대상 4종의 처리량 지표. 메모리와 같은 Pod 선택자를 쓴다. 다른 장애 유형은 그대로다.
func TestOOMThroughputPlan(t *testing.T) {
	for wl, want := range map[string][2]string{
		"inference-worker": {"worker_messages_rate", "pg_worker_messages_total"},
		"backend":          {"overall_request_rate", "http_request_duration_seconds_count"},
		"relay":            {"relay_publish_rate", "pg_relay_publish_total"},
		"frontend":         {"", ""},
	} {
		p := PlanFor(state("oom", wl).Key, ns, PlanOptions{})
		if p.Throughput != want[0] {
			t.Fatal(wl, p.Throughput)
		}
		if want[0] == "" {
			if len(p.Range) != 2 || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "확인할 수 없다") {
				t.Fatal(wl, p.Range, p.Notes)
			}
			continue
		}
		q := p.Range[want[0]]
		sel := podSel(ns, []string{wl})
		if len(p.Range) != 3 || len(p.Notes) != 0 || q != p.Instant[want[0]] || !strings.Contains(q, want[1]+"{"+sel) ||
			!strings.Contains(p.Range["memory_working_set"], sel) {
			t.Fatal(wl, p.Range)
		}
	}
	for _, fc := range []string{"crash", "image-pull", "not-ready", "rollout-stalled", "keda-max", "signal"} {
		if p := PlanFor(state(fc, "backend").Key, ns, PlanOptions{}); len(p.Range) != 0 || p.Throughput != "" {
			t.Fatal(fc, p)
		}
	}
	if q := PromQueries("keda-max", ns, "inference-worker")["worker_messages_rate"]; q != `sum by (outcome) (rate(pg_worker_messages_total[5m]))` {
		t.Fatal("기존 장애 유형의 질의는 바꾸지 않는다", q)
	}
}

type windowProm struct {
	fakeProm
	mu   sync.Mutex
	wins map[string]bool
}

func (p *windowProm) QueryRange(ctx context.Context, expr string, s, e time.Time, step time.Duration) ([]Series, error) {
	p.mu.Lock()
	p.wins[fmt.Sprint(s.UnixNano(), e.UnixNano(), step)] = true
	p.mu.Unlock()
	return p.fakeProm.QueryRange(ctx, expr, s, e, step)
}

// 시계가 움직여도 메모리와 처리량의 구간이 같다.
func TestOOMRangeSameWindow(t *testing.T) {
	p := &windowProm{wins: map[string]bool{}}
	c := collector(newKube(), p)
	var mu sync.Mutex
	now := t0
	c.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); now = now.Add(7 * time.Second); return now }
	c.Collect(context.Background(), state("oom", "inference-worker"))
	if len(p.wins) != 1 {
		t.Fatal("질의마다 구간이 다르다", p.wins)
	}
}

// T6: 지표 없음, 조회 실패, 결과 없음, 실제 0 을 구분한다. 처리량이 없어도 메모리 추이는 남는다.
func TestOOMThroughputStatus(t *testing.T) {
	val := func(vs ...any) []Series {
		s := Series{Metric: map[string]string{"outcome": "done"}}
		for i, v := range vs {
			s.Values = append(s.Values, [2]any{float64(i), v})
		}
		return []Series{s}
	}
	for name, c := range map[string]struct {
		wl   string
		out  []Series
		err  error
		want string
	}{
		"지표 없음": {"frontend", nil, nil, "no_metric"},
		"실패":    {"inference-worker", nil, errors.New("HTTP 503"), "query_failed"},
		"결과 없음": {"inference-worker", []Series{}, nil, "no_data"},
		"숫자 아님": {"inference-worker", val("NaN"), nil, "no_data"},
		"실제 0":  {"inference-worker", val("0", "0"), nil, "zero"},
		"값 있음":  {"inference-worker", val("0", "0.2"), nil, "ok"},
	} {
		p := fakeProm{ranged: func(_ context.Context, expr string) ([]Series, error) {
			if strings.Contains(expr, "rate(") {
				return c.out, c.err
			}
			return []Series{{Metric: map[string]string{"pod": "p", "container": "c"}, Values: [][2]any{{1.0, "104857600"}}}}, nil
		}}
		b := collector(newKube(), p).Collect(context.Background(), state("oom", c.wl))
		mr := b.Files["metrics_range"].(map[string]any)
		if got := mr["throughput"].(map[string]any)["status"]; got != c.want {
			t.Errorf("%s: %v", name, got)
		}
		if _, ok := mr["series"].(map[string]any)["memory_working_set"]; !ok {
			t.Errorf("%s: 메모리 추이가 없다", name)
		}
		errs := strings.Join(b.Errors, "\n")
		if strings.Contains(errs, "prom-range:worker_messages_rate") != (c.err != nil) {
			t.Errorf("%s: 오류 기록 %s", name, errs)
		}
		if _, ok := b.Files["notes"]; ok != (c.wl == "frontend") {
			t.Errorf("%s: notes", name)
		}
		for _, h := range b.Highlights {
			if strings.Contains(h, "누수") {
				t.Error("Collector 는 원인을 단정하지 않는다", h)
			}
		}
	}
}

// --- init 컨테이너 ---

type initKube struct {
	Kube
	mu    sync.Mutex
	calls map[string][2]int64 // "컨테이너/previous" -> 요청 한도
	log   func(container string, previous bool) string
}

func (k *initKube) PodLog(_ context.Context, _, pod, c string, previous bool, tail, limit int64) (string, error) {
	k.mu.Lock()
	k.calls[fmt.Sprintf("%s/%v", c, previous)] = [2]int64{tail, limit}
	k.mu.Unlock()
	return k.log(c, previous), nil
}

func termState(reason string, code int32) corev1.ContainerState {
	return corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: reason, ExitCode: code}}
}

func waitState(reason string) corev1.ContainerState {
	return corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason}}
}

// withInit 은 기본 Pod 에 init 컨테이너(민감한 env·command·args 포함)를 붙인 가짜다. pods 만큼 같은 Pod 를 만든다.
func withInit(pods int, s *corev1.ContainerStatus, log func(string, bool) string) *initKube {
	k := newKube()
	objs := objects()
	base := objs[0].(*corev1.Pod)
	if s != nil {
		s.Name, s.Image = "fetch-models", "aws-cli:2"
		ic := container()
		ic.Name, ic.Command = "fetch-models", []string{"/bin/sh", "-c", "init-command-secret"}
		base.Spec.InitContainers = []corev1.Container{ic}
		base.Status.InitContainerStatuses = []corev1.ContainerStatus{*s}
	}
	for i := 1; i < pods; i++ {
		p := base.DeepCopy()
		p.Name = fmt.Sprintf("%s%d", base.Name, i)
		objs = append(objs, p)
	}
	k.KubeClient.Core = fake.NewClientset(objs...)
	return &initKube{Kube: k.KubeClient, calls: map[string][2]int64{}, log: log}
}

func plainLog(c string, prev bool) string { return fmt.Sprintf("%s %v\n", c, prev) }

// T7: 상태는 항상 남고, 실패만 요약에 나온다.
func TestInitContainerStatus(t *testing.T) {
	for name, c := range map[string]struct {
		s     corev1.ContainerStatus
		fail  bool
		calls int // init 로그 호출 수
	}{
		"정상 완료":     {corev1.ContainerStatus{Ready: true, State: termState("Completed", 0)}, false, 0},
		"대기":        {corev1.ContainerStatus{State: waitState("PodInitializing")}, false, 0},
		"실행 중":      {corev1.ContainerStatus{State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}, false, 1},
		"CrashLoop": {corev1.ContainerStatus{RestartCount: 3, State: waitState("CrashLoopBackOff"), LastTerminationState: termState("Error", 1)}, true, 2},
		"OOMKilled": {corev1.ContainerStatus{RestartCount: 1, State: termState("OOMKilled", 137), LastTerminationState: termState("OOMKilled", 137)}, true, 2},
		"이미지 실패":    {corev1.ContainerStatus{State: waitState("ImagePullBackOff")}, true, 0},
		"실패 뒤 완료":   {corev1.ContainerStatus{Ready: true, RestartCount: 1, State: termState("Completed", 0), LastTerminationState: termState("Error", 1)}, true, 2},
	} {
		k := withInit(1, &c.s, plainLog)
		b := collector(k, fakeProm{}).Collect(context.Background(), state("oom", "inference-worker"))
		item := b.Files["pods"].(map[string]any)["items"].([]any)[0].(map[string]any)
		ic := item["initContainers"].([]any)[0].(map[string]any)
		if ic["name"] != "fetch-models" || ic["state"] == nil || ic["resources"] == nil {
			t.Fatal(name, ic)
		}
		if got := strings.Contains(strings.Join(b.Highlights, "\n"), "/init:fetch-models: "); got != c.fail {
			t.Errorf("%s: 요약 %v", name, b.Highlights)
		}
		n := 0
		for call := range k.calls {
			if strings.HasPrefix(call, "fetch-models/") {
				n++
			}
		}
		if n != c.calls {
			t.Errorf("%s: 로그 호출 %v", name, k.calls)
		}
		if k.calls["inference-worker/false"] != [2]int64{logTail, logBytes} {
			t.Errorf("%s: 본 컨테이너 한도 %v", name, k.calls)
		}
	}
	// init 이 없는 Pod 는 항목 자체가 없다
	b := collector(withInit(1, nil, plainLog), fakeProm{}).Collect(context.Background(), state("oom", "inference-worker"))
	if strings.Contains(dump(b), "initContainers") || strings.Contains(dump(b), "(init)") {
		t.Fatal(dump(b))
	}
}

func crashed() *corev1.ContainerStatus {
	return &corev1.ContainerStatus{RestartCount: 3, State: waitState("CrashLoopBackOff"), LastTerminationState: termState("Error", 1)}
}

// T8: 50줄·8KiB. 뒤쪽(마지막 오류)이 남는다.
func TestInitLogLimits(t *testing.T) {
	var many, wide strings.Builder
	for i := 1; i <= 300; i++ {
		fmt.Fprintf(&many, "line-%d\n", i)
	}
	for i := 1; i <= 50; i++ {
		fmt.Fprintf(&wide, "row-%d %s\n", i, strings.Repeat("가", 200))
	}
	k := withInit(1, crashed(), func(c string, prev bool) string {
		if prev {
			return many.String()
		}
		return wide.String()
	})
	b := collector(k, fakeProm{}).Collect(context.Background(), state("oom", "inference-worker"))
	logs := b.Files["logs"].(map[string]any)
	pod := "inference-worker-7d9f-abc"
	prev, cur := logs[pod+"/fetch-models (previous) (init)"].(string), logs[pod+"/fetch-models (init)"].(string)
	if l := strings.Split(prev, "\n"); len(l) != 50 || l[0] != "line-251" || l[49] != "line-300" {
		t.Fatal(len(l), l[0])
	}
	if len(cur) > 8*1024 || !strings.Contains(cur, "row-50 ") || strings.Contains(cur, "row-1 ") || !strings.HasPrefix(cur, "…(잘림)…row-") {
		t.Fatal(len(cur), cur[:60])
	}
	if k.calls["fetch-models/true"] != [2]int64{50, logBytes} {
		t.Fatal(k.calls)
	}
	one := tailLog(strings.Repeat("가", 9000)+"끝", 50, 8*1024)
	if len(one) > 8*1024 || !strings.HasSuffix(one, "끝") || strings.ContainsRune(one, '\uFFFD') {
		t.Fatal("한 줄이 한도를 넘는 경우", len(one))
	}
}

// T9: 실제와 비슷한 aws s3 sync 로그. 잘린 경계에 걸린 비밀도 조각이 남지 않는다.
func TestInitLogMasked(t *testing.T) {
	filler := strings.Repeat("x", 8*1024-60)
	k := withInit(1, crashed(), func(c string, prev bool) string {
		if prev {
			return "password=" + strings.Repeat("S", 200) + " " + filler + "\n" // 한 줄이라 경계가 비밀 안에 걸린다
		}
		return "fatal error: An error occurred (403) when calling the ListObjectsV2 operation: s3://pg-dev-models-123456789012/v1-onnx/ AKIAABCDEFGHIJKLMNOP\n" +
			"AWS_SECRET_ACCESS_KEY=abcSecretValue\nX-Device-Key: deadbeef1234\n"
	})
	b := collector(k, fakeProm{}).Collect(context.Background(), state("oom", "inference-worker"))
	d := dump(b)
	for _, s := range append([]string{"123456789012", "AKIAABCDEFGHIJKLMNOP", "abcSecretValue", "deadbeef1234", "SSSS", "init-command-secret", "/bin/sh"}, secrets...) {
		if strings.Contains(d, s) {
			t.Errorf("%q 가 남았다", s)
		}
	}
	if !strings.Contains(d, "ListObjectsV2") {
		t.Fatal("오류 문구는 남는다")
	}
}

// T10: 저장 크기는 JSON 이스케이프 뒤에 잰다. 본 로그는 init 이 없을 때와 바이트까지 같고, init 을 먼저 줄이거나 뺀다.
func TestInitLogsYieldToMainLogs(t *testing.T) {
	const limit = 256 * 1024
	run := func(s *corev1.ContainerStatus, main, init string, fileMax, totalMax int) (map[string]any, Bundle) {
		k := withInit(3, s, func(c string, _ bool) string {
			if c == "fetch-models" {
				return init
			}
			return main
		})
		c := collector(k, fakeProm{})
		c.Cfg.FileMaxBytes, c.Cfg.TotalMaxBytes = fileMax, totalMax
		b := c.Collect(context.Background(), state("oom", "inference-worker"))
		l, _ := b.Files["logs"].(map[string]any)
		return l, b
	}
	plain, esc := strings.Repeat("a", 64*1024), strings.Repeat("<", 64*1024) // "<" 는 JSON 에서 6배가 된다
	small := strings.Repeat("m", 30*1024)
	for name, c := range map[string]struct {
		main, init string
		fileMax    int
		wantInit   int // 남아야 할 init 로그 수
		note       string
	}{
		"모두 최대":           {plain, plain, limit, 6, ""},
		"init 이스케이프 6배":   {small, esc, limit, 6, "init 컨테이너 로그를 줄임"},
		"본 로그 이스케이프":      {esc, plain, limit, 6, ""},
		"여유 없음":           {small, plain, 6*30*1024 + 800, 0, "init 컨테이너 로그 제외"},
		"본 로그 작고 init 최대": {"ok\n", plain, limit, 6, ""},
	} {
		base, _ := run(nil, c.main, "", c.fileMax, 2<<20)
		got, b := run(crashed(), c.main, c.init, c.fileMax, 2<<20)
		raw, _ := json.Marshal(got)
		if len(raw) > c.fileMax {
			t.Errorf("%s: 저장 크기 %d > %d", name, len(raw), c.fileMax)
		}
		n := 0
		for k, v := range got {
			if strings.HasSuffix(k, "(init)") {
				n++
				if len(v.(string)) > 8*1024 {
					t.Errorf("%s: init 로그 %d", name, len(v.(string)))
				}
				delete(got, k)
			}
		}
		if len(base) != 6 || !reflect.DeepEqual(base, got) {
			t.Errorf("%s: 본 로그가 달라졌다", name)
		}
		errs := strings.Join(b.Errors, "\n")
		if n != c.wantInit || strings.Contains(errs, "init 컨테이너 로그") != (c.note != "") || !strings.Contains(errs, c.note) {
			t.Errorf("%s: init %d개, 오류 %s", name, n, errs)
		}
		t.Logf("%s: 저장 %d 바이트, init %d개", name, len(raw), n)
	}
	// 사건 전체 제한이 빠듯해도 init 때문에 본 로그 파일이 빠지지 않는다
	base, b0 := run(nil, small, "", limit, 2<<20)
	used := 0
	for f, v := range b0.Files {
		if !strings.HasPrefix(f, "loki") {
			x, _ := json.Marshal(v)
			used += len(x)
		}
	}
	got, bt := run(crashed(), small, plain, limit, used+3000)
	sum := 0
	for _, v := range bt.Files {
		x, _ := json.Marshal(v)
		sum += len(x)
	}
	if sum > used+3000 {
		t.Fatal("사건 전체 제한 초과", sum, used+3000)
	}
	for k := range got {
		if strings.HasSuffix(k, "(init)") {
			delete(got, k)
		}
	}
	if !reflect.DeepEqual(base, got) {
		t.Fatal("전체 제한에서 본 로그가 빠졌다")
	}
}

// 최악의 지표 파일 크기: 시계열 10개씩, 점 120개. 256KiB 안이어야 추이가 통째로 잘리지 않는다.
func TestRangeFileWorstSize(t *testing.T) {
	p := fakeProm{ranged: func(_ context.Context, expr string) ([]Series, error) {
		var out []Series
		for i := 0; i < maxSeries; i++ {
			s := Series{Metric: map[string]string{"pod": fmt.Sprintf("inference-worker-7d9f8c6b5-abcd%d", i), "container": "inference-worker"}}
			for j := 0; j < maxPoints; j++ {
				s.Values = append(s.Values, [2]any{1.8e9 + float64(j)*30, "0.12345678901234567"})
			}
			out = append(out, s)
		}
		return out, nil
	}}
	b := collector(newKube(), p).Collect(context.Background(), state("oom", "inference-worker"))
	raw, _ := json.Marshal(b.Files["metrics_range"])
	if len(raw) > 256*1024 || !strings.Contains(string(raw), "worker_messages_rate") {
		t.Fatal(len(raw))
	}
	t.Log("metrics_range 최악", len(raw))
}
