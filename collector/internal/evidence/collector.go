// Package evidence 는 장애 종류별로 증거를 모은다.
//
// 소스(Kubernetes, Prometheus, Loki, Argo CD)마다 goroutine 으로 동시에 조회하되, 세마포어로 동시 호출 수를 제한하고
// 호출마다 timeout 을 건다. 소스 하나가 실패하거나 느려도 나머지 수집은 계속하고, 실패는 Errors 에 남긴다(부분 실패).
package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
)

const (
	maxPods      = 5
	maxLogPods   = 3
	logTail      = 200
	logBytes     = 64 * 1024
	lokiWindow   = 15 * time.Minute
	lokiPriority = 100 // error·warn 줄(먼저 확보)
	lokiContext  = 100 // info·unknown 줄(nginx 접근 로그, Worker 작업 처리 과정 등 맥락)
	maxEvents    = 50
	maxSeries    = 10
	maxPoints    = 120
	maxHighlight = 12
)

// Config 는 수집 설정이다. 시간·크기 값은 초기값이며 EKS 검증에서 측정 후 조정한다.
type Config struct {
	TargetNamespace    string
	KedaNamespace      string
	KarpenterNamespace string
	ArgoNamespace      string
	ConfigRepoURL      string
	CallTimeout        time.Duration // 호출 하나(기본 10s)
	Concurrency        int           // 동시 호출 수(기본 4)
	FileMaxBytes       int           // 증거 파일 하나(기본 256KiB)
	TotalMaxBytes      int           // 사건 전체(기본 2MiB)
	RangeWindow        time.Duration // OOM 메모리 추이 기간(기본 30m)
	RangeStep          time.Duration // OOM 메모리 추이 간격(기본 30s)
	NodeJournal        bool          // 노드 journal(Loki) 질의. Config I8 적용 전에는 false
	MinRouteSamples    int           // route 별 5xx 비율을 요약에 쓰는 최소 요청 수(5분, 기본 20 [가정])
}

// Bundle 은 수집 결과다. Files 는 마스킹·크기 제한을 마친 JSON 값이다.
type Bundle struct {
	Files      map[string]any
	Errors     []string
	Highlights []string // 요약 문장(Slack·웹훅 설명용)
}

// Names 는 파일 이름 목록(정렬)이다.
func (b Bundle) Names() []string {
	n := make([]string, 0, len(b.Files))
	for k := range b.Files {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// Collector 는 증거 수집기다.
type Collector struct {
	Kube Kube
	Prom Prom
	Loki Loki
	Cfg  Config
	Now  func() time.Time
	Log  *slog.Logger
}

type highlight struct {
	order int
	text  string
}

// run 은 수집 한 번의 공유 상태다. 여러 goroutine 이 쓰므로 mu 로 보호한다.
type run struct {
	c        *Collector
	ctx      context.Context
	sem      chan struct{}
	wg       sync.WaitGroup
	mu       sync.Mutex
	files    map[string]any
	errs     []string
	hls      []highlight
	metrics  map[string]any
	raw      map[string][]Sample
	ranges   map[string]any
	rangeRaw map[string][]Series
	logs     map[string]string
	changes  map[string]any
}

func (r *run) set(name string, v any) {
	r.mu.Lock()
	r.files[name] = v
	r.mu.Unlock()
}

func (r *run) errorf(format string, a ...any) {
	r.mu.Lock()
	r.errs = append(r.errs, fmt.Sprintf(format, a...))
	r.mu.Unlock()
}

func (r *run) highlight(order int, s string) {
	r.mu.Lock()
	r.hls = append(r.hls, highlight{order, s})
	r.mu.Unlock()
}

// call 은 세마포어를 잡고 timeout 을 건 뒤 fn 을 부른다. 실패하면 오류를 기록하고 false.
func (r *run) call(name string, fn func(ctx context.Context) error) bool {
	select {
	case r.sem <- struct{}{}:
	case <-r.ctx.Done():
		r.errorf("%s: 취소됨", name)
		return false
	}
	defer func() { <-r.sem }()
	ctx, cancel := context.WithTimeout(r.ctx, r.c.Cfg.CallTimeout)
	defer cancel()
	err := fn(ctx)
	if err == nil {
		return true
	}
	msg := err.Error()
	if ctx.Err() == context.DeadlineExceeded {
		msg = "timeout"
	}
	// 마스킹한 뒤 자른다(rune 기준). 저장과 로그 모두 같은 마스킹된 문자열을 쓴다.
	msg = mask.Cut(msg, 200)
	r.errorf("%s: %s", name, msg)
	r.c.log().Warn("evidence source failed", "source", name, "err", msg)
	return false
}

// spawn 은 goroutine 하나를 시작한다. panic 도 부분 실패로 기록한다.
func (r *run) spawn(name string, fn func()) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() {
			if p := recover(); p != nil {
				r.errorf("%s: panic", name)
			}
		}()
		fn()
	}()
}

func (c *Collector) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *Collector) defaults() {
	if c.Cfg.CallTimeout <= 0 {
		c.Cfg.CallTimeout = 10 * time.Second
	}
	if c.Cfg.Concurrency <= 0 {
		c.Cfg.Concurrency = 4
	}
	if c.Cfg.FileMaxBytes <= 0 {
		c.Cfg.FileMaxBytes = 256 * 1024
	}
	if c.Cfg.TotalMaxBytes <= 0 {
		c.Cfg.TotalMaxBytes = 2 * 1024 * 1024
	}
	if c.Cfg.RangeWindow <= 0 {
		c.Cfg.RangeWindow = 30 * time.Minute
	}
	if c.Cfg.RangeStep <= 0 {
		c.Cfg.RangeStep = 30 * time.Second
	}
	if c.Cfg.MinRouteSamples <= 0 {
		c.Cfg.MinRouteSamples = 20
	}
}

// Collect 는 사건 하나의 증거를 모은다. 개별 소스 실패는 Errors 에 남기고, 결과는 항상 돌려준다.
func (c *Collector) Collect(ctx context.Context, st *incident.State) Bundle {
	c.defaults()
	k := st.Key
	r := &run{c: c, ctx: ctx, sem: make(chan struct{}, c.Cfg.Concurrency), files: map[string]any{},
		metrics: map[string]any{}, raw: map[string][]Sample{}, ranges: map[string]any{}, rangeRaw: map[string][]Series{}, logs: map[string]string{}, changes: map[string]any{}}
	r.files["alert"] = map[string]any{"alertname": st.Alertname, "severity": st.Severity, "labels": st.Labels,
		"opened_at": st.OpenedAt, "key": k}

	plan := PlanFor(k, c.Cfg.TargetNamespace, PlanOptions{NodeJournal: c.Cfg.NodeJournal})
	if plan.Node {
		r.spawn("node", func() { r.node(k.Workload) })
		if plan.NodeJournal {
			r.spawn("loki_node_journal", func() {
				// I8: journal 은 namespace="node-journal" 스트림, 노드 이름은 structured metadata(node)다(라벨 아님)
				r.lokiSplit("loki_node_journal", `{namespace="node-journal"}`, fmt.Sprintf(` | node=%q`, k.Workload))
			})
		}
	}
	if plan.Karpenter {
		r.spawn("karpenter", r.karpenter)
	}
	multi := len(plan.Deployments) > 1
	for _, d := range plan.Deployments {
		r.spawn("workload:"+d, func() { r.workload(k.Namespace, d, multi) })
	}
	for _, app := range plan.LokiApps {
		name := "loki_app"
		if multi {
			name = "loki_app." + app
		}
		r.spawn(name, func() { r.lokiSplit(name, fmt.Sprintf(`{namespace=%q, app=%q}`, k.Namespace, app), "") })
	}
	if plan.Keda {
		r.spawn("keda", func() { r.keda(k.Namespace) })
	}
	for name, expr := range plan.Instant {
		r.spawn("prom:"+name, func() { r.instant(name, expr) })
	}
	for name, expr := range plan.Range {
		r.spawn("prom-range:"+name, func() { r.rangeQuery(name, expr) })
	}
	if len(plan.Notes) > 0 {
		r.set("notes", plan.Notes) // 이미 goroutine 이 돌고 있으므로 잠금을 거친다(-race 로 발견)
	}
	r.changesFor(plan.ArgoApps)
	r.wg.Wait()

	r.files["metrics"] = r.metrics
	if len(r.ranges) > 0 {
		r.files["metrics_range"] = map[string]any{"window": c.Cfg.RangeWindow.String(), "step": c.Cfg.RangeStep.String(), "series": r.ranges}
		for _, h := range memoryTrend(r.rangeRaw) {
			r.hls = append(r.hls, highlight{40, h})
		}
	}
	if len(r.logs) > 0 {
		r.files["logs"] = r.logs
	}
	r.files["changes"] = r.changes
	for _, h := range summarizeMetrics(k, r.raw, c.Cfg.MinRouteSamples) {
		r.hls = append(r.hls, highlight{35, h})
	}
	return c.finalize(r)
}

// --- 장애 종류별 -------------------------------------------------------------------------------------------------

// workload 는 실제 Deployment 하나의 증거다. multi 이면(사건 대상이 여러 Deployment) 파일 이름에 ".<Deployment>" 를 붙인다.
func (r *run) workload(ns, wl string, multi bool) {
	file := func(base string) string {
		if multi {
			return base + "." + wl
		}
		return base
	}
	var selector string
	var dep *DeploymentSummary
	r.call("deployment", func(ctx context.Context) error {
		d, err := r.c.Kube.GetDeployment(ctx, ns, wl)
		if err != nil {
			return err
		}
		if d == nil {
			r.errorf("deployment: %s/%s 없음", ns, wl) // 계획에는 실제 Deployment 만 있으므로 없으면 기록한다
			return nil
		}
		s := SummarizeDeployment(*d)
		dep = &s
		if d.Spec.Selector != nil {
			var parts []string
			for a, v := range d.Spec.Selector.MatchLabels {
				parts = append(parts, a+"="+v)
			}
			sort.Strings(parts)
			selector = strings.Join(parts, ",")
		}
		return nil
	})
	if dep != nil {
		r.set(file("deployment"), dep)
		for _, c := range dep.Conditions {
			if c.Status == "False" || c.Reason == "ProgressDeadlineExceeded" {
				r.highlight(10, fmt.Sprintf("Deployment %s=%s (%s)", c.Type, c.Status, c.Reason))
			}
		}
	}

	var pods []PodSummary
	if selector != "" {
		r.call("pods", func(ctx context.Context) error {
			l, err := r.c.Kube.ListPods(ctx, ns, selector, "")
			if err != nil {
				return err
			}
			for _, p := range l {
				pods = append(pods, SummarizePod(p))
			}
			return nil
		})
		problemFirst(pods)
		r.set(file("pods"), map[string]any{"total": len(pods), "items": head(pods, maxPods)})
		for _, p := range head(pods, maxLogPods) {
			for _, c := range p.Containers {
				st, last := c.State, c.LastState
				if !c.Ready || (st != nil && st.State == "waiting") || last != nil {
					r.highlight(20, fmt.Sprintf("%s/%s: %s(%s), last=%s, restarts=%d", p.Name, c.Name,
						stateName(st), reasonOr(st), reasonOr(last), c.RestartCount))
				}
			}
		}
	}

	// Event 와 로그는 서로 기다릴 필요가 없으므로 동시에 조회한다.
	var wg sync.WaitGroup
	var evMu sync.Mutex
	var events []EventSummary
	names := []string{wl}
	for _, p := range head(pods, maxPods) {
		names = append(names, p.Name)
	}
	for _, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.call("events:"+name, func(ctx context.Context) error {
				l, err := r.c.Kube.ListEvents(ctx, ns, name)
				if err != nil {
					return err
				}
				evMu.Lock()
				defer evMu.Unlock()
				for _, e := range l {
					if e.InvolvedObject.Name == name { // field selector 를 지원하지 않는 환경 대비
						events = append(events, SummarizeEvent(e))
					}
				}
				return nil
			})
		}()
	}
	for _, p := range head(pods, maxLogPods) {
		for _, c := range p.Containers {
			if c.Ready && c.RestartCount == 0 {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				r.podLog(ns, p.Name, c.Name, false)
			}()
			if c.RestartCount > 0 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					r.podLog(ns, p.Name, c.Name, true)
				}()
			}
		}
	}
	wg.Wait()
	events = latestEvents(events)
	r.set(file("events"), events)
	n := 0
	for _, e := range events {
		if e.Type == "Warning" && n < 3 {
			r.highlight(30, fmt.Sprintf("Event %s: %s", e.Reason, cut(e.Message, 160)))
			n++
		}
	}
}

func (r *run) podLog(ns, pod, container string, previous bool) {
	name := "log:" + pod + "/" + container
	key := pod + "/" + container
	if previous {
		name, key = "log-previous:"+pod+"/"+container, key+" (previous)"
	}
	r.call(name, func(ctx context.Context) error {
		s, err := r.c.Kube.PodLog(ctx, ns, pod, container, previous, logTail, logBytes)
		if err != nil {
			return err
		}
		if s != "" {
			r.mu.Lock()
			r.logs[key] = s
			r.mu.Unlock()
		}
		return nil
	})
}

func (r *run) node(node string) {
	var ns *NodeSummary
	r.call("node", func(ctx context.Context) error {
		n, err := r.c.Kube.GetNode(ctx, node)
		if err != nil {
			return err
		}
		if n == nil {
			r.errorf("node: %s 없음", node)
			return nil
		}
		s := SummarizeNode(*n)
		ns = &s
		return nil
	})
	if ns != nil {
		r.set("node", ns)
		for _, c := range ns.Conditions {
			if (c.Type == "Ready" && c.Status != "True") || (c.Type != "Ready" && c.Status == "True") {
				r.highlight(10, fmt.Sprintf("Node %s=%s (%s)", c.Type, c.Status, c.Reason))
			}
		}
	}
	var events []EventSummary
	r.call("events:node", func(ctx context.Context) error {
		l, err := r.c.Kube.ListEvents(ctx, "default", node)
		for _, e := range l {
			if e.InvolvedObject.Name == node {
				events = append(events, SummarizeEvent(e))
			}
		}
		return err
	})
	r.set("events", latestEvents(events))
	tn := r.c.Cfg.TargetNamespace
	var pods []PodSummary
	r.call("pods-on-node", func(ctx context.Context) error {
		l, err := r.c.Kube.ListPods(ctx, tn, "", "spec.nodeName="+node)
		for _, p := range l {
			if p.Spec.NodeName == node {
				pods = append(pods, SummarizePod(p))
			}
		}
		return err
	})
	problemFirst(pods)
	r.set("pods_on_node", map[string]any{"namespace": tn, "total": len(pods), "items": head(pods, maxPods)})
}

func (r *run) keda(ns string) {
	r.call("scaledobject", func(ctx context.Context) error {
		u, err := r.c.Kube.GetCustom(ctx, GVRScaledObject, ns, "inference-worker")
		if err != nil || u == nil {
			return err
		}
		r.set("scaledobject", SummarizeScaledObject(u))
		return nil
	})
	r.lokiSplit("loki_keda", fmt.Sprintf(`{namespace=%q}`, r.c.Cfg.KedaNamespace), "")
}

func (r *run) karpenter() {
	pools := []map[string]any{}
	r.call("nodepools", func(ctx context.Context) error {
		l, err := r.c.Kube.ListCustom(ctx, GVRNodePool, "")
		for _, p := range l {
			pools = append(pools, SummarizeNodePool(p))
		}
		return err
	})
	r.set("nodepools", pools)
	var pend []PodSummary
	r.call("pending-pods", func(ctx context.Context) error {
		l, err := r.c.Kube.ListPods(ctx, r.c.Cfg.TargetNamespace, "", "status.phase=Pending")
		for _, p := range l {
			if p.Status.Phase == "Pending" {
				pend = append(pend, SummarizePod(p))
			}
		}
		return err
	})
	r.set("pending_pods", head(pend, maxPods))
	r.lokiSplit("loki_karpenter", fmt.Sprintf(`{namespace=%q}`, r.c.Cfg.KarpenterNamespace), "")
}

// --- 공통 ----------------------------------------------------------------------------------------------------------

func (r *run) instant(name, expr string) {
	r.call("prom:"+name, func(ctx context.Context) error {
		res, err := r.c.Prom.Query(ctx, expr)
		if err != nil {
			return err
		}
		r.mu.Lock()
		r.metrics[name] = map[string]any{"expr": expr, "result": head(res, 20)}
		r.raw[name] = res
		r.mu.Unlock()
		return nil
	})
}

func (r *run) rangeQuery(name, expr string) {
	end := r.c.now()
	start := end.Add(-r.c.Cfg.RangeWindow)
	r.call("prom-range:"+name, func(ctx context.Context) error {
		res, err := r.c.Prom.QueryRange(ctx, expr, start, end, r.c.Cfg.RangeStep)
		if err != nil {
			return err
		}
		res = head(res, maxSeries)
		for i := range res {
			if len(res[i].Values) > maxPoints {
				res[i].Values = res[i].Values[len(res[i].Values)-maxPoints:]
			}
		}
		r.mu.Lock()
		r.ranges[name] = map[string]any{"expr": expr, "start": incident.ISO(start), "end": incident.ISO(end), "result": res}
		r.rangeRaw[name] = res
		r.mu.Unlock()
		return nil
	})
}

// lokiSplit 은 로그를 두 번 나눠 읽는다. error·warn 을 먼저 확보하고(priority), info·unknown 도 맥락으로 남긴다(context).
// error·warn 만 받으면 nginx 접근 로그(정상 응답은 info)나 Worker 작업 처리 과정(info)이 빠져 원인을 놓칠 수 있다.
// level 은 Alloy 가 붙인 스트림 라벨이다(debug|info|warn|error|unknown, Config config.alloy). debug 는 받지 않는다.
// selector 는 "{...}" 스트림 선택자이고 pipe 는 뒤에 붙일 필터(structured metadata 등)다.
func (r *run) lokiSplit(name, selector, pipe string) {
	end := r.c.now()
	start := end.Add(-lokiWindow)
	inner := strings.TrimSuffix(selector, "}")
	q := func(levels string) string { return fmt.Sprintf(`%s, level=~%q}%s`, inner, levels, pipe) }
	out := map[string]any{"window": []string{incident.ISO(start), incident.ISO(end)}}
	ok := false
	for _, part := range []struct {
		key, levels string
		limit       int
	}{{"priority", "error|warn", lokiPriority}, {"context", "info|unknown", lokiContext}} {
		logql := q(part.levels)
		if r.call(name+":"+part.key, func(ctx context.Context) error {
			lines, err := r.c.Loki.QueryRange(ctx, logql, start, end, part.limit)
			if err != nil {
				return err
			}
			r.mu.Lock()
			out[part.key] = map[string]any{"query": logql, "lines": head(lines, part.limit)}
			r.mu.Unlock()
			return nil
		}) {
			ok = true
		}
	}
	if ok {
		r.set(name, out)
	}
}

func (r *run) changesFor(apps []string) {
	for _, app := range apps {
		r.spawn("argo:"+app, func() {
			r.call("argo:"+app, func(ctx context.Context) error {
				u, err := r.c.Kube.GetCustom(ctx, GVRApplication, r.c.Cfg.ArgoNamespace, app)
				if err != nil || u == nil {
					return err
				}
				s := SummarizeApplication(u, r.c.Cfg.ConfigRepoURL)
				r.mu.Lock()
				r.changes[app] = s
				r.mu.Unlock()
				return nil
			})
		})
	}
}

// memoryTrend 는 컨테이너별 최대 사용량과 Limit 의 비율 요약이다(스크레이프 간격 사이의 순간 최대값은 놓칠 수 있다).
func memoryTrend(raw map[string][]Series) []string {
	type pc struct{ pod, container string }
	peak, limit := map[pc]float64{}, map[pc]float64{}
	scan := func(series []Series, into map[pc]float64) {
		for _, s := range series {
			k := pc{s.Metric["pod"], s.Metric["container"]}
			for _, v := range s.Values {
				if f, ok := num(v[1]); ok && f > into[k] {
					into[k] = f
				}
			}
		}
	}
	scan(raw["memory_working_set"], peak)
	scan(raw["memory_limit"], limit)
	keys := make([]pc, 0, len(peak))
	for k := range peak {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return peak[keys[i]]/nz(limit[keys[i]]) > peak[keys[j]]/nz(limit[keys[j]]) })
	var out []string
	for _, k := range head(keys, 3) {
		if l := limit[k]; l > 0 {
			out = append(out, fmt.Sprintf("메모리 추이: %s/%s 최대 %s / limit %s (%.0f%%)", k.pod, k.container, mib(peak[k]), mib(l), 100*peak[k]/l))
		} else {
			out = append(out, fmt.Sprintf("메모리 추이: %s/%s 최대 %s (limit 정보 없음)", k.pod, k.container, mib(peak[k])))
		}
	}
	return out
}

func nz(f float64) float64 {
	if f == 0 {
		return math.Inf(1)
	}
	return f
}

func num(v any) (float64, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil && !math.IsNaN(f)
}

func mib(b float64) string { return fmt.Sprintf("%.0fMi", b/(1<<20)) }

// --- 마무리: 마스킹과 크기 제한 ------------------------------------------------------------------------------------

// fileOrder 는 사건 전체 크기 제한에서 먼저 남길 파일 순서다(작고 중요한 것 먼저, 로그는 뒤).
// 이름의 "." 앞부분(기본 이름)으로 순서를 정한다(deployment.relay 는 deployment 자리).
var fileOrder = []string{"alert", "notes", "deployment", "pods", "node", "pods_on_node", "scaledobject", "nodepools", "pending_pods",
	"events", "metrics", "metrics_range", "changes", "logs", "loki_app", "loki_keda", "loki_karpenter", "loki_node_journal"}

func (c *Collector) finalize(r *run) Bundle {
	rank := map[string]int{}
	for i, n := range fileOrder {
		rank[n] = i
	}
	names := make([]string, 0, len(r.files))
	for n := range r.files {
		names = append(names, n)
	}
	order := func(n string) int {
		base, _, _ := strings.Cut(n, ".")
		if i, ok := rank[base]; ok {
			return i
		}
		return len(fileOrder)
	}
	sort.Slice(names, func(i, j int) bool {
		if oi, oj := order(names[i]), order(names[j]); oi != oj {
			return oi < oj
		}
		return names[i] < names[j]
	})

	out := Bundle{Files: map[string]any{}}
	errs := r.errs
	total := 0
	for _, name := range names {
		v := mask.Value(generic(r.files[name]))
		b, _ := json.Marshal(v)
		if len(b) > c.Cfg.FileMaxBytes {
			v = shrink(v, c.Cfg.FileMaxBytes)
			b, _ = json.Marshal(v)
			errs = append(errs, name+": 크기 제한으로 일부 잘림")
		}
		if total+len(b) > c.Cfg.TotalMaxBytes {
			errs = append(errs, name+": 사건 전체 크기 제한으로 제외")
			continue
		}
		total += len(b)
		out.Files[name] = v
	}
	sort.SliceStable(r.hls, func(i, j int) bool { return r.hls[i].order < r.hls[j].order })
	for _, h := range r.hls {
		if len(out.Highlights) < maxHighlight {
			out.Highlights = append(out.Highlights, mask.Text(h.text))
		}
	}
	sort.Strings(errs) // goroutine 순서와 무관하게 같은 결과
	for _, e := range errs {
		out.Errors = append(out.Errors, mask.Text(e))
	}
	return out
}

// generic 은 구조체를 JSON 값(map·slice·string·float64)으로 바꾼다. 마스킹이 모든 문자열에 닿게 하기 위해서다.
func generic(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]any{"error": "직렬화 실패"}
	}
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

// shrink 는 긴 문자열을 뒤쪽(최근 로그)만 남기며 줄인다.
func shrink(v any, limit int) any {
	for keep := 32 * 1024; keep >= 256; keep /= 2 {
		out := cutStrings(v, keep)
		if b, _ := json.Marshal(out); len(b) <= limit {
			return out
		}
	}
	return map[string]any{"truncated": true}
}

func cutStrings(v any, keep int) any {
	switch x := v.(type) {
	case string:
		if len(x) > keep {
			return "…(잘림)…" + strings.ToValidUTF8(x[len(x)-keep:], "")
		}
		return x
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = cutStrings(e, keep)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = cutStrings(e, keep)
		}
		return l
	}
	return v
}

func head[T any](l []T, n int) []T {
	if len(l) > n {
		return l[:n]
	}
	if l == nil {
		return []T{}
	}
	return l
}

func latestEvents(ev []EventSummary) []EventSummary {
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Last > ev[j].Last })
	return head(ev, maxEvents)
}

func stateName(s *ContainerState) string {
	if s == nil {
		return "-"
	}
	return s.State
}

func reasonOr(s *ContainerState) string {
	if s == nil || s.Reason == "" {
		return "-"
	}
	return s.Reason
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
