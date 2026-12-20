package evidence

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

// summarizeMetrics 는 장애 종류별 메트릭 요약 문장이다(Ops Agent 웹훅 설명과 CloudWatch 요약에 들어간다).
// 값이 없으면 문장을 만들지 않는다(없는 값을 0 으로 꾸미지 않는다).
func summarizeMetrics(k incident.Key, raw map[string][]Sample, minSamples int) []string {
	switch {
	case k.FaultClass == "signal" && k.Workload == "pipeline":
		return pipelineSummary(raw)
	case k.FaultClass == "signal":
		return httpSummary(raw, minSamples)
	case incident.IsKedaClass(k.FaultClass):
		return queueSummary(raw)
	case incident.IsNodeClass(k.FaultClass):
		return nodeSummary(raw)
	case k.FaultClass == "karpenter-limit":
		return nodePoolSummary(raw)
	}
	return nil
}

// one 은 결과가 하나인 질의의 값이다.
func one(raw map[string][]Sample, name string) (float64, bool) {
	l := raw[name]
	if len(l) == 0 {
		return 0, false
	}
	return num(l[0].Value)
}

func byLabel(raw map[string][]Sample, name, label string) map[string]float64 {
	out := map[string]float64{}
	for _, s := range raw[name] {
		if f, ok := num(s.Value); ok {
			out[s.Metric[label]] = f
		}
	}
	return out
}

// httpSummary: 표본이 적은 route 의 비율은 오해를 부르므로(2건 중 1건 = 50%) 비율 대신 "표본 부족"으로 쓴다.
func httpSummary(raw map[string][]Sample, minSamples int) []string {
	var out []string
	total, okT := one(raw, "overall_requests_5m")
	errs, _ := one(raw, "overall_5xx_5m")
	rate, _ := one(raw, "overall_request_rate")
	switch {
	case okT && total > 0:
		ratio, okR := one(raw, "overall_5xx_ratio")
		s := fmt.Sprintf("HTTP 5xx(최근 5분, healthz·readyz 제외): 5xx %.0f / 전체 %.0f건, %.2f req/s", errs, total, rate)
		if okR {
			s += fmt.Sprintf(", 비율 %.1f%%", 100*ratio)
		}
		if rate < 0.2 {
			s += " (요청량이 감지 기준 0.2 req/s 미만)"
		}
		out = append(out, s)
	case okT:
		out = append(out, "HTTP 요청 없음(최근 5분): 5xx 비율을 계산하지 않는다")
	}
	req := byLabel(raw, "route_requests_5m", "route")
	e5 := byLabel(raw, "route_5xx_5m", "route")
	routes := make([]string, 0, len(e5))
	for r, n := range e5 {
		if n > 0 {
			routes = append(routes, r)
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		return e5[routes[i]] > e5[routes[j]] || (e5[routes[i]] == e5[routes[j]] && routes[i] < routes[j])
	})
	for _, r := range head(routes, 3) {
		n := req[r]
		switch {
		case n <= 0:
			out = append(out, fmt.Sprintf("route %s: 5xx %.0f건(전체 요청 수 없음)", r, e5[r]))
		case n < float64(minSamples):
			out = append(out, fmt.Sprintf("route %s: 5xx %.0f / %.0f건 (표본 부족, 기준 %d건)", r, e5[r], n, minSamples))
		default:
			out = append(out, fmt.Sprintf("route %s: 5xx %.0f / %.0f건 (%.1f%%)", r, e5[r], n, 100*e5[r]/n))
		}
	}
	return out
}

func queueLine(raw map[string][]Sample) string {
	var parts []string
	for _, s := range raw["queue_messages"] {
		if f, ok := num(s.Value); ok {
			state := map[string]string{"visible": "대기", "not_visible": "처리 중(in-flight)", "delayed": "지연"}[s.Metric["state"]]
			if state == "" {
				state = s.Metric["state"]
			}
			parts = append(parts, fmt.Sprintf("%s %s %.0f", s.Metric["queue"], state, f))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	sort.Strings(parts)
	return "SQS 메시지(relay 측정): " + strings.Join(parts, ", ")
}

func queueSummary(raw map[string][]Sample) []string {
	var out []string
	if l := queueLine(raw); l != "" {
		out = append(out, l)
	}
	if v, ok := one(raw, "oldest_open_job_age_seconds"); ok {
		out = append(out, fmt.Sprintf("가장 오래된 미완료 작업 %.0f초(DB 기준. SQS 가장 오래된 메시지 나이와 다른 지표)", v))
	}
	if v, ok := one(raw, "queue_wait_p95"); ok {
		out = append(out, fmt.Sprintf("큐 대기 p95 %.1f초(최근 5분)", v))
	}
	if v, ok := one(raw, "queue_depth_age_seconds"); ok && v > 120 {
		out = append(out, fmt.Sprintf("큐 깊이 측정이 %.0f초 전 마지막 성공(값이 오래됐을 수 있다)", v))
	}
	cur, ok1 := one(raw, "hpa_current")
	max, ok2 := one(raw, "hpa_max")
	if ok1 && ok2 {
		s := fmt.Sprintf("Worker HPA %.0f/%.0f", cur, max)
		if ready, ok := one(raw, "ready_replicas"); ok {
			s += fmt.Sprintf(", Ready %.0f", ready)
		}
		out = append(out, s)
	}
	var e float64
	for _, s := range raw["scaler_errors_15m"] {
		if f, ok := num(s.Value); ok {
			e += f
		}
	}
	if o, ok := one(raw, "object_errors_15m"); ok {
		e += o
	}
	if e > 0 {
		out = append(out, fmt.Sprintf("KEDA 오류 15분 %.0f건", e))
	}
	return out
}

func pipelineSummary(raw map[string][]Sample) []string {
	var out []string
	if v, ok := one(raw, "e2e_p95"); ok {
		s := fmt.Sprintf("E2E p95 %.1f초(최근 5분)", v)
		if n, ok := one(raw, "e2e_count_5m"); ok {
			s += fmt.Sprintf(", 완료 %.0f건", n)
		}
		out = append(out, s)
	}
	var parts []string
	for _, x := range []struct{ name, label string }{{"queue_wait_p95", "큐 대기"}, {"relay_publish_delay_p95", "relay 게시 지연"}} {
		if v, ok := one(raw, x.name); ok {
			parts = append(parts, fmt.Sprintf("%s %.1f초", x.label, v))
		}
	}
	stages := byLabel(raw, "inference_stage_p95", "stage")
	names := make([]string, 0, len(stages))
	for n := range stages {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return stages[names[i]] > stages[names[j]] })
	for _, n := range head(names, 2) {
		parts = append(parts, fmt.Sprintf("추론 %s %.2f초", n, stages[n]))
	}
	if len(parts) > 0 {
		out = append(out, "구간별 p95: "+strings.Join(parts, ", "))
	}
	if l := queueLine(raw); l != "" {
		out = append(out, l)
	}
	if v, ok := one(raw, "oldest_pending_publish_age_seconds"); ok && v > 0 {
		out = append(out, fmt.Sprintf("가장 오래된 게시 대기 작업 %.0f초", v))
	}
	return out
}

func nodeSummary(raw map[string][]Sample) []string {
	var out []string
	if a, ok := one(raw, "node_memory_available_bytes"); ok {
		if t, ok := one(raw, "node_memory_total_bytes"); ok && t > 0 {
			out = append(out, fmt.Sprintf("노드 메모리 가용 %s / %s (%.0f%%)", mib(a), mib(t), 100*a/t))
		}
	}
	if a, ok := one(raw, "node_root_fs_avail_bytes"); ok {
		if t, ok := one(raw, "node_root_fs_size_bytes"); ok && t > 0 {
			out = append(out, fmt.Sprintf("루트 디스크 가용 %.0f%%", 100*a/t))
		}
	}
	if v, ok := one(raw, "node_oom_kills_30m"); ok && v > 0 {
		out = append(out, fmt.Sprintf("커널 OOM kill 30분 %.0f회", v))
	}
	return out
}

func nodePoolSummary(raw map[string][]Sample) []string {
	usage := byLabel(raw, "nodepool_usage", "resource_type")
	limit := byLabel(raw, "nodepool_limit", "resource_type")
	var parts []string
	for rt, l := range limit {
		if u, ok := usage[rt]; ok {
			parts = append(parts, fmt.Sprintf("%s %.0f/%.0f", rt, u, l))
		}
	}
	sort.Strings(parts)
	var out []string
	if len(parts) > 0 {
		out = append(out, "NodePool 사용량/한도: "+strings.Join(parts, ", "))
	}
	if v, ok := one(raw, "unschedulable_pods"); ok {
		out = append(out, fmt.Sprintf("스케줄 불가 Pod %.0f개(Karpenter)", v))
	}
	return out
}
