package evidence

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

// Plan 은 장애 종류 하나의 수집 계획이다. 사건 키(논리 대상)와 실제로 조회할 대상을 분리한다.
// 예: 사건 키 workload=pipeline(E2E p95)은 Deployment 가 아니므로 inference-worker 와 relay 를 조회한다.
// 의미 없는 요청(없는 Deployment 조회, NodePool 이름을 Pod 이름으로 쓴 PromQL)을 보내지 않는 것이 목적이다.
type Plan struct {
	Deployments []string          // 실제로 조회할 Deployment(대상 네임스페이스)
	LokiApps    []string          // Loki app 라벨(대상 네임스페이스)
	Keda        bool              // ScaledObject 요약과 KEDA 로그
	Karpenter   bool              // NodePool 요약, Pending Pod, Karpenter 로그
	Node        bool              // Node 요약, Node Event, 그 노드의 Pod
	NodeJournal bool              // (I8 적용 뒤) Loki 노드 journal: kubelet, containerd, kernel
	Instant     map[string]string // Prometheus instant 질의
	Range       map[string]string // Prometheus range 질의
	Throughput  string            // oom: Range 중 처리량 지표 이름. 빈 값이면 낼 수 있는 지표가 없다(frontend)
	ArgoApps    []string          // 최근 변경을 볼 Argo CD Application
	Notes       []string          // 수집 범위 설명(증거 notes 파일)
}

// PlanOptions 는 설정에서 오는 선택 사항이다.
type PlanOptions struct {
	NodeJournal bool // IO_NODE_JOURNAL(기본 false): Config I8 적용 전에는 질의하지 않는다
}

// pipelineTargets 는 서비스 신호 workload=pipeline(E2E p95)의 실제 수집 대상이다.
//   - inference-worker: 판정이 저장되는 곳(E2E 의 끝), 큐 소비
//   - relay: 게시 지연·실패 작업 재전송, 큐 깊이 측정
//
// backend 는 기본 대상에서 뺀다. 접수 실패는 별도 signal/backend(5xx) 사건으로 감지되고, SQS 즉시 게시 실패는
// pending_publish 로 남아 relay 지표(pg_oldest_pending_publish_age_seconds)에 나타난다. 더 깊은 조사는 Ops Agent 가 한다.
var pipelineTargets = []string{"inference-worker", "relay"}

// http5xxSelector 는 PG 5xx 감지 규칙(Config pg-alerts.yaml PGHttp5xxRateHigh)과 같은 조건이다.
const http5xxSelector = `namespace=%q,route!~".*/(healthz|readyz)"`

// PlanFor 는 장애 종류별 계획이다.
func PlanFor(k incident.Key, targetNS string, o PlanOptions) Plan {
	fc, ns, wl := k.FaultClass, k.Namespace, k.Workload
	p := Plan{Instant: map[string]string{}, Range: map[string]string{}, ArgoApps: []string{"parking-guardian"}}
	switch {
	case incident.IsNodeClass(fc):
		p.Node, p.NodeJournal, p.ArgoApps = true, o.NodeJournal, []string{"karpenter-config"}
		addNodeQueries(p.Instant, wl)
		if !o.NodeJournal {
			p.Notes = append(p.Notes, "노드 journal(kubelet·containerd·kernel) 로그는 Config I8(단계 10) 적용 전이라 수집하지 않는다. 노드 메모리·디스크·OOM 횟수는 node-exporter 메트릭으로 대신 본다")
		}
		return p
	case fc == "karpenter-limit":
		p.Karpenter, p.ArgoApps = true, []string{"karpenter-config"}
		p.Instant["nodepool_usage"] = fmt.Sprintf(`karpenter_nodepools_usage{nodepool=%q}`, wl)
		p.Instant["nodepool_limit"] = fmt.Sprintf(`karpenter_nodepools_limit{nodepool=%q}`, wl)
		p.Instant["unschedulable_pods"] = `max(karpenter_scheduler_unschedulable_pods_count)`
		p.Instant["pending_pods"] = fmt.Sprintf(`sum(kube_pod_status_phase{namespace=%q,phase="Pending"})`, targetNS)
		return p
	case fc == "signal" && wl == "pipeline":
		p.Deployments, p.LokiApps = pipelineTargets, pipelineTargets
		addDeploymentQueries(p.Instant, ns, pipelineTargets)
		addPipelineQueries(p.Instant)
		p.Notes = append(p.Notes, "workload=pipeline 은 E2E 처리 경로(논리 대상)다. 실제 수집 대상은 inference-worker 와 relay 이고, backend 는 기본 대상에서 제외한다(접수 실패는 5xx 사건, 게시 실패는 relay 지표로 보인다)")
		return p
	}

	// 실제 Deployment 가 있는 장애
	p.Deployments, p.LokiApps = []string{wl}, []string{wl}
	addDeploymentQueries(p.Instant, ns, p.Deployments)
	pod := podSel(ns, p.Deployments)
	switch fc {
	case "oom":
		p.Instant["memory_working_set"] = fmt.Sprintf(`max by (pod, container) (container_memory_working_set_bytes{%s,container!=""})`, pod)
		p.Instant["memory_limit"] = fmt.Sprintf(`max by (pod, container) (kube_pod_container_resource_limits{%s,resource="memory"})`, pod)
		p.Range["memory_working_set"] = p.Instant["memory_working_set"]
		p.Range["memory_limit"] = p.Instant["memory_limit"]
		addThroughput(&p, wl, pod)
	case "rollout-stalled":
		d := depSel(ns, p.Deployments)
		p.Instant["updated_replicas"] = fmt.Sprintf(`kube_deployment_status_replicas_updated{%s}`, d)
		p.Instant["unavailable_replicas"] = fmt.Sprintf(`kube_deployment_status_replicas_unavailable{%s}`, d)
		p.Instant["generation_lag"] = fmt.Sprintf(`kube_deployment_metadata_generation{%s} - kube_deployment_status_observed_generation{%s}`, d, d)
	case "http-probe":
		p.Instant["probe_success"] = `probe_success{job="incidentops-frontend"}`
		p.Instant["probe_duration"] = `probe_duration_seconds{job="incidentops-frontend"}`
	case "signal": // workload=backend(HTTP 5xx)
		addHTTPQueries(p.Instant, ns)
	case "keda-max", "keda-error":
		p.Keda = true
		p.ArgoApps = append(p.ArgoApps, "keda")
		addQueueQueries(p.Instant)
		addKedaQueries(p.Instant, fc)
	}
	return p
}

// addThroughput 은 oom 의 메모리 추이와 비교할 처리량이다(정상적인 사용 증가인지 볼 때 쓴다).
// 메모리 질의와 같은 Pod 선택자(pod)를 써서 조회 대상을 맞춘다. 값은 workload 합계이고 Pod 별 값이 아니다.
//   - relay 의 게시 수는 relay 가 다시 보낸 작업만이다. 평소에는 0 이 정상이다.
//   - frontend(nginx)는 처리량 메트릭을 내지 않는다. 없는 지표를 묻지 않고 없다고 적는다.
func addThroughput(p *Plan, wl, pod string) {
	var expr string
	switch wl {
	case "inference-worker":
		p.Throughput, expr = "worker_messages_rate", fmt.Sprintf(`sum by (outcome) (rate(pg_worker_messages_total{%s}[5m]))`, pod)
	case "backend":
		p.Throughput, expr = "overall_request_rate", fmt.Sprintf(`sum(rate(http_request_duration_seconds_count{%s,route!~".*/(healthz|readyz)"}[5m]))`, pod)
	case "relay":
		p.Throughput, expr = "relay_publish_rate", fmt.Sprintf(`sum by (outcome) (rate(pg_relay_publish_total{%s}[5m]))`, pod)
	default:
		p.Notes = append(p.Notes, wl+" 은(는) 처리량 메트릭을 내지 않아 처리량 추이를 확인할 수 없다. 0 이라는 뜻이 아니다. loki_app 의 로그로만 볼 수 있다")
		return
	}
	p.Instant[p.Throughput], p.Range[p.Throughput] = expr, expr
}

func alt(names []string) string {
	s := append([]string(nil), names...)
	sort.Strings(s)
	return strings.Join(s, "|")
}

func podSel(ns string, deps []string) string {
	return fmt.Sprintf(`namespace=%q,pod=~"(%s)-.*"`, ns, alt(deps))
}

func depSel(ns string, deps []string) string {
	return fmt.Sprintf(`namespace=%q,deployment=~"%s"`, ns, alt(deps))
}

// addDeploymentQueries 는 실제 Deployment 가 있을 때만 붙는 공통 질의다.
func addDeploymentQueries(q map[string]string, ns string, deps []string) {
	d := depSel(ns, deps)
	q["restarts_15m"] = fmt.Sprintf(`sum by (pod, container) (increase(kube_pod_container_status_restarts_total{%s}[15m]))`, podSel(ns, deps))
	q["ready_replicas"] = fmt.Sprintf(`kube_deployment_status_replicas_ready{%s}`, d)
	q["available_replicas"] = fmt.Sprintf(`kube_deployment_status_replicas_available{%s}`, d)
	q["spec_replicas"] = fmt.Sprintf(`kube_deployment_spec_replicas{%s}`, d)
}

// addHTTPQueries 는 route 별 요청률·5xx 률·5xx 비율·5분 건수다.
//   - 0 으로 나누기: 분모를 "> 0" 으로 걸러 요청이 없는 route 는 비율 결과에서 빠진다(NaN·Inf 가 아니라 결과 없음).
//   - 5xx 가 없는 route 도 비율 0 으로 보이게 분자에 "or 전체*0" 을 둔다.
//   - 적은 표본은 Go 요약에서 route_requests_5m 으로 판단한다(MinRouteSamples).
func addHTTPQueries(q map[string]string, ns string) {
	all := fmt.Sprintf(http5xxSelector, ns)
	e := all + `,status=~"5.."`
	m := "http_request_duration_seconds_count"
	q["route_request_rate"] = fmt.Sprintf(`sum by (route) (rate(%s{%s}[5m]))`, m, all)
	q["route_5xx_rate"] = fmt.Sprintf(`sum by (route) (rate(%s{%s}[5m]))`, m, e)
	q["route_5xx_ratio"] = fmt.Sprintf(`(sum by (route) (rate(%s{%s}[5m])) or (sum by (route) (rate(%s{%s}[5m])) * 0)) / (sum by (route) (rate(%s{%s}[5m])) > 0)`, m, e, m, all, m, all)
	q["route_requests_5m"] = fmt.Sprintf(`sum by (route) (increase(%s{%s}[5m]))`, m, all)
	q["route_5xx_5m"] = fmt.Sprintf(`sum by (route) (increase(%s{%s}[5m]))`, m, e)
	q["overall_request_rate"] = fmt.Sprintf(`sum(rate(%s{%s}[5m]))`, m, all)
	q["overall_5xx_ratio"] = fmt.Sprintf(`sum(rate(%s{%s}[5m])) / (sum(rate(%s{%s}[5m])) > 0)`, m, e, m, all)
	q["overall_requests_5m"] = fmt.Sprintf(`sum(increase(%s{%s}[5m]))`, m, all)
	q["overall_5xx_5m"] = fmt.Sprintf(`sum(increase(%s{%s}[5m]))`, m, e)
}

// addQueueQueries 는 큐 적체 지표다. 모두 Parking Guardian 이 실제로 내는 메트릭이다(App backend/app/metrics.py).
//   - pg_queue_messages: relay 가 SQS GetQueueAttributes 로 채운다. state=visible(대기), not_visible(in-flight), delayed.
//   - pg_oldest_open_job_age_seconds: DB 기준 "가장 오래된 미완료 작업"의 나이(게시 대기·처리 중 포함).
//     SQS 의 ApproximateAgeOfOldestMessage(가장 오래된 "메시지" 나이)와 다른 지표이며, 그 값은 Prometheus 에 없다(CloudWatch 전용).
//   - pg_queue_wait_seconds: 메시지가 큐에서 기다린 시간(Worker 가 받을 때 기록).
func addQueueQueries(q map[string]string) {
	q["queue_messages"] = `max by (queue, state) (pg_queue_messages)`
	q["queue_depth_age_seconds"] = `time() - max(pg_queue_depth_last_success_timestamp_seconds)`
	q["oldest_open_job_age_seconds"] = `max(pg_oldest_open_job_age_seconds)`
	q["oldest_pending_publish_age_seconds"] = `max(pg_oldest_pending_publish_age_seconds)`
	q["jobs_by_status"] = `max by (status) (pg_jobs)`
	q["queue_wait_p95"] = `histogram_quantile(0.95, sum by (le) (rate(pg_queue_wait_seconds_bucket[5m])))`
	q["worker_messages_rate"] = `sum by (outcome) (rate(pg_worker_messages_total[5m]))`
	q["sqs_api_errors_15m"] = `sum by (operation) (increase(pg_sqs_api_errors_total[15m]))`
}

func addKedaQueries(q map[string]string, fc string) {
	hpa := `namespace="parking-guardian",horizontalpodautoscaler="keda-hpa-inference-worker"`
	so := `scaledObject="inference-worker"`
	q["hpa_current"] = fmt.Sprintf(`kube_horizontalpodautoscaler_status_current_replicas{%s}`, hpa)
	q["hpa_max"] = fmt.Sprintf(`kube_horizontalpodautoscaler_spec_max_replicas{%s}`, hpa)
	q["scaler_value"] = fmt.Sprintf(`keda_scaler_metrics_value{%s}`, so)
	q["scaler_active"] = fmt.Sprintf(`keda_scaler_active{%s}`, so)
	q["scaler_latency_seconds"] = fmt.Sprintf(`keda_scaler_metrics_latency_seconds{%s}`, so)
	q["scaler_errors_15m"] = fmt.Sprintf(`sum by (scaler) (increase(keda_scaler_detail_errors_total{%s}[15m]))`, so)
	q["object_errors_15m"] = fmt.Sprintf(`sum(increase(keda_scaled_object_errors_total{%s}[15m]))`, so)
}

// addPipelineQueries 는 E2E p95(signal/pipeline) 원인 분석 지표다: 어느 구간(큐 대기, Worker 처리, 추론 단계, relay 게시)이 느린가.
func addPipelineQueries(q map[string]string) {
	q["e2e_p95"] = `histogram_quantile(0.95, sum by (le) (rate(pg_job_e2e_seconds_bucket[5m])))`
	q["e2e_count_5m"] = `sum(increase(pg_job_e2e_seconds_count[5m]))`
	q["queue_wait_p95"] = `histogram_quantile(0.95, sum by (le) (rate(pg_queue_wait_seconds_bucket[5m])))`
	q["worker_process_p95"] = `histogram_quantile(0.95, sum by (le, outcome) (rate(pg_worker_process_seconds_bucket[5m])))`
	q["inference_stage_p95"] = `histogram_quantile(0.95, sum by (le, stage) (rate(pg_inference_stage_seconds_bucket[5m])))`
	q["relay_publish_delay_p95"] = `histogram_quantile(0.95, sum by (le) (rate(pg_relay_publish_delay_seconds_bucket[5m])))`
	q["queue_messages"] = `max by (queue, state) (pg_queue_messages)`
	q["oldest_open_job_age_seconds"] = `max(pg_oldest_open_job_age_seconds)`
	q["oldest_pending_publish_age_seconds"] = `max(pg_oldest_pending_publish_age_seconds)`
	q["jobs_by_status"] = `max by (status) (pg_jobs)`
	q["worker_messages_rate"] = `sum by (outcome) (rate(pg_worker_messages_total[5m]))`
}

// addNodeQueries 는 노드 조건과 node-exporter 메모리·루트 디스크·커널 OOM 횟수다.
// node-exporter 의 instance 라벨이 노드 이름과 같다는 보장이 없으므로 node_uname_info 의 nodename 으로 연결한다 [추정, 단계 5 확인].
func addNodeQueries(q map[string]string, node string) {
	join := fmt.Sprintf(`* on (instance) group_left (nodename) node_uname_info{nodename=%q}`, node)
	fs := `mountpoint="/",fstype!~"tmpfs|overlay"`
	q["node_conditions"] = fmt.Sprintf(`kube_node_status_condition{node=%q,status="true"} == 1`, node)
	q["pods_on_node_not_ready"] = fmt.Sprintf(`sum(kube_pod_info{node=%q} * on (namespace, pod) group_left () (kube_pod_status_ready{condition="false"} == 1))`, node)
	q["node_memory_available_bytes"] = "node_memory_MemAvailable_bytes " + join
	q["node_memory_total_bytes"] = "node_memory_MemTotal_bytes " + join
	q["node_root_fs_avail_bytes"] = fmt.Sprintf("node_filesystem_avail_bytes{%s} ", fs) + join
	q["node_root_fs_size_bytes"] = fmt.Sprintf("node_filesystem_size_bytes{%s} ", fs) + join
	q["node_oom_kills_30m"] = "increase(node_vmstat_oom_kill[30m]) " + join
}

// PromQueries 는 장애 종류별 instant 질의다(시험·문서용 단축 함수).
func PromQueries(fc, ns, wl string) map[string]string {
	return PlanFor(incident.Key{Namespace: ns, Workload: wl, FaultClass: fc}, "parking-guardian", PlanOptions{}).Instant
}

// RangeQueries 는 시간별 추이 질의다. OOM 원인 분석(누수인지, Limit 이 작은지)에 메모리 사용량과 Limit 의 추이를 본다.
func RangeQueries(fc, ns, wl string) map[string]string {
	r := PlanFor(incident.Key{Namespace: ns, Workload: wl, FaultClass: fc}, "parking-guardian", PlanOptions{}).Range
	if len(r) == 0 {
		return nil
	}
	return r
}
