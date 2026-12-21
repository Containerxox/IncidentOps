package evidence

import (
	"sort"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// 증거 저장 범위. Kubernetes API 가 돌려준 전체 객체가 아니라, 아래 요약 구조체만 S3 에 저장된다.
// 구조체에 없는 필드는 저장될 수 없다. 일부러 넣지 않은 것:
//   - 컨테이너 env, envFrom(Secret·ConfigMap 참조 이름 포함), command, args
//   - volumes, volumeMounts(Secret 볼륨 이름), imagePullSecrets, serviceAccount 토큰
//   - probe 의 exec 명령, httpGet 헤더(인증 헤더가 들어갈 수 있다)
//   - annotations(last-applied-configuration 에 env 전체가 들어 있다). Deployment revision 하나만 예외
//   - CRD 의 spec 전체(KEDA trigger metadata 의 SQS URL, Argo helm values 등). 허용 필드만 꺼낸다

// ContainerState 는 컨테이너 상태(waiting|running|terminated)다.
type ContainerState struct {
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	Message    string `json:"message,omitempty"`
	ExitCode   *int32 `json:"exitCode,omitempty"`
	StartedAt  string `json:"startedAt,omitempty"`
	FinishedAt string `json:"finishedAt,omitempty"`
}

// Resources 는 requests·limits(수량 문자열)다.
type Resources struct {
	Requests map[string]string `json:"requests,omitempty"`
	Limits   map[string]string `json:"limits,omitempty"`
}

// ContainerStatus 는 Pod 안 컨테이너 하나의 상태다.
type ContainerStatus struct {
	Name         string          `json:"name"`
	Ready        bool            `json:"ready"`
	RestartCount int32           `json:"restartCount"`
	Image        string          `json:"image"`
	State        *ContainerState `json:"state"`
	LastState    *ContainerState `json:"lastState"`
	Resources    *Resources      `json:"resources"`
}

// Condition 은 상태 조건이다.
type Condition struct {
	Type    string `json:"type"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
	Time    string `json:"time,omitempty"`
}

// PodSummary 는 Pod 요약이다.
type PodSummary struct {
	Name              string            `json:"name"`
	UID               string            `json:"uid"`
	Phase             string            `json:"phase"`
	Node              string            `json:"node"`
	StartTime         string            `json:"startTime,omitempty"`
	DeletionTimestamp string            `json:"deletionTimestamp,omitempty"`
	Conditions        []Condition       `json:"conditions"`
	InitContainers    []ContainerStatus `json:"initContainers,omitempty"` // init 컨테이너가 없는 Pod 에는 나오지 않는다
	Containers        []ContainerStatus `json:"containers"`
}

// Probe 는 probe 의 형태와 시간 값만이다.
type Probe struct {
	Type             string `json:"type"` // httpGet | tcpSocket | grpc | exec
	Path             string `json:"path,omitempty"`
	Port             string `json:"port,omitempty"`
	InitialDelay     int32  `json:"initialDelaySeconds"`
	Period           int32  `json:"periodSeconds"`
	Timeout          int32  `json:"timeoutSeconds"`
	FailureThreshold int32  `json:"failureThreshold"`
}

// ContainerSpec 은 컨테이너 spec 에서 진단에 필요한 것만이다.
type ContainerSpec struct {
	Name      string           `json:"name"`
	Image     string           `json:"image"`
	Resources *Resources       `json:"resources"`
	Probes    map[string]Probe `json:"probes,omitempty"`
}

// DeploymentSummary 는 Deployment 요약이다.
type DeploymentSummary struct {
	Name                    string            `json:"name"`
	Generation              int64             `json:"generation"`
	Revision                string            `json:"revision,omitempty"`
	Replicas                *int32            `json:"replicas"`
	Strategy                map[string]string `json:"strategy,omitempty"`
	ProgressDeadlineSeconds *int32            `json:"progressDeadlineSeconds,omitempty"`
	Status                  map[string]int64  `json:"status"`
	Conditions              []Condition       `json:"conditions"`
	Containers              []ContainerSpec   `json:"containers"`
}

// EventSummary 는 Event 요약이다.
type EventSummary struct {
	Type    string `json:"type"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Count   int32  `json:"count"`
	Last    string `json:"last"`
	Object  string `json:"object"`
}

// NodeSummary 는 Node 요약이다(라벨은 허용 목록만).
type NodeSummary struct {
	Name          string            `json:"name"`
	Labels        map[string]string `json:"labels"`
	Unschedulable bool              `json:"unschedulable"`
	Taints        []string          `json:"taints"`
	Conditions    []Condition       `json:"conditions"`
	Allocatable   map[string]string `json:"allocatable"`
	Capacity      map[string]string `json:"capacity"`
}

var nodeLabels = []string{"node.kubernetes.io/instance-type", "topology.kubernetes.io/zone", "karpenter.sh/nodepool",
	"karpenter.sh/capacity-type", "eks.amazonaws.com/nodegroup", "pg/pool"}

// mt 는 Kubernetes 시각 문자열이다(0 이면 빈 문자열).
func mt(t metav1.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

func stateOf(s corev1.ContainerState) *ContainerState {
	switch {
	case s.Waiting != nil:
		return &ContainerState{State: "waiting", Reason: s.Waiting.Reason, Message: s.Waiting.Message}
	case s.Running != nil:
		return &ContainerState{State: "running", StartedAt: mt(s.Running.StartedAt)}
	case s.Terminated != nil:
		t := s.Terminated
		code := t.ExitCode
		return &ContainerState{State: "terminated", Reason: t.Reason, Message: t.Message, ExitCode: &code,
			StartedAt: mt(t.StartedAt), FinishedAt: mt(t.FinishedAt)}
	}
	return nil
}

func quantities(l corev1.ResourceList) map[string]string {
	if len(l) == 0 {
		return nil
	}
	m := make(map[string]string, len(l))
	for k, v := range l {
		m[string(k)] = v.String()
	}
	return m
}

func resourcesOf(r corev1.ResourceRequirements) *Resources {
	if len(r.Requests) == 0 && len(r.Limits) == 0 {
		return nil
	}
	return &Resources{Requests: quantities(r.Requests), Limits: quantities(r.Limits)}
}

func probeOf(p *corev1.Probe) (Probe, bool) {
	if p == nil {
		return Probe{}, false
	}
	out := Probe{InitialDelay: p.InitialDelaySeconds, Period: p.PeriodSeconds, Timeout: p.TimeoutSeconds, FailureThreshold: p.FailureThreshold}
	switch {
	case p.HTTPGet != nil:
		out.Type, out.Path, out.Port = "httpGet", p.HTTPGet.Path, p.HTTPGet.Port.String()
	case p.TCPSocket != nil:
		out.Type, out.Port = "tcpSocket", p.TCPSocket.Port.String()
	case p.GRPC != nil:
		out.Type, out.Port = "grpc", strconv.Itoa(int(p.GRPC.Port))
	case p.Exec != nil:
		out.Type = "exec" // 명령은 넣지 않는다
	}
	return out, true
}

func containerSpec(c corev1.Container) ContainerSpec {
	s := ContainerSpec{Name: c.Name, Image: c.Image, Resources: resourcesOf(c.Resources)}
	for name, p := range map[string]*corev1.Probe{"readinessProbe": c.ReadinessProbe, "livenessProbe": c.LivenessProbe, "startupProbe": c.StartupProbe} {
		if v, ok := probeOf(p); ok {
			if s.Probes == nil {
				s.Probes = map[string]Probe{}
			}
			s.Probes[name] = v
		}
	}
	return s
}

// SummarizePod 는 Pod 요약이다.
func SummarizePod(p corev1.Pod) PodSummary {
	out := PodSummary{Name: p.Name, UID: string(p.UID), Phase: string(p.Status.Phase), Node: p.Spec.NodeName,
		Conditions: []Condition{}, Containers: []ContainerStatus{}}
	if p.Status.StartTime != nil {
		out.StartTime = mt(*p.Status.StartTime)
	}
	if p.DeletionTimestamp != nil {
		out.DeletionTimestamp = mt(*p.DeletionTimestamp)
	}
	for _, c := range p.Status.Conditions {
		out.Conditions = append(out.Conditions, Condition{Type: string(c.Type), Status: string(c.Status), Reason: c.Reason})
	}
	out.InitContainers = containerStatuses(p.Status.InitContainerStatuses, p.Spec.InitContainers)
	out.Containers = append(out.Containers, containerStatuses(p.Status.ContainerStatuses, p.Spec.Containers)...)
	return out
}

func containerStatuses(statuses []corev1.ContainerStatus, spec []corev1.Container) []ContainerStatus {
	specs := map[string]corev1.Container{}
	for _, c := range spec {
		specs[c.Name] = c
	}
	var out []ContainerStatus
	for _, c := range statuses {
		cs := ContainerStatus{Name: c.Name, Ready: c.Ready, RestartCount: c.RestartCount, Image: c.Image,
			State: stateOf(c.State), LastState: stateOf(c.LastTerminationState)}
		if sp, ok := specs[c.Name]; ok {
			cs.Resources = resourcesOf(sp.Resources)
		}
		out = append(out, cs)
	}
	return out
}

func intOrString(v *intstr.IntOrString) string {
	if v == nil {
		return ""
	}
	return v.String()
}

// SummarizeDeployment 는 Deployment 요약이다.
func SummarizeDeployment(d appsv1.Deployment) DeploymentSummary {
	out := DeploymentSummary{Name: d.Name, Generation: d.Generation, Revision: d.Annotations["deployment.kubernetes.io/revision"],
		Replicas: d.Spec.Replicas, ProgressDeadlineSeconds: d.Spec.ProgressDeadlineSeconds,
		Status: map[string]int64{"observedGeneration": d.Status.ObservedGeneration, "replicas": int64(d.Status.Replicas),
			"updatedReplicas": int64(d.Status.UpdatedReplicas), "readyReplicas": int64(d.Status.ReadyReplicas),
			"availableReplicas": int64(d.Status.AvailableReplicas), "unavailableReplicas": int64(d.Status.UnavailableReplicas)},
		Conditions: []Condition{}, Containers: []ContainerSpec{}}
	if d.Spec.Strategy.Type != "" {
		out.Strategy = map[string]string{"type": string(d.Spec.Strategy.Type)}
		if ru := d.Spec.Strategy.RollingUpdate; ru != nil {
			out.Strategy["maxSurge"], out.Strategy["maxUnavailable"] = intOrString(ru.MaxSurge), intOrString(ru.MaxUnavailable)
		}
	}
	for _, c := range d.Status.Conditions {
		out.Conditions = append(out.Conditions, Condition{Type: string(c.Type), Status: string(c.Status), Reason: c.Reason,
			Message: c.Message, Time: mt(c.LastUpdateTime)})
	}
	for _, c := range d.Spec.Template.Spec.Containers {
		out.Containers = append(out.Containers, containerSpec(c))
	}
	return out
}

// SummarizeEvent 는 Event 요약이다.
func SummarizeEvent(e corev1.Event) EventSummary {
	last := ""
	switch {
	case !e.LastTimestamp.IsZero():
		last = mt(e.LastTimestamp)
	case !e.EventTime.Time.IsZero():
		last = e.EventTime.UTC().Format("2006-01-02T15:04:05Z")
	}
	return EventSummary{Type: e.Type, Reason: e.Reason, Message: e.Message, Count: e.Count, Last: last,
		Object: e.InvolvedObject.Kind + "/" + e.InvolvedObject.Name}
}

// SummarizeNode 는 Node 요약이다.
func SummarizeNode(n corev1.Node) NodeSummary {
	out := NodeSummary{Name: n.Name, Labels: map[string]string{}, Unschedulable: n.Spec.Unschedulable, Taints: []string{},
		Conditions: []Condition{}, Allocatable: quantities(n.Status.Allocatable), Capacity: quantities(n.Status.Capacity)}
	for _, k := range nodeLabels {
		if v, ok := n.Labels[k]; ok {
			out.Labels[k] = v
		}
	}
	for _, t := range n.Spec.Taints {
		out.Taints = append(out.Taints, t.Key+"="+t.Value+":"+string(t.Effect))
	}
	for _, c := range n.Status.Conditions {
		out.Conditions = append(out.Conditions, Condition{Type: string(c.Type), Status: string(c.Status), Reason: c.Reason,
			Message: c.Message, Time: mt(c.LastTransitionTime)})
	}
	return out
}

// started 는 한 번이라도 실행됐는지다(로그가 있을 수 있는지).
func (c ContainerStatus) started() bool {
	return c.LastState != nil || (c.State != nil && c.State.State != "waiting")
}

// initFailed 는 init 컨테이너가 실패한 적이 있는지다. 정상 완료(Completed)와 단순 대기(PodInitializing)는 실패가 아니다.
func (c ContainerStatus) initFailed() bool {
	bad := func(s *ContainerState) bool { return s != nil && s.ExitCode != nil && *s.ExitCode != 0 }
	waiting := c.State != nil && c.State.State == "waiting" && c.State.Reason != "" && c.State.Reason != "PodInitializing" && c.State.Reason != "ContainerCreating"
	return waiting || bad(c.State) || bad(c.LastState)
}

// problemFirst 는 문제가 큰 Pod 부터 정렬한다(NotReady·waiting 수, 재시작 수, 이름).
func problemFirst(pods []PodSummary) {
	score := func(p PodSummary) (int, int32) {
		bad, restarts := 0, int32(0)
		for _, c := range p.Containers {
			if !c.Ready {
				bad++
			}
			if c.State != nil && c.State.State == "waiting" {
				bad++
			}
			restarts += c.RestartCount
		}
		return bad, restarts
	}
	sort.SliceStable(pods, func(i, j int) bool {
		bi, ri := score(pods[i])
		bj, rj := score(pods[j])
		if bi != bj {
			return bi > bj
		}
		if ri != rj {
			return ri > rj
		}
		return pods[i].Name < pods[j].Name
	})
}

// 허용 필드만 꺼내는 unstructured 도우미
func nestedInt(u map[string]any, path ...string) any {
	v, ok, _ := unstructured.NestedFieldNoCopy(u, path...)
	if !ok {
		return nil
	}
	switch x := v.(type) {
	case int64, float64, int32, int:
		return x
	}
	return nil
}

func nestedString(u map[string]any, path ...string) string {
	s, _, _ := unstructured.NestedString(u, path...)
	return s
}

func conditionsOf(u map[string]any, path ...string) []Condition {
	l, _, _ := unstructured.NestedSlice(u, path...)
	out := []Condition{}
	for _, x := range l {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, Condition{Type: str(m["type"]), Status: str(m["status"]), Reason: str(m["reason"]), Message: str(m["message"])})
	}
	return out
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// SummarizeScaledObject 는 KEDA ScaledObject 의 크기 설정·trigger 종류·조건만이다(trigger metadata 의 SQS URL 등은 넣지 않는다).
func SummarizeScaledObject(u *unstructured.Unstructured) map[string]any {
	o := u.Object
	triggers := []map[string]string{}
	l, _, _ := unstructured.NestedSlice(o, "spec", "triggers")
	for _, t := range l {
		if m, ok := t.(map[string]any); ok {
			triggers = append(triggers, map[string]string{"type": str(m["type"])})
		}
	}
	return map[string]any{
		"spec": map[string]any{"minReplicaCount": nestedInt(o, "spec", "minReplicaCount"), "maxReplicaCount": nestedInt(o, "spec", "maxReplicaCount"),
			"pollingInterval": nestedInt(o, "spec", "pollingInterval"), "cooldownPeriod": nestedInt(o, "spec", "cooldownPeriod")},
		"triggers": triggers,
		"status":   map[string]any{"conditions": conditionsOf(o, "status", "conditions"), "lastActiveTime": nestedString(o, "status", "lastActiveTime")},
	}
}

// SummarizeNodePool 은 Karpenter NodePool 의 limits·사용량·조건만이다.
func SummarizeNodePool(u unstructured.Unstructured) map[string]any {
	o := u.Object
	limits, _, _ := unstructured.NestedStringMap(o, "spec", "limits")
	res, _, _ := unstructured.NestedStringMap(o, "status", "resources")
	return map[string]any{"name": u.GetName(), "limits": limits, "resources": res, "conditions": conditionsOf(o, "status", "conditions")}
}

// SummarizeApplication 은 Argo CD Application 의 동기화·상태·최근 배포 이력이다(spec 의 helm values 는 넣지 않는다).
func SummarizeApplication(u *unstructured.Unstructured, repoURL string) map[string]any {
	o := u.Object
	hist, _, _ := unstructured.NestedSlice(o, "status", "history")
	if len(hist) > 5 {
		hist = hist[len(hist)-5:]
	}
	h := []map[string]any{}
	for _, x := range hist {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		rev := str(m["revision"])
		item := map[string]any{"revision": rev, "deployedAt": str(m["deployedAt"]), "commit_url": nil}
		if rev != "" && !strings.ContainsAny(rev, "/ ") {
			item["commit_url"] = strings.TrimRight(repoURL, "/") + "/commit/" + rev
		}
		h = append(h, item)
	}
	return map[string]any{
		"sync": nestedString(o, "status", "sync", "status"), "revision": nestedString(o, "status", "sync", "revision"),
		"health": nestedString(o, "status", "health", "status"),
		"operation": map[string]string{"phase": nestedString(o, "status", "operationState", "phase"),
			"message": nestedString(o, "status", "operationState", "message"), "finishedAt": nestedString(o, "status", "operationState", "finishedAt")},
		"history": h,
	}
}
