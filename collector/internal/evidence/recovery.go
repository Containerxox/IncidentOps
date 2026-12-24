package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

// 복구 후 상태 확인(감시 루프의 Recovery 구현). 이미 가진 읽기 권한만 쓴다: Argo CD Application get, Deployment get, Pod list, Prometheus 질의.
//
// 원칙: 확인할 수 없으면 "적용됨"이나 "정상"으로 단정하지 않는다.
//   - 아직 진행 중이면 (false, 사유, nil) 을 돌려준다. 감시 루프가 적용 마감까지 기다린다.
//   - 기다려도 Collector 가 판단할 수 없는 상황이면 ErrUncertain 을 감싼 오류를 돌려준다. 감시 루프는 바로 "확인 필요"로 보고한다.

// ErrUncertain 은 "조회는 됐지만 판단할 수 없다"는 뜻이다(일시적인 조회 실패와 구분한다).
var ErrUncertain = errors.New("확인 불가")

func uncertain(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUncertain, fmt.Sprintf(format, a...))
}

// Applied 는 실행된 복구가 실제로 적용됐는가와 그 시각이다.
//   - pod_delete: 삭제 명령의 성공(실행 시각)만으로는 부족하다. 실행 뒤에 만들어진 새 Pod 가 Ready 이고,
//     삭제한 Pod(UID 를 알면)가 사라졌고, Deployment 가 원하는 수만큼 사용 가능해야 적용으로 본다. 적용 시각은 새 Pod 가 Ready 가 된 시각이다.
//   - pr_merge: 병합만으로는 적용되지 않는다. Argo CD 의 현재 Sync 상태가 Synced 이고 현재 Revision 이 merge SHA 이며(history 의 deployedAt),
//     대상 Deployment 의 롤링 업데이트가 끝나야(observedGeneration·updated·available) 적용으로 본다.
//     merge SHA 배포 뒤 다른 커밋이 배포됐으면 그 커밋이 변경을 포함하는지 Collector 는 알 수 없으므로 ErrUncertain 이다.
func (c *Collector) Applied(ctx context.Context, st *incident.State) (bool, time.Time, string, error) {
	c.defaults()
	la := st.LastAction
	if la == nil {
		return false, time.Time{}, "실행 기록 없음", nil
	}
	cctx, cancel := context.WithTimeout(ctx, c.Cfg.CallTimeout)
	defer cancel()
	switch la.Kind {
	case "pod_delete":
		return c.podReplaced(cctx, st)
	case "pr_merge":
		return c.mergeApplied(cctx, st)
	}
	return false, time.Time{}, "", uncertain("알 수 없는 조치 종류 %q", la.Kind)
}

// podReplaced 는 Pod 삭제 뒤 새 Pod 가 만들어져 Ready 가 됐는가다.
//
// 시각 비교: Pod 의 creationTimestamp 는 초 단위로 잘린 값이고 executed_at 은 밀리초까지 있다. 삭제 직후 같은 초에 만들어진
// 새 Pod 를 놓치지 않도록 executed_at 도 초 단위로 내려 비교한다. 이때 삭제 직전 같은 초에 만들어진 기존 Pod 는 시각으로 구분할 수
// 없으므로, 이 Deployment 소속의 Ready Pod 를 직접 세어 원하는 수를 채웠는지도 본다(Deployment status 는 늦게 갱신될 수 있다).
func (c *Collector) podReplaced(ctx context.Context, st *incident.State) (bool, time.Time, string, error) {
	la, k := st.LastAction, st.Key
	plan := PlanFor(k, c.Cfg.TargetNamespace, PlanOptions{})
	if k.Namespace != c.Cfg.TargetNamespace || len(plan.Deployments) == 0 {
		return false, time.Time{}, "", uncertain("Pod 재생성을 확인할 Deployment 가 없다(%s/%s)", k.Namespace, k.Workload)
	}
	since := la.ExecutedAt.Truncate(time.Second)
	var at time.Time
	for _, name := range plan.Deployments {
		d, err := c.Kube.GetDeployment(ctx, k.Namespace, name)
		if err != nil {
			return false, time.Time{}, "", err
		}
		if d == nil {
			return false, time.Time{}, "", uncertain("Deployment %s 없음", name)
		}
		if ok, why := rolledOut(d.Generation, d.Status, want(d.Spec.Replicas)); !ok {
			return false, time.Time{}, "Pod 재생성 대기(" + name + " " + why + ")", nil
		}
		sel, err := metav1.LabelSelectorAsSelector(d.Spec.Selector)
		if err != nil || d.Spec.Selector == nil {
			return false, time.Time{}, "", uncertain("Deployment %s 의 selector 를 읽을 수 없다", name)
		}
		pods, err := c.Kube.ListPods(ctx, k.Namespace, sel.String(), "")
		if err != nil {
			return false, time.Time{}, "", err
		}
		var newest time.Time
		readyPods := int32(0)
		for _, p := range pods {
			if la.PodUID != "" && string(p.UID) == la.PodUID {
				return false, time.Time{}, "삭제한 Pod 가 아직 남아 있다(종료 중일 수 있음)", nil
			}
			if p.DeletionTimestamp != nil || !ownedByDeployment(&p, name) {
				continue
			}
			for _, cond := range p.Status.Conditions {
				if cond.Type != corev1.PodReady || cond.Status != corev1.ConditionTrue {
					continue
				}
				readyPods++
				if !p.CreationTimestamp.Time.Before(since) && cond.LastTransitionTime.After(newest) {
					newest = cond.LastTransitionTime.UTC()
				}
			}
		}
		if newest.IsZero() {
			return false, time.Time{}, "실행 뒤 새로 만들어진 Ready Pod 없음(" + name + ")", nil
		}
		if n := want(d.Spec.Replicas); readyPods < n {
			return false, time.Time{}, fmt.Sprintf("Pod 재생성 대기(%s Ready Pod %d/%d)", name, readyPods, n), nil
		}
		if newest.After(at) {
			at = newest
		}
	}
	return true, at, "새 Pod Ready 시각 기준", nil
}

// ownedByDeployment 는 Pod 가 이 Deployment 의 ReplicaSet 이 만든 것인가다. 라벨만 같은 단독 Pod 나 다른 워크로드의 Pod 를 제외한다.
// Collector 에는 ReplicaSet 조회 권한이 없으므로 이름으로 본다: Deployment 컨트롤러는 ReplicaSet 이름을 <Deployment>-<pod-template-hash> 로 짓는다.
func ownedByDeployment(p *corev1.Pod, name string) bool {
	ref, hash := metav1.GetControllerOf(p), p.Labels[appsv1.DefaultDeploymentUniqueLabelKey]
	return ref != nil && ref.Kind == "ReplicaSet" && ref.APIVersion == "apps/v1" && hash != "" && ref.Name == name+"-"+hash
}

// mergeApplied 는 PR 병합이 Argo CD 동기화와 롤링 업데이트로 실제 반영됐는가다.
func (c *Collector) mergeApplied(ctx context.Context, st *incident.State) (bool, time.Time, string, error) {
	la, k := st.LastAction, st.Key
	if la.MergeSHA == "" || la.ArgoApp == "" {
		return false, time.Time{}, "", uncertain("merge SHA 또는 Argo 앱 정보 없음")
	}
	u, err := c.Kube.GetCustom(ctx, GVRApplication, c.Cfg.ArgoNamespace, la.ArgoApp)
	if err != nil {
		return false, time.Time{}, "", err
	}
	if u == nil {
		return false, time.Time{}, "", uncertain("Argo 앱 %s 없음", la.ArgoApp)
	}
	app := SummarizeApplication(u, "")
	if fix, ok := configFix(st); ok {
		return c.configApplied(ctx, st, app, fix)
	}
	cur, sync, health := fmt.Sprint(app["revision"]), fmt.Sprint(app["sync"]), fmt.Sprint(app["health"])
	var deployed time.Time
	laterRev := ""
	if h, ok := app["history"].([]map[string]any); ok { // 오래된 것부터 최신 순서
		for _, x := range h {
			rev := fmt.Sprint(x["revision"])
			switch {
			case rev == la.MergeSHA:
				deployed, laterRev = incident.ParseTime(fmt.Sprint(x["deployedAt"])), ""
			case !deployed.IsZero():
				laterRev = rev
			}
		}
	}
	short := func(s string) string {
		if len(s) > 12 {
			return s[:12]
		}
		return s
	}
	if cur != la.MergeSHA {
		if !deployed.IsZero() {
			// merge SHA 가 배포된 적은 있지만 지금은 다른 Revision 이다. 이후 커밋이 변경을 포함하는지(되돌렸는지) Collector 는 모른다.
			if laterRev == "" {
				laterRev = cur
			}
			return false, time.Time{}, "", uncertain("merge SHA 배포 뒤 다른 Revision %s 가 배포됨(현재 %s). 변경 포함 여부 확인 불가", short(laterRev), short(cur))
		}
		return false, time.Time{}, fmt.Sprintf("Argo %s 가 merge SHA 를 아직 동기화하지 않음(현재 %s, %s)", la.ArgoApp, short(cur), sync), nil
	}
	if sync != "Synced" {
		return false, time.Time{}, fmt.Sprintf("Argo %s 동기화 진행 중(sync=%s)", la.ArgoApp, sync), nil
	}
	if deployed.IsZero() {
		return false, time.Time{}, "Argo history 에 merge SHA 배포 기록이 아직 없음", nil
	}
	// parking-guardian 앱의 Deployment 장애면 롤링 업데이트 완료까지 확인한다. 그 밖(KEDA·Karpenter 설정 등)은 앱 Health 와 동기화 시각으로 본다.
	plan := PlanFor(k, c.Cfg.TargetNamespace, PlanOptions{})
	if la.ArgoApp != "parking-guardian" || len(plan.Deployments) == 0 || k.Namespace != c.Cfg.TargetNamespace {
		if health != "Healthy" {
			return false, time.Time{}, fmt.Sprintf("Argo %s Health=%s", la.ArgoApp, health), nil
		}
		return true, deployed, "Argo 동기화 시각 기준(Synced·Healthy)", nil
	}
	at := deployed
	for _, name := range plan.Deployments {
		d, err := c.Kube.GetDeployment(ctx, k.Namespace, name)
		if err != nil {
			return false, time.Time{}, "", err
		}
		if d == nil {
			return false, time.Time{}, "", uncertain("Deployment %s 없음", name)
		}
		if ok, why := rolledOut(d.Generation, d.Status, want(d.Spec.Replicas)); !ok {
			return false, time.Time{}, "롤링 업데이트 진행 중(" + name + " " + why + ")", nil
		}
		for _, cond := range d.Status.Conditions {
			if cond.Type == "Progressing" && cond.Reason == "NewReplicaSetAvailable" && cond.LastUpdateTime.After(at) {
				at = cond.LastUpdateTime.UTC()
			}
		}
	}
	return true, at, "Argo 동기화(Synced, 현재 Revision = merge SHA)와 롤링 업데이트 완료 기준", nil
}

// ConfigFix 는 L6 가 상태에 남긴 설정 복원 PR 의 대상과 값이다(state.config_pr).
type ConfigFix struct {
	ActionID   string `json:"action_id"`
	Deployment string `json:"deployment"`
	Container  string `json:"container"`
	From       string `json:"from"`
	To         string `json:"to"`
	Number     int    `json:"number"`
	URL        string `json:"url"`
}

// configFix 는 마지막 조치가 설정 복원 PR 이면 그 내용이다.
func configFix(st *incident.State) (ConfigFix, bool) {
	var f ConfigFix
	if st.LastAction == nil || json.Unmarshal(st.Extra["config_pr"], &f) != nil || f.ActionID != st.LastAction.ActionID {
		return ConfigFix{}, false
	}
	return f, f.Deployment != "" && f.Container != "" && f.To != ""
}

// configApplied 는 설정 복원이 클러스터에 실제로 반영됐는가다. Revision 문자열보다 실제 값을 본다:
// Config 저장소는 다른 커밋(이미지 태그 등)이 자주 올라와 현재 Revision 이 merge SHA 와 다를 수 있다.
// 조건: Argo Synced, merge SHA 이거나 병합 뒤에 배포된 Revision, Deployment 의 limit 이 복원 값, 롤링 업데이트 완료.
func (c *Collector) configApplied(ctx context.Context, st *incident.State, app map[string]any, f ConfigFix) (bool, time.Time, string, error) {
	la, k := st.LastAction, st.Key
	if f.Deployment != k.Workload || k.Namespace != c.Cfg.TargetNamespace {
		return false, time.Time{}, "", uncertain("설정 복원 대상이 사건의 workload 와 다르다")
	}
	expect, err := resource.ParseQuantity(f.To)
	if err != nil {
		return false, time.Time{}, "", uncertain("복원 값 형식 오류")
	}
	cur, sync, health := fmt.Sprint(app["revision"]), fmt.Sprint(app["sync"]), fmt.Sprint(app["health"])
	if sync != "Synced" {
		return false, time.Time{}, fmt.Sprintf("Argo %s 동기화 안 됨(sync=%s, health=%s)", la.ArgoApp, sync, health), nil
	}
	var deployed time.Time
	if h, ok := app["history"].([]map[string]any); ok {
		for _, x := range h {
			at := incident.ParseTime(fmt.Sprint(x["deployedAt"]))
			if fmt.Sprint(x["revision"]) == la.MergeSHA || !at.Before(la.ExecutedAt.Truncate(time.Second)) {
				deployed = at
				if fmt.Sprint(x["revision"]) == cur {
					break
				}
			}
		}
	}
	if deployed.IsZero() {
		return false, time.Time{}, fmt.Sprintf("Argo %s 가 병합 뒤 Revision 을 아직 배포하지 않음(현재 %.12s)", la.ArgoApp, cur), nil
	}
	d, err := c.Kube.GetDeployment(ctx, k.Namespace, f.Deployment)
	if err != nil {
		return false, time.Time{}, "", err
	}
	if d == nil {
		return false, time.Time{}, "", uncertain("Deployment %s 없음", f.Deployment)
	}
	limit, found := containerLimit(d, f.Container)
	if !found || limit.Cmp(expect) != 0 {
		return false, time.Time{}, fmt.Sprintf("Deployment 의 limit 이 아직 %s (기대 %s)", limit.String(), f.To), nil
	}
	if ok, why := rolledOut(d.Generation, d.Status, want(d.Spec.Replicas)); !ok {
		return false, time.Time{}, "롤링 업데이트 진행 중(" + f.Deployment + " " + why + ")", nil
	}
	at := deployed
	for _, cond := range d.Status.Conditions {
		if cond.Type == "Progressing" && cond.Reason == "NewReplicaSetAvailable" && cond.LastUpdateTime.After(at) {
			at = cond.LastUpdateTime.UTC()
		}
	}
	return true, at, "Argo 동기화, Deployment 의 limit 복원, 롤링 업데이트 완료 기준", nil
}

func containerLimit(d *appsv1.Deployment, name string) (resource.Quantity, bool) {
	for _, ct := range d.Spec.Template.Spec.Containers {
		if ct.Name == name {
			q, ok := ct.Resources.Limits[corev1.ResourceMemory]
			return q, ok
		}
	}
	return resource.Quantity{}, false
}

func want(r *int32) int32 {
	if r == nil {
		return 1
	}
	return *r
}

// rolledOut 은 Deployment 가 최신 세대를 원하는 수만큼 사용 가능한 상태인가다.
func rolledOut(gen int64, s appsv1.DeploymentStatus, want int32) (bool, string) {
	if s.ObservedGeneration < gen || s.UpdatedReplicas < want || s.AvailableReplicas < want || s.UnavailableReplicas > 0 {
		return false, fmt.Sprintf("updated %d/%d, available %d, unavailable %d", s.UpdatedReplicas, want, s.AvailableReplicas, s.UnavailableReplicas)
	}
	return true, ""
}

// alertMatchLabels 는 ALERTS 에서 이 사건의 알림을 고르는 라벨이다. environment·cluster 는 externalLabels 라 ALERTS 에 없다.
var alertMatchLabels = []string{"namespace", "workload", "fault_class"}

// keyLabel 은 검증된 사건 키의 값이다. 알림 라벨(st.Labels)은 알림마다 바뀔 수 있으므로 쓰지 않는다.
func keyLabel(k incident.Key, l string) string {
	switch l {
	case "namespace":
		return k.Namespace
	case "workload":
		return k.Workload
	}
	return k.FaultClass
}

// AlertsQuery 는 사건의 알림이 Prometheus 에서 아직 firing 인지 보는 질의다. 라벨 값은 사건 키(st.Key)에서 가져온다.
func AlertsQuery(st *incident.State) string {
	parts := []string{`alertstate="firing"`, fmt.Sprintf(`alertname=%q`, st.Alertname)}
	for _, l := range alertMatchLabels {
		parts = append(parts, fmt.Sprintf(`%s=%q`, l, keyLabel(st.Key, l)))
	}
	sort.Strings(parts[2:])
	return "ALERTS{" + strings.Join(parts, ",") + "}"
}

// RuleGroup 은 IncidentOps 장애 규칙 그룹 이름이다(k8s/rules/incidentops-rules.yaml).
const RuleGroup = "incidentops.faults"

// RuleEvalMaxAge 보다 오래 규칙 평가가 없으면 ALERTS 가 비어 있어도 "해소"로 보지 않는다 [가정].
const RuleEvalMaxAge = 5 * time.Minute

// RuleFreshnessQuery 는 IncidentOps 규칙이 마지막으로 평가된 뒤 지난 시간(초)이다.
// rule_group 라벨은 "<파일>;<그룹>" 형식이다 [추정, V39]. Prometheus 자체 지표가 수집되지 않으면 결과가 없다.
var RuleFreshnessQuery = fmt.Sprintf(`time() - max(prometheus_rule_group_last_evaluation_timestamp_seconds{rule_group=~".*;%s"})`,
	strings.ReplaceAll(RuleGroup, ".", `\\.`))

// Firing 은 알림 조건이 지금 참인가(Prometheus ALERTS). Alertmanager 의 resolved 전달 지연과 무관하게 바로 바뀐다.
// ALERTS 가 비어 있다는 것은 "규칙이 평가되고 있는데 조건이 거짓"일 때만 해소로 본다. 규칙 평가를 확인할 수 없으면 ErrUncertain 이다.
// 같은 장애의 다른 워크로드 알림이 섞이지 않도록 결과 라벨도 사건 키와 다시 대조한다.
func (c *Collector) Firing(ctx context.Context, st *incident.State) (bool, error) {
	c.defaults()
	cctx, cancel := context.WithTimeout(ctx, c.Cfg.CallTimeout)
	defer cancel()
	fresh, err := c.Prom.Query(cctx, RuleFreshnessQuery)
	if err != nil {
		return false, err
	}
	if len(fresh) == 0 {
		return false, uncertain("IncidentOps 규칙 평가 지표 없음(Prometheus 자체 지표 미수집 또는 규칙 미적용)")
	}
	age, perr := strconv.ParseFloat(fresh[0].Value, 64)
	if perr != nil || age < 0 || age > RuleEvalMaxAge.Seconds() {
		return false, uncertain("IncidentOps 규칙이 최근 %s 안에 평가되지 않음(%s초)", RuleEvalMaxAge, fresh[0].Value)
	}
	res, err := c.Prom.Query(cctx, AlertsQuery(st))
	if err != nil {
		return false, err
	}
	for _, s := range res {
		match := s.Metric["alertname"] == "" || s.Metric["alertname"] == st.Alertname
		for _, l := range alertMatchLabels {
			if v, ok := s.Metric[l]; ok && v != keyLabel(st.Key, l) { // 라벨이 없으면 보수적으로 일치로 본다(정상으로 단정하지 않는 쪽)
				match = false
			}
		}
		if match {
			return true, nil
		}
	}
	return false, nil
}
