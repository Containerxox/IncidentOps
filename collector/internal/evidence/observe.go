package evidence

import (
	"context"
	"fmt"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

// Observe 는 복구 보고에 보여 줄 현재 값(Ready 수, 새 Pod)을 읽는다. 판정에는 쓰지 않는다.
// Applied 와 같은 읽기 권한만 쓴다(Deployment get, Pod list). pod_delete 가 아니거나 대상 Deployment 가 없으면 nil 이다.
func (c *Collector) Observe(ctx context.Context, st *incident.State) (*incident.RecoveryObserved, error) {
	c.defaults()
	la, k := st.LastAction, st.Key
	if la == nil || k.Namespace != c.Cfg.TargetNamespace {
		return nil, nil
	}
	fix, isFix := configFix(st)
	if la.Kind != "pod_delete" && !(la.Kind == "pr_merge" && isFix) {
		return nil, nil
	}
	plan := PlanFor(k, c.Cfg.TargetNamespace, PlanOptions{})
	if len(plan.Deployments) != 1 {
		return nil, nil
	}
	name := plan.Deployments[0]
	cctx, cancel := context.WithTimeout(ctx, c.Cfg.CallTimeout)
	defer cancel()
	d, err := c.Kube.GetDeployment(cctx, k.Namespace, name)
	if err != nil || d == nil || d.Spec.Selector == nil {
		return nil, err
	}
	sel, err := metav1.LabelSelectorAsSelector(d.Spec.Selector)
	if err != nil {
		return nil, err
	}
	pods, err := c.Kube.ListPods(cctx, k.Namespace, sel.String(), "")
	if err != nil {
		return nil, err
	}
	out := &incident.RecoveryObserved{Deployment: name, Desired: want(d.Spec.Replicas)}
	since := la.ExecutedAt.Truncate(time.Second)
	if isFix {
		if q, ok := containerLimit(d, fix.Container); ok {
			out.MemoryLimit = q.String()
		}
		u, err := c.Kube.GetCustom(cctx, GVRApplication, c.Cfg.ArgoNamespace, la.ArgoApp)
		if err != nil {
			return nil, err
		}
		if u != nil {
			app := SummarizeApplication(u, "")
			out.ArgoRevision, out.ArgoSync, out.ArgoHealth = fmt.Sprint(app["revision"]), fmt.Sprint(app["sync"]), fmt.Sprint(app["health"])
		}
	}
	for _, p := range pods {
		if p.DeletionTimestamp != nil || string(p.UID) == la.PodUID || !ownedByDeployment(&p, name) {
			continue
		}
		for _, cond := range p.Status.Conditions {
			if cond.Type != corev1.PodReady || cond.Status != corev1.ConditionTrue {
				continue
			}
			out.Ready++
			if !p.CreationTimestamp.Time.Before(since) && len(out.NewPods) < 3 {
				out.NewPods = append(out.NewPods, incident.ObservedPod{Name: p.Name, UID: string(p.UID)})
			}
		}
	}
	sort.Slice(out.NewPods, func(i, j int) bool { return out.NewPods[i].Name < out.NewPods[j].Name })
	return out, nil
}
