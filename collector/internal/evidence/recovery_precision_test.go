package evidence

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

// INC-004(2026-12-24) 회귀: 삭제 요청 시각은 밀리초, Pod 생성 시각은 초 단위다. 같은 초의 새 Pod 를 놓치지 않으면서
// 기존 Pod 를 새 Pod 로 잘못 보지 않는지 확인한다.

func depN(replicas int32) *appsv1.Deployment {
	d := workerDep(1, 1, replicas, replicas)
	d.Spec.Replicas = &replicas
	return d
}

func edit(p *corev1.Pod, fn func(*corev1.Pod)) *corev1.Pod { fn(p); return p }

func TestPodReplacedSecondPrecision(t *testing.T) {
	const exec = 10*time.Minute + 803*time.Millisecond // t0 는 초 단위다: 삭제 요청은 10:00.803
	const sec = 10 * time.Minute
	old := func(uid string) *corev1.Pod { return workerPod("peer-"+uid, uid, 0, time.Minute) }
	fresh := func() *corev1.Pod { return workerPod("new", "uid-new", sec, sec+time.Second) }
	cases := []struct {
		name string
		objs []runtime.Object
		want string // 비어 있으면 적용
	}{
		{"같은 초에 생성된 새 Pod(INC-004)", []runtime.Object{depN(2), old("p1"), fresh()}, ""},
		{"같은 초에 생성·Ready", []runtime.Object{depN(1), workerPod("new", "uid-new", sec, sec)}, ""},
		{"다음 초에 생성", []runtime.Object{depN(1), workerPod("new", "uid-new", sec+time.Second, sec+2*time.Second)}, ""},
		{"1초 전에 생성된 기존 Pod", []runtime.Object{depN(1), workerPod("peer", "p1", sec-time.Second, sec+time.Second)}, "새로 만들어진 Ready Pod 없음"},
		{"기존 정상 Pod 만 있음", []runtime.Object{depN(2), old("p1"), old("p2")}, "새로 만들어진 Ready Pod 없음"},
		{"기존 Pod 가 삭제 뒤에 Ready 로 돌아옴", []runtime.Object{depN(1), workerPod("peer", "p1", 0, sec+5*time.Second)}, "새로 만들어진 Ready Pod 없음"},
		{"삭제한 Pod(UID)가 같은 초 새 Pod 와 함께 남아 있음", []runtime.Object{depN(1), workerPod("old", "uid-old", sec, sec+time.Second), fresh()}, "삭제한 Pod 가 아직 남아 있다"},
		{"삭제한 Pod 만 같은 초 생성", []runtime.Object{depN(1), workerPod("old", "uid-old", sec, sec+time.Second)}, "삭제한 Pod 가 아직 남아 있다"},
		{"같은 초 새 Pod 가 Ready 아님", []runtime.Object{depN(1), workerPod("new", "uid-new", sec, 0)}, "새로 만들어진 Ready Pod 없음"},
		{"같은 초 새 Pod 가 종료 중", []runtime.Object{depN(1), edit(fresh(), func(p *corev1.Pod) {
			n := metav1.NewTime(t0.Add(sec + 3*time.Second))
			p.DeletionTimestamp, p.Finalizers = &n, []string{"test/hold"}
		})}, "새로 만들어진 Ready Pod 없음"},
		// 삭제 직전 같은 초에 만들어진 다른 Pod: 시각으로는 구분할 수 없다. 대체 Pod 가 아직 없으면 실제 Ready 수가 모자란다(status 가 늦게 갱신돼도).
		{"같은 초의 기존 Pod, 대체 Pod 없음", []runtime.Object{depN(2), workerPod("peer", "p1", sec, sec+time.Second)}, "Ready Pod 1/2"},
		{"라벨만 같은 단독 Pod", []runtime.Object{depN(1), edit(fresh(), func(p *corev1.Pod) { p.OwnerReferences = nil })}, "새로 만들어진 Ready Pod 없음"},
		{"라벨이 같은 다른 Deployment 의 Pod", []runtime.Object{depN(1), edit(fresh(), func(p *corev1.Pod) { p.OwnerReferences = ownedBy("ReplicaSet", "inference-worker-b-abc12") })}, "새로 만들어진 Ready Pod 없음"},
		{"라벨이 같은 StatefulSet 의 Pod", []runtime.Object{depN(1), edit(fresh(), func(p *corev1.Pod) { p.OwnerReferences = ownedBy("StatefulSet", "inference-worker-abc12") })}, "새로 만들어진 Ready Pod 없음"},
		{"controller 가 아닌 소유자", []runtime.Object{depN(1), edit(fresh(), func(p *corev1.Pod) { p.OwnerReferences[0].Controller = nil })}, "새로 만들어진 Ready Pod 없음"},
		{"다른 소속 Pod 는 Ready 수에 넣지 않음", []runtime.Object{depN(2), fresh(), edit(old("p1"), func(p *corev1.Pod) { p.OwnerReferences = nil })}, "Ready Pod 1/2"},
	}
	col := collector(newKube(), &recProm{})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := state("not-ready", "inference-worker")
			st.LastAction = &incident.LastAction{ActionID: "a", Kind: "pod_delete", Status: "executed", ExecutedAt: incident.TS(t0.Add(exec)), PodUID: "uid-old"}
			col.Kube = recoveryKube(nil, c.objs...)
			ok, at, d, err := col.Applied(context.Background(), st)
			if err != nil {
				t.Fatal(err)
			}
			if ok != (c.want == "") || !strings.Contains(d, c.want) {
				t.Fatalf("적용=%v 사유=%q, 기대 사유=%q", ok, d, c.want)
			}
			if ok && at.IsZero() {
				t.Fatal("적용 시각이 없다")
			}
		})
	}
}

// INC-004 와 같은 형식(값은 합성): L5 가 쓰는 상태 JSON 의 밀리초 시각과 초 단위 Pod 시각을 문자열 그대로 읽어 확인한다.
func TestPodReplacedFromStateJSON(t *testing.T) {
	st := state("not-ready", "inference-worker")
	if err := json.Unmarshal([]byte(`{"action_id":"act-1","kind":"pod_delete","status":"executed","executed_at":"2026-12-19T03:10:00.803Z","occurrence":0,"pod_uid":"uid-old"}`), &st.LastAction); err != nil {
		t.Fatal(err)
	}
	at := func(s string) metav1.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return metav1.NewTime(v)
	}
	pod := func(uid, created, ready string) *corev1.Pod {
		return edit(workerPod(uid, uid, 0, time.Minute), func(p *corev1.Pod) {
			p.CreationTimestamp, p.Status.Conditions[0].LastTransitionTime = at(created), at(ready)
		})
	}
	col := collector(newKube(), &recProm{})
	col.Kube = recoveryKube(nil, depN(2), pod("uid-peer", "2026-12-19T02:50:00Z", "2026-12-19T02:50:01Z"), pod("uid-new", "2026-12-19T03:10:00Z", "2026-12-19T03:10:01Z"))
	ok, applied, d, err := col.Applied(context.Background(), st)
	if err != nil || !ok || applied.Format(time.RFC3339) != "2026-12-19T03:10:01Z" {
		t.Fatal(ok, applied, d, err)
	}
}
