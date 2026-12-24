package evidence

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

func TestConfigHistoryOnlyForListedWorkload(t *testing.T) {
	long := 0
	p := fakeProm{ranged: func(_ context.Context, expr string) ([]Series, error) {
		return []Series{{Metric: map[string]string{"pod": "a", "container": "app"}, Values: [][2]any{{1.0, "1"}, {2.0, "1"}}}}, nil
	}}
	for _, tc := range []struct {
		list string
		want bool
	}{{"", false}, {"other", false}, {"other, inference-worker", true}} {
		c := collector(newKube(), p)
		c.Cfg.ConfigPRWorkloads = tc.list
		b := c.Collect(context.Background(), state("oom", "inference-worker"))
		h, ok := b.Files["config_history"].(map[string]any)
		if ok != tc.want {
			t.Fatalf("%q: config_history=%v", tc.list, ok)
		}
		if ok {
			long++
			// 마스킹을 거친 뒤의 JSON 이 L6 가 읽는 형식이다
			raw, _ := json.Marshal(h)
			var got struct {
				Complete bool                       `json:"complete"`
				Step     int                        `json:"step_seconds"`
				Series   map[string][]historySeries `json:"series"`
			}
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if !got.Complete || got.Step != 300 || len(got.Series) != 4 || got.Series["limit"][0].Points != 2 ||
				got.Series["limit"][0].Metric["pod"] != "a" || got.Series["limit"][0].Values[0][1] != "1" {
				t.Fatalf("%s", raw)
			}
			if out := os.Getenv("IO_TEST_WRITE_HISTORY"); out != "" {
				if err := os.WriteFile(out, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if !strings.Contains(dump(b), "node_memory_pressure") {
				t.Fatal("압박 지표 없음")
			}
		}
	}
	if long != 1 {
		t.Fatal(long)
	}
}

type cfgKube struct {
	Kube
	dep *appsv1.Deployment
	app *unstructured.Unstructured
}

func (k cfgKube) GetDeployment(context.Context, string, string) (*appsv1.Deployment, error) {
	return k.dep, nil
}
func (k cfgKube) GetCustom(context.Context, schema.GroupVersionResource, string, string) (*unstructured.Unstructured, error) {
	return k.app, nil
}

func TestConfigAppliedUsesActualLimit(t *testing.T) {
	merged := t0.Add(-10 * time.Minute)
	dep := func(limit string, updated int32) *appsv1.Deployment {
		one := int32(1)
		return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "io-lab-oom", Generation: 2},
			Spec: appsv1.DeploymentSpec{Replicas: &one, Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{
				Name: "app", Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse(limit)}}}}}}},
			Status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: updated, AvailableReplicas: updated, ReadyReplicas: updated}}
	}
	app := func(rev, sync string, deployedAt time.Time) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{
			"sync": map[string]any{"status": sync, "revision": rev}, "health": map[string]any{"status": "Healthy"},
			"history": []any{map[string]any{"revision": rev, "deployedAt": incident.ISO(deployedAt)}}}}}
	}
	st := state("oom", "io-lab-oom")
	st.LastAction = &incident.LastAction{ActionID: "a1", Kind: "pr_merge", Status: "executed", ArgoApp: "io-lab", MergeSHA: "merge",
		ExecutedAt: incident.TS(merged)}
	st.Extra = map[string]json.RawMessage{"config_pr": json.RawMessage(`{"action_id":"a1","deployment":"io-lab-oom","container":"app","from":"32Mi","to":"128Mi"}`)}
	after := merged.Add(time.Minute)
	for name, tc := range map[string]struct {
		k    cfgKube
		want bool
	}{
		"merge SHA 반영": {cfgKube{dep: dep("128Mi", 1), app: app("merge", "Synced", after)}, true},
		"뒤에 온 CI 커밋":   {cfgKube{dep: dep("128Mi", 1), app: app("ci-commit", "Synced", after)}, true},
		"병합 전 배포만":     {cfgKube{dep: dep("128Mi", 1), app: app("old", "Synced", merged.Add(-time.Hour))}, false},
		"동기화 실패":       {cfgKube{dep: dep("128Mi", 1), app: app("merge", "OutOfSync", after)}, false},
		"limit 미반영":    {cfgKube{dep: dep("32Mi", 1), app: app("merge", "Synced", after)}, false},
		"다른 값":         {cfgKube{dep: dep("512Mi", 1), app: app("merge", "Synced", after)}, false},
		"롤아웃 중":        {cfgKube{dep: dep("128Mi", 0), app: app("merge", "Synced", after)}, false},
	} {
		c := collector(tc.k, fakeProm{})
		ok, _, detail, err := c.Applied(context.Background(), st)
		if err != nil || ok != tc.want {
			t.Errorf("%s: ok=%v detail=%s err=%v", name, ok, detail, err)
		}
	}
}
