package evidence

import (
	"context"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

func TestObserveReportsNewPodsWithoutChangingJudgment(t *testing.T) {
	const sec = 10 * time.Minute
	st := state("not-ready", "inference-worker")
	st.LastAction = &incident.LastAction{ActionID: "a", Kind: "pod_delete", Status: "executed", ExecutedAt: incident.TS(t0.Add(sec)), PodUID: "uid-old"}
	col := collector(newKube(), &recProm{})
	col.Kube = recoveryKube(nil, depN(2), workerPod("peer", "p1", 0, time.Minute), workerPod("new", "uid-new", sec, sec+time.Second))
	o, err := col.Observe(context.Background(), st)
	if err != nil || o == nil || o.Ready != 2 || o.Desired != 2 || len(o.NewPods) != 1 || o.NewPods[0].UID != "uid-new" {
		t.Fatalf("observed=%+v err=%v", o, err)
	}
	st.LastAction.Kind = "pr_merge"
	if o, err := col.Observe(context.Background(), st); o != nil || err != nil {
		t.Fatalf("pr_merge: %+v %v", o, err)
	}
}
