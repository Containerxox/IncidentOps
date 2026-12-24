package evidence

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

// 설정 복원 PR(L6)이 "직전 limit 으로 정상 운영했는가"를 조사와 무관하게 확인할 수 있게 남기는 긴 이력이다(oom 만).
// Pod 는 limit 이 바뀌면 새로 만들어지므로 Pod 별 시계열로 값이 다른 구간을 나눌 수 있다.
const (
	configHistoryWindow = 24 * time.Hour
	configHistoryStep   = 5 * time.Minute
	configHistorySeries = 20  // 넘으면 complete=false (L6 는 판단하지 않는다)
	configHistoryPoints = 300 // 24h / 5m = 289
)

func listed(csv, name string) bool {
	for _, x := range strings.Split(csv, ",") {
		if strings.TrimSpace(x) == name && name != "" {
			return true
		}
	}
	return false
}

type historySeries struct {
	Metric map[string]string `json:"metric"`
	Points int               `json:"points"` // len(values). 크기 제한으로 잘리면 어긋난다
	Values [][2]any          `json:"values"`
}

func configHistoryQueries(ns, wl string) map[string]string {
	sel := podSel(ns, []string{wl})
	return map[string]string{
		"limit":                fmt.Sprintf(`max by (pod, container) (kube_pod_container_resource_limits{%s,resource="memory"})`, sel),
		"working_set":          fmt.Sprintf(`max by (pod, container) (max_over_time(container_memory_working_set_bytes{%s,container!=""}[5m]))`, sel),
		"oom":                  fmt.Sprintf(`max by (pod, container) (kube_pod_container_status_last_terminated_reason{%s,reason="OOMKilled"})`, sel),
		"node_memory_pressure": `max(max_over_time(kube_node_status_condition{condition="MemoryPressure",status="true"}[5m]))`,
	}
}

func (r *run) configHistory(ns, wl string) {
	queries := configHistoryQueries(ns, wl)
	end := r.end
	start := end.Add(-configHistoryWindow)
	series := map[string][]historySeries{}
	complete := true
	for _, name := range []string{"limit", "working_set", "oom", "node_memory_pressure"} {
		ok := r.call("prom-history:"+name, func(ctx context.Context) error {
			res, err := r.c.Prom.QueryRange(ctx, queries[name], start, end, configHistoryStep)
			if err != nil {
				return err
			}
			if len(res) > configHistorySeries {
				res, complete = res[:configHistorySeries], false
			}
			out := make([]historySeries, 0, len(res))
			for _, s := range res {
				if len(s.Values) > configHistoryPoints {
					s.Values, complete = s.Values[len(s.Values)-configHistoryPoints:], false
				}
				out = append(out, historySeries{s.Metric, len(s.Values), s.Values})
			}
			series[name] = out
			return nil
		})
		complete = ok && complete
	}
	r.set("config_history", map[string]any{"window": configHistoryWindow.String(), "step_seconds": int(configHistoryStep.Seconds()),
		"start": incident.ISO(start), "end": incident.ISO(end), "queries": queries, "complete": complete, "series": series})
}
