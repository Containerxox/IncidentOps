package pipeline_test

import (
	"encoding/json"
	"testing"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

// 병합 뒤 배포가 확인되면 "배포 확인"만 알린다. resolved 전에는 복구라고 하지 않는다. 알림은 같은 스레드에 한 번씩이다.
func TestConfigPRAppliedThenRecovered(t *testing.T) {
	r := &fakeRecovery{applied: true}
	e := recoveryEnv(t, "pr_merge", r)
	r.appliedAt = e.Clock.Now()
	e.Tick()
	e.Tick()
	if notices(e, "배포 확인") != 1 || notices(e, "복구 확인 완료") != 0 {
		t.Fatal(e.Slack.Posts())
	}
	resolve(e)
	e.Tick()
	if notices(e, "[복구 확인 완료]") != 1 {
		t.Fatal(e.Slack.Posts())
	}
	for _, p := range e.Slack.Posts() {
		if p.ThreadTS != e.OOMState().Thread.TS {
			t.Fatal("다른 스레드", p)
		}
	}
}

// L6 가 추가한 config_pr 과 알림은 Collector 가 상태를 다시 써도 남고, 한 번만 게시된다.
func TestConfigPRStatePreservedAndPosted(t *testing.T) {
	e := recoveryEnv(t, "pr_merge", &fakeRecovery{})
	e.External(oomKey, "INC-001", func(s *incident.State) {
		s.LastAction = nil
		s.Extra = map[string]json.RawMessage{"config_pr": json.RawMessage(`{"path":"apps/io-lab/deployment.yaml","number":3,"from":"32Mi","to":"128Mi"}`)}
		s.AddNotice(incident.Notice{ID: "config_pr_opened-INC-001", Kind: "config_pr_opened"})
	})
	e.Tick()
	e.Tick()
	st := e.OOMState()
	if notices(e, "Draft PR 생성") != 1 || len(st.PendingNotices) != 0 || len(st.Extra["config_pr"]) == 0 {
		t.Fatal(e.Slack.Posts(), st.PendingNotices)
	}
}
