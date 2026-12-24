package pipeline

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

const prState = `{"action_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","number":7,"url":"https://github.com/example/config/pull/7",
"title":"[IncidentOps] INC-007 io-lab-oom memory limit 복원","path":"apps/io-lab/deployment.yaml","container":"app","from":"32Mi","to":"128Mi",
"argo_app":"io-lab","merged_by":"operator","merged_at":"2026-12-24T10:11:31Z","merge_sha":"abcdef0123456789abcdef0123456789abcdef01",
"cause_commit":{"sha":"1111111111111111111111111111111111111111","title":"chore: limit <!channel> 낮춤"},
"good_commit":{"sha":"2222222222222222222222222222222222222222"},"verification":{"healthy_seconds":36000,"healthy_peak_bytes":74448896,"healthy_oom":0}}`

func prStateDoc() *incident.State {
	st := &incident.State{IncidentID: "INC-007", Severity: "warning", Extra: map[string]json.RawMessage{
		"config_pr":         json.RawMessage(prState),
		"approval_executor": json.RawMessage(`{"diagnosis":{"cause":"limit 이 낮아졌습니다 <http://evil|여기>","cause_level":"추정"}}`)}}
	st.Key.Environment, st.Key.Cluster, st.Key.Namespace, st.Key.Workload, st.Key.FaultClass = "dev", "pg-dev", "parking-guardian", "io-lab-oom", "oom"
	return st
}

func preview(name, text string) {
	if dir := os.Getenv("IO_PREVIEW_DIR"); dir != "" {
		_ = os.WriteFile(dir+"/"+name+".txt", []byte(text), 0o600)
	}
}

func TestConfigPRMessages(t *testing.T) {
	link := "<https://github.com/example/config/pull/7|#7 [IncidentOps] INC-007 io-lab-oom memory limit 복원>"
	for kind, want := range map[string][]string{
		"config_pr_opened":       {"장애 증상", "OOMKilled", "DevOps Agent 판단", "`111111111111`", "`apps/io-lab/deployment.yaml`", "`32Mi` → `128Mi`", "600분", "71Mi", link, "아직 아무것도 바뀌지 않았고", "pr-check"},
		"config_pr_merged":       {link, "`operator`", "`abcdef012345`", "복구는 아직 확인 전"},
		"config_pr_applied":      {"`io-lab` 동기화 완료", "`128Mi` 반영", "아직 확인 전"},
		"config_pr_stale":        {link, "PR을 닫았으며"},
		"config_pr_closed":       {link, "병합되지 않고"},
		"config_pr_modified":     {link, "사람이 추가한 커밋"},
		"config_pr_check_failed": {link, "병합하지 말고"},
		"config_pr_reminder":     {link, "병합 대기"},
		"config_pr_uncertain":    {"다시 만들지 않고"},
		"config_pr_failed":       {"자동으로 다시 만들지 않습니다"},
		"config_pr_refused":      {"조건을 확인하지 못했습니다"},
	} {
		got := noticeMessage(prStateDoc(), incident.Notice{ID: kind, Kind: kind})
		preview(kind, got)
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q 없음\n%s", kind, w, got)
			}
		}
		for _, bad := range []string{"<!channel>", "<http://evil", "복구 확인 완료", "복구했습니다", "복구됐습니다"} {
			if strings.Contains(got, bad) {
				t.Errorf("%s: %q 있으면 안 됨", kind, bad)
			}
		}
	}
	// 상태에 PR 내용이 없으면 일반 알림 문구를 쓴다
	st := prStateDoc()
	st.Extra = nil
	if got := noticeMessage(st, incident.Notice{Kind: "config_pr_failed"}); !strings.Contains(got, "Draft PR 생성 실패") {
		t.Fatal(got)
	}
}

func TestConfigRecoveryReport(t *testing.T) {
	for _, c := range []struct {
		status, kind string
		want         []string
		not          []string
	}{
		{incident.RecoveryResolved, "recovery_confirmed", []string{"[복구 확인 완료]", "병합한 설정이 적용됐고", "`32Mi` → 복원 값 `128Mi`", "Ready Pod 1/1", "Synced", "#7", "Merge SHA `abcdef012345`", "해소됨"}, []string{"새 Pod:", "Pod 삭제"}},
		{incident.RecoveryPersist, "recovery_persist", []string{"지속 의심", "자동으로 되돌리거나 다시 시도하지 않습니다"}, []string{"복구 확인 완료", "해소됨 ("}},
		{incident.RecoveryUnconfirmed, "recovery_unconfirmed", []string{"복구 결과 확인 필요", "Argo CD 동기화 상태"}, []string{"복구 확인 완료", "해소됨 ("}},
	} {
		st, n := reportState(c.status, c.kind)
		st.LastAction.Kind, st.LastAction.MergeSHA = "pr_merge", "abcdef0123456789abcdef0123456789abcdef01"
		st.Extra = prStateDoc().Extra
		st.RecoveryCheck.Observed = &incident.RecoveryObserved{Deployment: "io-lab-oom", Desired: 1, Ready: 1, MemoryLimit: "128Mi",
			ArgoRevision: "abcdef0123456789abcdef0123456789abcdef01", ArgoSync: "Synced", ArgoHealth: "Healthy"}
		got := noticeMessage(st, n)
		preview("pr-"+c.kind, got)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q 없음\n%s", c.kind, w, got)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q 있으면 안 됨\n%s", c.kind, w, got)
			}
		}
	}
}
