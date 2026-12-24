package pipeline

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

func reportState(status, kind string) (*incident.State, incident.Notice) {
	at := func(s string) incident.Timestamp {
		t, _ := time.Parse(time.RFC3339Nano, s)
		return incident.TS(t)
	}
	const aid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	st := &incident.State{IncidentID: "INC-005", Severity: "warning", LastAction: &incident.LastAction{ActionID: aid, Kind: "pod_delete", Status: "executed",
		ExecutedAt: at("2026-12-24T10:11:31.480Z"), PodUID: "aaaaaaaa-1111-2222-3333-444444444444"},
		RecoveryCheck: &incident.RecoveryCheck{ActionID: aid, Status: status, AppliedAt: at("2026-12-24T10:11:32Z"), CheckedAt: at("2026-12-24T10:13:22Z"),
			Observed: &incident.RecoveryObserved{Deployment: "io-live-web2", Desired: 2, Ready: 2,
				NewPods: []incident.ObservedPod{{Name: "io-live-web2-0000000000-bbbbb", UID: "bbbbbbbb-1111-2222-3333-444444444444"}}}},
		Extra: map[string]json.RawMessage{"approval_executor": json.RawMessage(
			`{"before":{"pod":"io-live-web2-0000000000-aaaaa","uid":"aaaaaaaa-1111-2222-3333-444444444444","desired":2,"ready_others":1}}`)}}
	st.Key.Environment, st.Key.Cluster, st.Key.Namespace, st.Key.Workload, st.Key.FaultClass = "dev", "pg-dev", "parking-guardian", "io-live-web2", "not-ready"
	return st, incident.Notice{ID: "recovery-" + aid[:12] + "-" + kind, Kind: kind, Detail: "적용 확인 2026-12-24T10:11:32.000Z"}
}

func TestRecoveryReport(t *testing.T) {
	for _, c := range []struct {
		status, kind string
		want         []string
		not          []string
	}{
		{incident.RecoveryResolved, "recovery_confirmed", []string{"[복구 확인 완료]", "조치 전 1/2 → 판정 시 2/2", "aaaaa", "bbbbb", "19:11:31 KST", "(실행 후 1초)", "(실행 후 1분 51초)", "임시 완화"},
			[]string{"10:11:32", "pod_delete", "30m0s", "Collector 판정", "지속 의심", "확인하지 못했습니다"}},
		{incident.RecoveryPersist, "recovery_persist", []string{"❌", "지속 의심", "계속 발생 조건에 해당함", "자동으로 다시 실행하지 않습니다"}, []string{"복구 확인 완료", "해소됨"}},
		{incident.RecoveryUnconfirmed, "recovery_unconfirmed", []string{"❓", "복구 결과 확인 필요", "실패로 단정하지 않으며", "해소 통지가 오지 않았습니다"}, []string{"복구 확인 완료", "지속 의심"}},
	} {
		st, n := reportState(c.status, c.kind)
		switch c.kind {
		case "recovery_persist": // 30분 뒤 판정한 상황
			st.RecoveryCheck.CheckedAt = incident.TS(st.RecoveryCheck.AppliedAt.Add(30*time.Minute + 700*time.Millisecond))
			n.Detail = "적용 2026-12-24T10:11:32.000Z 이후 30m0s 동안 알림 조건 유지"
			c.want = append(c.want, "30분이 지나도", "(실행 후 30분 1초)")
		case "recovery_unconfirmed":
			n.Detail = "알림 조건은 풀렸지만 Alertmanager resolved 가 오지 않았다"
		}
		got := noticeMessage(st, n)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q 없음\n%s", c.kind, w, got)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q 있으면 안 됨", c.kind, w)
			}
		}
		if dir := os.Getenv("IO_PREVIEW_DIR"); dir != "" {
			_ = os.WriteFile(dir+"/"+c.kind+".txt", []byte(got), 0o600)
		}
	}
}

func TestRecoveryReportFallsBackForOtherActionOrOldState(t *testing.T) {
	st, n := reportState(incident.RecoveryResolved, "recovery_confirmed")
	st.RecoveryCheck.Observed, st.Extra = nil, nil
	if got := noticeMessage(st, n); !strings.Contains(got, "조치 전 확인하지 못했습니다 → 판정 시 확인하지 못했습니다") || !strings.Contains(got, "새 Pod: 확인하지 못했습니다") {
		t.Fatal(got)
	}
	st.LastAction.ActionID = "other"
	if got := noticeMessage(st, n); !strings.Contains(got, "· INC-005") || strings.Contains(got, "복구 전후") {
		t.Fatal(got)
	}
}
