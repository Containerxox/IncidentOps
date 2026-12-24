package pipeline

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
)

// 복구 확인 결과의 보고서 문구. 판정은 감시 루프가 이미 했고 여기서는 상태에 있는 값을 보여 주기만 한다.
// 확인하지 못한 값은 "확인 못 함"으로 쓰거나 줄을 넣지 않는다.

var kstZone = time.FixedZone("KST", 9*60*60)

func kst(t time.Time) string {
	if t.IsZero() || t.Year() < 2000 {
		return "확인 못 함"
	}
	return t.In(kstZone).Format("01-02 15:04:05") + " KST"
}

// faultNames 는 승인 요청 보고서(L4)와 같은 장애 유형 표시다.
var faultNames = map[string]string{"not-ready": "Pod 준비 안 됨", "oom": "메모리 부족(OOM)", "crash": "반복 종료(CrashLoop)",
	"image-pull": "이미지 받기 실패", "rollout-stalled": "배포 정체", "http-probe": "HTTP 점검 실패", "signal": "서비스 지표 이상"}

var recoveryTitles = map[string]struct{ icon, title string }{
	"recovery_confirmed":   {"✅", "복구 확인 완료"},
	"recovery_persist":     {"❌", "복구 후 장애 지속 의심"},
	"recovery_unconfirmed": {"❓", "복구 결과 확인 필요"},
}

// recoveryReport 는 복구 확인 알림의 보고서다. 현재 확인 상태가 그 알림의 것이 아니면 false(기존 한 줄 문구를 쓴다).
func recoveryReport(st *incident.State, n incident.Notice) (string, bool) {
	head, ok := recoveryTitles[n.Kind]
	rc, la := st.RecoveryCheck, st.LastAction
	if !ok || rc == nil || la == nil || rc.ActionID != la.ActionID || len(la.ActionID) == 0 {
		return "", false
	}
	short := la.ActionID[:min(12, len(la.ActionID))]
	if n.ID != "recovery-"+short+"-"+n.Kind {
		return "", false
	}
	var ax struct {
		Before struct {
			Pod     string `json:"pod"`
			UID     string `json:"uid"`
			Desired *int   `json:"desired"`
			Ready   *int   `json:"ready_others"`
		} `json:"before"`
	}
	_ = json.Unmarshal(st.Extra["approval_executor"], &ax) // 이전 형식이면 비어 있다
	k := st.Key
	fault := faultNames[k.FaultClass]
	if fault == "" {
		fault = mask.Text(k.FaultClass)
	}
	lines := []string{
		fmt.Sprintf("%s *[%s]* `%s` — %s · %s", head.icon, head.title, mask.Text(k.Workload), fault, st.IncidentID),
		fmt.Sprintf("• 환경: `%s`", mask.Text(k.Environment)),
		fmt.Sprintf("• 클러스터: `%s`", mask.Text(k.Cluster)),
		fmt.Sprintf("• Namespace: `%s`", mask.Text(k.Namespace)),
		fmt.Sprintf("• 심각도: `%s`", mask.Text(st.Severity)),
		"────────────────",
		"📌 *최종 판정*",
		"> " + verdict(n.Kind, rc),
	}
	if n.Kind == "recovery_unconfirmed" {
		lines = append(lines, "> 확인하지 못한 이유: "+unconfirmedReason(n.Detail))
	}
	if la.Kind == "pr_merge" {
		return strings.Replace(strings.Join(append(lines, configRecovery(st, n)...), "\n"), "승인한 조치가", "병합한 설정이", 1), true
	}

	lines = append(lines, "", "📊 *복구 전후*")
	samePod := ax.Before.UID != "" && ax.Before.UID == la.PodUID
	before, now := "확인하지 못했습니다", "확인하지 못했습니다"
	if samePod && ax.Before.Ready != nil && ax.Before.Desired != nil {
		before = fmt.Sprintf("%d/%d", *ax.Before.Ready, *ax.Before.Desired)
	}
	o := rc.Observed
	if o != nil {
		now = fmt.Sprintf("%d/%d", o.Ready, o.Desired)
	}
	lines = append(lines, "• Ready Pod: 조치 전 "+before+" → 판정 시 "+now)
	if la.PodUID != "" {
		old := "UID " + shortID(la.PodUID)
		if samePod && ax.Before.Pod != "" {
			old = fmt.Sprintf("`%s` (UID %s)", mask.Text(ax.Before.Pod), shortID(la.PodUID))
		}
		lines = append(lines, "• 삭제한 Pod: "+old)
		switch {
		case o == nil:
			lines = append(lines, "• 새 Pod: 확인하지 못했습니다")
		case len(o.NewPods) == 0:
			lines = append(lines, "• 새 Pod: 판정 시점에 준비된 새 Pod가 없습니다")
		default:
			for _, p := range o.NewPods {
				lines = append(lines, fmt.Sprintf("• 새 Pod: `%s` (UID %s) 준비 완료", mask.Text(p.Name), shortID(p.UID)))
			}
		}
	}
	lines = append(lines, "• 알림: "+map[string]string{
		"recovery_confirmed":   "해소됨 (Alertmanager 해소 통지와 Prometheus 조건 확인)",
		"recovery_persist":     "계속 발생 조건에 해당함",
		"recovery_unconfirmed": "해소 여부를 확정하지 못했습니다",
	}[n.Kind])

	applied := "새 Pod 준비 완료"
	if la.Kind != "pod_delete" {
		applied = "변경 적용 확인"
	}
	lines = append(lines, "", "🕒 *시각* (KST, 순서대로)",
		"• 조치 실행: "+kst(la.ExecutedAt.Time),
		"• "+applied+": "+kst(rc.AppliedAt.Time)+since(la.ExecutedAt.Time, rc.AppliedAt.Time),
		"• 알림 상태 마지막 확인: "+kst(rc.CheckedAt.Time)+since(la.ExecutedAt.Time, rc.CheckedAt.Time),
		"────────────────",
		"⚠️ *후속 대응*")
	switch n.Kind {
	case "recovery_confirmed":
		lines = append(lines, "• 이 조치는 임시 완화이며, 근본 원인이 해결됐다는 뜻은 아닙니다.",
			"• 조사 결과의 원인을 확인하고 같은 알림이 다시 발생하는지 지켜봐 주세요.")
	case "recovery_persist":
		lines = append(lines, "• 자동으로 다시 실행하지 않습니다.", "• 대상 Pod 상태와 최근 변경을 확인하고 추가로 조사해 주세요.")
	default:
		lines = append(lines, "• 실패로 단정하지 않으며, 자동으로 다시 실행하지 않습니다.", "• Deployment, Pod, 알림 상태를 직접 확인해 주세요.")
	}
	return strings.Join(lines, "\n"), true
}

// verdict 는 판정을 한두 문장으로 말한다.
func verdict(kind string, rc *incident.RecoveryCheck) string {
	switch kind {
	case "recovery_confirmed":
		return "복구를 확인했습니다. 승인한 조치가 적용됐고 알림이 해소됐습니다."
	case "recovery_persist":
		if !rc.AppliedAt.IsZero() && rc.CheckedAt.After(rc.AppliedAt.Time) {
			return "조치는 적용됐지만 " + duration(rc.CheckedAt.Sub(rc.AppliedAt.Time).Truncate(time.Minute)) + "이 지나도 알림 조건이 유지됩니다. 장애가 지속되는 것으로 의심됩니다."
		}
		return "조치는 적용됐지만 알림 조건이 유지됩니다. 장애가 지속되는 것으로 의심됩니다."
	}
	return "복구됐는지 확인하지 못했습니다. 실패로 판정한 것은 아닙니다."
}

// unconfirmedReason 은 감시 루프의 내부 사유를 운영자 문장으로 바꾼다. 상세는 남기되 조치 종류 표기는 뺀다.
func unconfirmedReason(detail string) string {
	if strings.Contains(detail, "resolved 가 오지 않았다") {
		return "알림 조건은 풀렸지만 Alertmanager의 해소 통지가 오지 않았습니다."
	}
	_, rest, found := strings.Cut(detail, ": ")
	if found {
		for _, r := range []struct{ prefix, text string }{
			{"resolved 를 받았지만 Prometheus 확인 불가", "해소 통지는 받았지만 Prometheus에서 알림 상태를 확인하지 못했습니다."},
			{"알림 상태 조회 실패", "알림 상태를 조회하지 못했습니다."},
			{"변경 적용 확인", "조치가 적용됐는지 확인하지 못했습니다."},
		} {
			if strings.HasPrefix(detail, r.prefix) {
				return r.text + " (상세: " + mask.Text(rest) + ")"
			}
		}
	}
	return mask.Text(detail)
}

func shortID(uid string) string {
	return uid[:min(8, len(uid))]
}

// duration 은 "1분 51초", "30분" 처럼 쓴다.
func duration(d time.Duration) string {
	s := int(d.Round(time.Second).Seconds())
	var parts []string
	for _, u := range []struct {
		n    int
		name string
	}{{3600, "시간"}, {60, "분"}, {1, "초"}} {
		if v := s / u.n; v > 0 {
			parts = append(parts, fmt.Sprintf("%d%s", v, u.name))
			s -= v * u.n
		}
	}
	if len(parts) == 0 {
		return "1초 미만"
	}
	return strings.Join(parts, " ")
}

// since 는 조치 실행부터의 경과 시간이다. 시각이 없으면 비운다.
func since(from, to time.Time) string {
	if from.IsZero() || to.IsZero() || to.Year() < 2000 || to.Before(from) {
		return ""
	}
	return " (실행 후 " + duration(to.Sub(from)) + ")"
}
