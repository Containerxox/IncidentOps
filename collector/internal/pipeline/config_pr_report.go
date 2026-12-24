package pipeline

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
)

// 설정 복원 PR 의 Slack 메시지. 내용은 L6 가 상태에 남긴 config_pr 에서만 읽고, 모두 같은 사건 스레드에 올린다.
// PR 생성·병합·배포는 복구가 아니다. 복구는 감시 루프의 복구 확인 메시지만 말한다.

type configPR struct {
	ActionID  string   `json:"action_id"`
	Number    int      `json:"number"`
	URL       string   `json:"url"`
	Title     string   `json:"title"`
	Path      string   `json:"path"`
	Container string   `json:"container"`
	From      string   `json:"from"`
	To        string   `json:"to"`
	Reasons   []string `json:"reasons"`
	MergedBy  string   `json:"merged_by"`
	MergedAt  string   `json:"merged_at"`
	MergeSHA  string   `json:"merge_sha"`
	ArgoApp   string   `json:"argo_app"`
	Cause     struct {
		SHA   string `json:"sha"`
		Title string `json:"title"`
	} `json:"cause_commit"`
	Good struct {
		SHA string `json:"sha"`
	} `json:"good_commit"`
	Basis struct {
		HealthySeconds int   `json:"healthy_seconds"`
		PeakBytes      int64 `json:"healthy_peak_bytes"`
		OOM            int   `json:"healthy_oom"`
	} `json:"verification"`
}

func loadConfigPR(st *incident.State) (configPR, bool) {
	var p configPR
	ok := json.Unmarshal(st.Extra["config_pr"], &p) == nil && p.Path != ""
	return p, ok
}

// plain 은 외부에서 온 글(조사 결과, 커밋 제목)을 Slack 이 링크·멘션·서식으로 해석하지 않게 한다.
func plain(s string) string {
	s = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "```", "'''", "\n", " ").Replace(mask.Text(s))
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return s
}

func prLink(p configPR) string {
	label := fmt.Sprintf("#%d %s", p.Number, strings.NewReplacer("|", "/", ">", "→").Replace(mask.Text(p.Title)))
	if !strings.HasPrefix(p.URL, "https://github.com/") || strings.ContainsAny(p.URL, "|<> ") {
		return label
	}
	return "<" + p.URL + "|" + label + ">"
}

func short12(s string) string { return s[:min(12, len(s))] }

func diagnosisLines(st *incident.State) []string {
	var ax struct {
		D struct {
			Cause     string `json:"cause"`
			Level     string `json:"cause_level"`
			Root      string `json:"root"`
			RootLevel string `json:"root_level"`
		} `json:"diagnosis"`
	}
	_ = json.Unmarshal(st.Extra["approval_executor"], &ax)
	line := func(name, text, level string) string {
		if text == "" {
			return "> " + name + ": 조사 결과에서 읽지 못했습니다."
		}
		if level != "" {
			return "> " + name + " [" + plain(level) + "]: " + plain(text)
		}
		return "> " + name + ": " + plain(text)
	}
	return []string{"🔎 *DevOps Agent 판단* (참고용)", line("원인", ax.D.Cause, ax.D.Level), line("근본 원인", ax.D.Root, ax.D.RootLevel)}
}

// configPRMessage 는 config_pr_* 알림의 보고서다. 상태에 내용이 없으면 false(일반 알림 문구를 쓴다).
func configPRMessage(st *incident.State, n incident.Notice) (string, bool) {
	p, ok := loadConfigPR(st)
	if !ok || !strings.HasPrefix(n.Kind, "config_pr_") {
		return "", false
	}
	info, known := noticeInfos[n.Kind]
	if !known {
		return "", false
	}
	lines := []string{noticeTitle(st, info, ""), "────────────────"}
	switch n.Kind {
	case "config_pr_opened":
		lines = append(lines, "📌 *장애 증상*", "> 컨테이너가 메모리 limit을 넘어 종료(OOMKilled)되고 있습니다.", "")
		lines = append(lines, diagnosisLines(st)...)
		lines = append(lines, "", "🧾 *설정을 바꾼 커밋*", fmt.Sprintf("• `%s` %s", short12(p.Cause.SHA), plain(p.Cause.Title)),
			"", "📄 *변경 대상*", "• 파일: `"+plain(p.Path)+"`", "• 필드: `"+plain(p.Container)+"` 컨테이너의 `resources.limits.memory`",
			fmt.Sprintf("• 값: `%s` → `%s`", plain(p.From), plain(p.To)),
			"```", "-  memory: "+plain(p.From), "+  memory: "+plain(p.To), "```",
			"🧪 *복원 근거* — IncidentOps가 Git 이력과 메트릭으로 확인",
			fmt.Sprintf("• 직전 값(`%s` 커밋)으로 %d분 동안 운영했고 OOMKilled %d회, 최대 사용량 %dMi였습니다.",
				short12(p.Good.SHA), p.Basis.HealthySeconds/60, p.Basis.OOM, p.Basis.PeakBytes/(1024*1024)),
			"• 이 값이 앞으로의 사용량에도 충분하다는 뜻은 아닙니다.",
			"", "🔗 *Draft PR*", "• "+prLink(p),
			"⏳ *현재 상태*: 운영자의 검토와 병합을 기다립니다. 아직 아무것도 바뀌지 않았고, 장애는 복구되지 않았습니다.",
			"", "👉 *검토와 병합 방법*",
			"1. PR의 Files changed에서 한 줄만 바뀌는지 확인해 주세요.",
			"2. Ready for review를 눌러 주세요.",
			"3. Update branch 버튼이 있으면 누르고 pr-check가 끝날 때까지 기다려 주세요.",
			"4. pr-check가 통과한 것을 확인하고 병합해 주세요. 실패하면 병합하지 마세요.")
	case "config_pr_merged":
		lines = append(lines, "🔗 "+prLink(p),
			fmt.Sprintf("• 병합: GitHub `%s` · %s", plain(p.MergedBy), kst(incident.ParseTime(p.MergedAt))),
			"• Merge SHA: `"+short12(p.MergeSHA)+"`")
		if n.Detail != "" {
			lines = append(lines, "• ⚠️ 주의: "+plain(n.Detail))
		}
		lines = append(lines, "⏳ *현재 상태*: Argo CD 동기화와 배포를 확인하고 있습니다. 복구는 아직 확인 전입니다.")
	case "config_pr_applied":
		lines = append(lines, "• Argo CD `"+plain(p.ArgoApp)+"` 동기화 완료", fmt.Sprintf("• limit: `%s` 반영, 롤링 업데이트 완료", plain(p.To)))
		if o := st.RecoveryCheck; o != nil && o.Observed != nil {
			lines = append(lines, fmt.Sprintf("• revision `%s` · %s · %s", short12(o.Observed.ArgoRevision), plain(o.Observed.ArgoSync), plain(o.Observed.ArgoHealth)),
				fmt.Sprintf("• Ready Pod %d/%d", o.Observed.Ready, o.Observed.Desired))
		}
		lines = append(lines, "⏳ *현재 상태*: 배포를 확인했습니다. 알림이 해소되는지는 아직 확인 전입니다.")
	default:
		lines = append(lines, "📌 *발생한 상황*", "> "+info.cause)
		detail := n.Detail
		if detail == "" {
			detail = strings.Join(p.Reasons, "; ")
		}
		if detail != "" {
			lines = append(lines, "> 상세: "+plain(detail))
		}
		if p.Number > 0 {
			lines = append(lines, "", "🔗 "+prLink(p))
		}
		lines = append(lines, "", "⚙️ *현재 상태*", "> "+info.state, "", "👉 *후속 대응*", "• "+info.action)
	}
	return strings.Join(lines, "\n"), true
}

// configRecovery 는 pr_merge 복구 확인 보고서의 본문(판정 아래)이다.
func configRecovery(st *incident.State, n incident.Notice) []string {
	rc, la := st.RecoveryCheck, st.LastAction
	p, _ := loadConfigPR(st)
	lines := []string{"", "📊 *복구 전후*", fmt.Sprintf("• 메모리 limit: 조치 전 `%s` → 복원 값 `%s`", plain(p.From), plain(p.To))}
	if o := rc.Observed; o != nil {
		lines = append(lines, fmt.Sprintf("• 판정 시 limit `%s`, Ready Pod %d/%d", plain(o.MemoryLimit), o.Ready, o.Desired),
			fmt.Sprintf("• Argo CD: revision `%s` · %s · %s", short12(o.ArgoRevision), plain(o.ArgoSync), plain(o.ArgoHealth)))
	} else {
		lines = append(lines, "• 판정 시점의 Pod 상태: 확인하지 못했습니다")
	}
	if p.Number > 0 {
		lines = append(lines, "• PR: "+prLink(p)+" · Merge SHA `"+short12(la.MergeSHA)+"`")
	}
	lines = append(lines, "• 알림: "+map[string]string{
		"recovery_confirmed":   "해소됨 (Alertmanager 해소 통지와 Prometheus 조건 확인)",
		"recovery_persist":     "계속 발생 조건에 해당함",
		"recovery_unconfirmed": "해소 여부를 확정하지 못했습니다",
	}[n.Kind],
		"", "🕒 *시각* (KST, 순서대로)",
		"• PR 병합: "+kst(la.ExecutedAt.Time),
		"• 배포 확인: "+kst(rc.AppliedAt.Time)+since(la.ExecutedAt.Time, rc.AppliedAt.Time),
		"• 알림 상태 마지막 확인: "+kst(rc.CheckedAt.Time)+since(la.ExecutedAt.Time, rc.CheckedAt.Time),
		"────────────────", "⚠️ *후속 대응*")
	switch n.Kind {
	case "recovery_confirmed":
		return append(lines, "• 설정을 직전 값으로 되돌린 결과입니다. limit을 낮춘 이유는 별도로 검토해 주세요.")
	case "recovery_persist":
		return append(lines, "• 자동으로 되돌리거나 다시 시도하지 않습니다.", "• Pod 상태와 사용량을 확인하고 추가로 조사해 주세요. 되돌리려면 PR을 revert해 주세요.")
	}
	return append(lines, "• 실패로 단정하지 않습니다.", "• Argo CD 동기화 상태, Deployment, 알림을 직접 확인해 주세요.")
}
