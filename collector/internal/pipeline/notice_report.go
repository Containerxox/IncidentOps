package pipeline

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
)

// 자동화 예외 알림의 화면 문구. 알림 종류(kind)와 상세 원문은 사건 상태에 그대로 남는다.

type noticeInfo struct{ icon, title, cause, state, action string }

const (
	noRequest   = "이 조사로 만든 복구 승인 요청은 없습니다."
	manualCheck = "증거를 확인해 수동으로 조사해 주세요."
)

var noticeInfos = map[string]noticeInfo{
	"reopened":                {"🔁", "재발", "해소 후 재발 확인 시간 안에 같은 장애가 다시 발생했습니다.", "같은 사건으로 다시 열었으며, 조사는 새로 시작하지 않습니다.", "이전 승인 요청은 사용할 수 없습니다. 현재 상태를 확인해 주세요."},
	"resolved":                {"✅", "해소", "관련 알림이 모두 해소됐습니다.", "알림 기준의 해소이며, 원인이 해결됐다는 뜻은 아닙니다.", "원인 확인이 필요한지 판단해 주세요."},
	"investigation_ambiguous": {"❓", "조사 시작 여부 확인 필요", "조사 시작 요청의 결과를 확정하지 못했습니다(응답 없음 또는 서버 오류).", "조사가 시작됐는지 알 수 없습니다. 중복 조사를 막기 위해 다시 보내지 않습니다.", "DevOps Agent 콘솔에서 조사가 시작됐는지 확인해 주세요."},
	"investigation_failed":    {"⚠️", "조사 시작 실패", "조사 시작 요청을 보내지 못했거나 계속 거절됐습니다.", "조사가 시작되지 않았습니다. " + noRequest, manualCheck},
	"investigation_rejected":  {"⚠️", "조사 시작 거부", "DevOps Agent 웹훅이 요청을 거부했습니다(인증 또는 형식).", "조사가 시작되지 않았습니다. " + noRequest, "웹훅 설정을 확인하고, " + manualCheck},
	"investigation_blocked":   {"⚠️", "조사 시작 안 함", "증거 파일을 저장하지 못했습니다.", "증거 없이 조사를 시작하지 않았습니다. " + noRequest, "Collector 로그와 저장소 권한을 확인해 주세요."},
	"no_task":                 {"❓", "조사 시작 확인 안 됨", "조사 시작 요청은 전달됐지만, 정해진 시간 안에 조사 ID가 연결되지 않았습니다.", "조사가 진행 중인지 확인하지 못했습니다.", "DevOps Agent 콘솔에서 조사가 시작됐는지 확인해 주세요."},
	"investigation_timeout":   {"⏱️", "조사 결과 대기 시간 초과", "정해진 시간 안에 조사 완료나 실패 통지가 오지 않았습니다.", "조사 결과를 아직 받지 못했습니다.", "DevOps Agent 콘솔에서 조사 상태를 확인해 주세요."},
	"report_timeout":          {"⏱️", "복구 승인 요청 미완료", "승인 요청 작성이 정해진 시간 안에 끝나지 않았습니다.", "승인 요청이 게시됐는지 확정하지 못했습니다.", "이 스레드와 이벤트 처리 로그를 확인하고, 필요하면 수동으로 대응해 주세요."},
	"approval_request_failed": {"⚠️", "복구 승인 요청 실패", "승인 요청의 게시 또는 기록에 실패했습니다.", "정상적인 승인 요청이 만들어지지 않았으며, 자동으로 다시 요청하지 않습니다.", "증거와 조사 결과를 확인해 수동으로 대응해 주세요."},
	"report_failed":           {"⚠️", "조사 보고서 게시 실패", "자동 복구 대상이 아닌 사건의 보고서를 게시하지 못했습니다.", "다시 게시하지 않으며, 이 사건의 복구 승인 요청은 없습니다.", "조사 카드와 증거를 확인해 직접 대응해 주세요."},
	"ops_failed":              {"⚠️", "DevOps Agent 조사 실패", "조사가 실패 상태로 끝났습니다.", noRequest, manualCheck},
	"ops_timed_out":           {"⏱️", "DevOps Agent 조사 시간 초과", "조사가 시간 초과 상태로 끝났습니다.", noRequest, manualCheck},
	"ops_cancelled":           {"⚠️", "DevOps Agent 조사 취소", "조사가 취소됐습니다.", noRequest, "필요하면 조사를 수동으로 다시 시작해 주세요."},
	"ops_linked":              {"⚠️", "DevOps Agent 조사 연결됨", "이 조사가 다른 조사에 연결되어 결과가 오지 않습니다.", noRequest, "DevOps Agent 콘솔에서 연결 대상을 확인해 주세요."},
	"ops_summary_unavailable": {"⚠️", "DevOps Agent 조사 요약 확인 불가", "조사는 끝났지만 요약을 조회하거나 저장하지 못했습니다.", noRequest, "DevOps Agent 콘솔에서 조사 결과를 확인해 수동으로 대응해 주세요."},
	"ops_occurrence_mismatch": {"⚠️", "조사 결과가 현재 발생과 맞지 않음", "조사가 재발하기 전의 장애에 대한 것입니다.", noRequest, "필요하면 현재 증거로 새로 조사해 주세요."},
	"ops_match_conflict":      {"⚠️", "조사와 사건의 연결 불확실", "조사 요약에 다른 사건 번호가 함께 있습니다.", noRequest, "어느 사건의 조사인지 확인해 주세요."},
	"ops_skipped":             {"⚠️", "DevOps Agent 조사 건너뜀", "조사가 건너뜀 상태로 끝나 결과가 없습니다.", noRequest, manualCheck},
	// 아래 셋은 복구 확인 보고서를 만들 수 없을 때(기록이 바뀐 경우)만 쓴다
	"recovery_confirmed": {"✅", "복구 확인 완료", "알림 조건 해소를 확인했습니다. 근본 원인이 해결됐다는 뜻은 아닙니다.", "이후 조치 기록이 바뀌어 상세 비교는 표시하지 않습니다.", "현재 상태를 확인해 주세요."},
	"recovery_persist":   {"❌", "복구 후 장애 지속 의심", "조치 적용 뒤에도 알림 조건이 유지됐습니다.", "자동으로 다시 실행하지 않습니다.", "추가 조사가 필요합니다."},
	// 아래는 설정 복원 PR. state.config_pr 이 있으면 configPRMessage 가 보고서로 쓰고, 없으면 이 문구를 쓴다
	"config_pr_opened":       {"📝", "Draft PR 생성", "설정 복원 Draft PR을 만들었습니다.", "병합 전에는 아무것도 바뀌지 않습니다.", "Config 저장소의 PR을 검토해 주세요."},
	"config_pr_refused":      {"ℹ️", "설정 복원 PR을 만들지 않음", "자동 PR 생성 조건을 확인하지 못했습니다.", "설정은 바뀌지 않았습니다.", "최근 설정 변경과 메모리 사용량을 직접 확인해 주세요."},
	"config_pr_failed":       {"⚠️", "Draft PR 생성 실패", "Draft PR을 만들지 못했습니다.", "설정은 바뀌지 않았으며 자동으로 다시 만들지 않습니다.", "필요하면 직접 PR을 만들어 주세요."},
	"config_pr_uncertain":    {"❓", "PR 생성 결과 확인 필요", "GitHub 응답을 받지 못해 생성 결과를 알 수 없습니다.", "다시 만들지 않고 GitHub에서 확인합니다.", "Config 저장소의 PR 목록을 확인해 주세요."},
	"config_pr_stale":        {"⚠️", "PR 낡음, 닫음", "PR을 만든 뒤 같은 설정값이 바뀌었습니다.", "PR을 닫았으며 설정은 이 PR로 바뀌지 않습니다.", "현재 설정을 직접 확인해 주세요."},
	"config_pr_closed":       {"🚫", "PR 종료", "PR이 병합되지 않고 닫혔습니다.", "설정은 바뀌지 않았으며 다시 만들지 않습니다.", "다른 조치가 필요한지 판단해 주세요."},
	"config_pr_modified":     {"⚠️", "PR이 수정됨", "PR에 사람이 추가한 커밋이 있습니다.", "IncidentOps가 제안한 내용과 다를 수 있습니다.", "Files changed를 다시 확인해 주세요."},
	"config_pr_check_failed": {"❌", "pr-check 실패", "PR의 필수 검사가 실패했습니다.", "병합하면 안 되는 상태입니다.", "병합하지 말고 검사 로그를 확인해 주세요."},
	"config_pr_reminder":     {"⏱️", "PR 병합 대기 중", "Draft PR이 아직 병합되거나 닫히지 않았습니다.", "설정은 바뀌지 않았습니다.", "PR을 검토하거나 닫아 주세요."},
	"config_pr_merged":       {"🔀", "PR 병합 확인", "PR이 병합됐습니다.", "배포와 복구는 아직 확인 전입니다.", "Argo CD 동기화를 지켜봐 주세요."},
	"config_pr_applied":      {"🚀", "배포 확인", "병합한 설정이 클러스터에 반영됐습니다.", "장애 복구는 아직 확인 전입니다.", "복구 확인 결과를 기다려 주세요."},
	"recovery_unconfirmed":   {"❓", "복구 결과 확인 필요", "복구 적용이나 장애 해소를 확인하지 못했습니다.", "실패로 단정하지 않습니다.", "Deployment와 알림 상태를 직접 확인해 주세요."},
}

var (
	isoUTC     = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z`)
	incidentID = regexp.MustCompile(`INC-\d+`)
)

func localTimes(s string) string {
	return isoUTC.ReplaceAllStringFunc(s, func(v string) string {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return v
		}
		return kst(t)
	})
}

func infoFor(st *incident.State, n incident.Notice) noticeInfo {
	info, ok := noticeInfos[n.Kind]
	if !ok {
		info = noticeInfo{"⚠️", "분류되지 않은 자동화 예외", "원인을 분류하지 못했습니다.", "처리 상태를 확인하지 못했습니다.", "사건 기록과 로그를 확인해 주세요."}
	}
	if strings.HasPrefix(n.Kind, "investigation_") && st.Investigation != nil && st.Investigation.HTTPStatus != 0 {
		info.cause += fmt.Sprintf(" (HTTP %d)", st.Investigation.HTTPStatus)
	}
	return info
}

// noticeDetail 은 상세 원문에서 운영자에게 보여 줄 부분만 돌려준다. 내부 식별자나 본문과 겹치는 문장은 뺀다.
func noticeDetail(st *incident.State, n incident.Notice) string {
	switch n.Kind {
	case "ops_failed", "ops_timed_out", "ops_cancelled", "ops_linked", "ops_skipped", "ops_occurrence_mismatch", "ops_summary_unavailable":
		return ""
	case "ops_match_conflict":
		var others []string
		for _, id := range incidentID.FindAllString(n.Detail, -1) {
			if id != st.IncidentID {
				others = append(others, id)
			}
		}
		if len(others) == 0 {
			return ""
		}
		return "함께 언급된 사건: " + strings.Join(others, ", ")
	}
	return localTimes(n.Detail)
}

func noticeTitle(st *incident.State, info noticeInfo, label string) string {
	fault := faultNames[st.Key.FaultClass]
	if fault == "" {
		fault = st.Key.FaultClass
	}
	return fmt.Sprintf("%s *[%s%s]* `%s` — %s · %s", info.icon, label, info.title, st.Key.Workload, fault, st.IncidentID)
}

func noticeBody(st *incident.State, n incident.Notice, info noticeInfo) []string {
	lines := []string{"📌 *발생한 상황*", "> " + info.cause}
	if d := noticeDetail(st, n); d != "" {
		lines = append(lines, "> 상세: "+d)
	}
	return append(lines, "", "⚙️ *현재 상태*", "> "+info.state, "", "👉 *후속 대응*", "• "+info.action)
}

// noticeMessage 는 스레드에 올리는 알림 한 건이다. 복구 확인 결과는 보고서 형식으로 쓴다.
func noticeMessage(st *incident.State, n incident.Notice) string {
	if text, ok := recoveryReport(st, n); ok {
		return text
	}
	if text, ok := configPRMessage(st, n); ok {
		return text
	}
	info := infoFor(st, n)
	lines := append([]string{noticeTitle(st, info, ""), "────────────────"}, noticeBody(st, n, info)...)
	return mask.Text(strings.Join(lines, "\n"))
}

// rootText 는 자동화 예외 스레드의 첫 메시지다: 대상, 상황, 현재 상태, 증거 위치, 사람이 할 일.
func (p *Pipeline) rootText(st *incident.State, first incident.Notice) string {
	k, info := st.Key, infoFor(st, first)
	lines := []string{
		noticeTitle(st, info, "자동화 예외 · "),
		fmt.Sprintf("• 환경: `%s`", k.Environment),
		fmt.Sprintf("• 클러스터: `%s`", k.Cluster),
		fmt.Sprintf("• Namespace: `%s`", k.Namespace),
		fmt.Sprintf("• 심각도: `%s`", st.Severity),
		fmt.Sprintf("• 알림: `%s`", st.Alertname),
		"• 사건 생성: " + kst(st.OpenedAt.Time),
		"────────────────",
	}
	lines = append(lines, noticeBody(st, first, info)...)
	lines = append(lines, "", "📁 *증거*")
	ev := st.EvidenceSummary
	if ev != nil {
		for i, h := range ev.Highlights {
			if i == 3 {
				break
			}
			lines = append(lines, "• "+h)
		}
	}
	switch {
	case st.Steps["evidence"] == incident.StepFailed:
		lines = append(lines, fmt.Sprintf("• 저장에 실패했습니다. 일부만 있을 수 있습니다: s3://%s/%s", p.Bucket, st.Prefix))
	case ev != nil && ev.Errors > 0:
		lines = append(lines, fmt.Sprintf("• s3://%s/%s (수집 실패 %d건)", p.Bucket, st.Prefix, ev.Errors))
	default:
		lines = append(lines, fmt.Sprintf("• s3://%s/%s", p.Bucket, st.Prefix))
	}
	lines = append(lines, "────────────────", rootTodo)
	return mask.Text(strings.Join(lines, "\n"))
}

const rootTodo = "이 스레드가 이 사건의 정식 스레드입니다. 복구 승인 요청과 승인은 이 스레드에서만 유효합니다."
