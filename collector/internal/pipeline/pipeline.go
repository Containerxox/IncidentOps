// Package pipeline 은 사건 후속 작업(응답 뒤 작업 큐)이다.
//
// 순서: 증거 -> CloudWatch 요약 -> Ops Agent 조사 -> 알림 문구.
// 각 단계는 상태 객체의 steps[단계] 로 진행을 기록한다(pending -> done | failed | skipped). 프로세스가 중간에 죽어도
// 감시 루프가 pending 단계를 다시 실행한다. "한 번만" 해야 하는 Ops Agent 웹훅은 S3 선점 객체(If-None-Match)를 먼저 만든 쪽만 보낸다.
//
// 정상 사건에서는 Slack 에 아무것도 게시하지 않는다. 최초 Slack 보고는 Kiro Crew 가 조사 결과 검토·복구안 준비 뒤에 한다.
// Collector 는 자동화 예외(증거 저장 실패, 조사 시작 실패, 시간 초과 등)가 생겼을 때만 예외 스레드를 만든다.
// 정식 스레드는 사건당 하나이며 상태 객체의 thread 필드를 조건부 쓰기로 먼저 차지한 쪽이 정한다.
package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/evidence"
	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
	"github.com/Containerxox/IncidentOps/collector/internal/opsagent"
	"github.com/Containerxox/IncidentOps/collector/internal/secret"
	"github.com/Containerxox/IncidentOps/collector/internal/store"
)

// 쓰는 쪽에서 정의한 작은 인터페이스(테스트에서 가짜로 바꾼다)

// Slack: 토큰을 먼저 조회(Token)하고, 성공했을 때만 선점한 뒤 게시(Post)한다(D45).
type Slack interface {
	Token(ctx context.Context) (string, error)
	Post(ctx context.Context, token, text, threadTS string) (string, error)
}

type Summary interface {
	Put(ctx context.Context, msg map[string]any, at time.Time) error
}

// Agent: 인증 정보를 먼저 조회(Prepare)하고, 성공했을 때만 선점한 뒤 요청(Trigger)한다(D45).
type Agent interface {
	Prepare(ctx context.Context) (opsagent.Creds, error)
	Trigger(ctx context.Context, cr opsagent.Creds, p opsagent.Payload) opsagent.Outcome
}

type Evidence interface {
	Collect(ctx context.Context, st *incident.State) evidence.Bundle
}

// NoticeText 는 Slack 사건 스레드에 쓰는 알림 문구다(무엇이 실패했고 사람이 무엇을 해야 하는가).
// 다른 구성 요소(L4·L5)가 pending_notices 에 추가하는 종류도 여기에 문구를 둔다. 모르는 종류는 종류 이름 그대로 예외로 보고한다.
var NoticeText = map[string]string{
	"reopened":                "재발: 해소된 지 쿨다운 시간 안에 같은 장애가 다시 발생했다. 같은 사건으로 다시 열고, 조사는 새로 시작하지 않는다.",
	"resolved":                "해소: 관련 알림이 모두 resolved 상태가 됐다.",
	"investigation_ambiguous": "조사 시작 여부 확인 필요: 웹훅 요청 결과를 확정할 수 없다(응답 없음 또는 서버 오류). 중복 조사를 막기 위해 다시 보내지 않는다. Ops Agent 콘솔 또는 Investigation Created 이벤트를 확인한다.",
	"investigation_failed":    "조사 시작 실패: 웹훅에 연결하지 못했거나 요청이 계속 거절됐다(요청 미전송). 수동 조사가 필요하다.",
	"investigation_rejected":  "조사 시작 거부: 웹훅이 요청을 거부했다(인증·형식). 설정을 확인한다.",
	"investigation_blocked":   "조사 시작 안 함: 증거 파일을 S3에 저장하지 못했다. 증거 없이 조사를 시작하지 않는다. 수집기 로그와 S3 권한을 확인한다.",
	"no_task":                 "조사 시작 확인 안 됨: 웹훅은 성공했지만 일정 시간 동안 확정된 조사 ID(task_id)가 연결되지 않았다. Ops Agent 콘솔에서 조사가 시작됐는지 확인한다.",
	// Collector 감시 루프
	"investigation_timeout": "조사 결과 대기 시간 초과: 조사가 연결됐지만 정해진 시간 안에 완료·실패 이벤트가 오지 않았다. Ops Agent 콘솔에서 조사 상태를 확인한다.",
	"report_timeout":        "Kiro 보고서 미게시: Kiro Crew 실행을 요청했지만 정해진 시간 안에 최초 보고서가 등록되지 않았다(Kiro 실행, PR 생성 또는 Slack 게시 실패). Kiro EC2 상태와 로그를 확인하고 증거로 수동 대응한다.",
	"recovery_confirmed":    "복구 확인 완료: 승인된 조치가 실제로 적용됐고 알림 조건이 해소된 것을 확인했다. 알림 조건 기준의 확인이며, 근본 원인이 해결됐다는 뜻은 아니다(임시 완화일 수 있다).",
	"recovery_persist":      "복구 후 장애 지속 의심: 복구 적용 뒤 두 번 확인했지만 알림 조건이 계속 유지된다. 추가 조사가 필요하다.",
	"recovery_unconfirmed":  "복구 결과 확인 필요: 복구 적용 또는 장애 해소를 확인하지 못했다(실패로 단정하지 않는다). Argo CD·롤아웃·알림 상태를 직접 확인한다.",
	// 이벤트 처리 Lambda(L4)가 추가
	"ops_failed":    "Ops Agent 조사 실패: 조사가 Failed 상태로 끝났다. 증거로 수동 조사한다.",
	"ops_timed_out": "Ops Agent 조사 시간 초과: 조사가 Timed Out 상태로 끝났다. 증거로 수동 조사한다.",
	"ops_cancelled": "Ops Agent 조사 취소: 조사가 Cancelled 상태로 끝났다. 필요하면 수동으로 다시 시작한다.",
	"kiro_failed":   "Kiro 전달 실패: Kiro Crew 실행 요청(SSM)이 실패했다. Kiro EC2 상태를 확인한다.",
	"kiro_uncertain": "Kiro 전달 결과 확인 필요: Kiro Crew 실행 요청(SSM)의 결과를 확정할 수 없다(응답 없음 또는 서버 오류). " +
		"중복 실행을 막기 위해 다시 보내지 않았다. SSM Run Command 기록과 Kiro EC2 를 확인한다.",
	"ops_linked":              "Ops Agent 조사 연결됨: 이 조사가 다른 조사·사건에 연결(Linked)돼 결과가 오지 않는다. Kiro 보고를 요청하지 않았다. Ops Agent 콘솔에서 연결 대상을 확인한다.",
	"ops_summary_unavailable": "Ops Agent 조사 요약 확인 불가: 조사는 끝났지만 요약을 조회하거나 저장하지 못했다. Kiro 보고를 요청하지 않았다. Ops Agent 콘솔에서 조사 결과를 확인하고 수동 대응한다.",
	"ops_occurrence_mismatch": "조사 결과가 현재 발생과 맞지 않음: 조사가 같은 사건의 이전 발생(재발 전)에 대한 것이다. 현재 장애의 Kiro 보고와 복구 절차로 연결하지 않았다. 필요하면 현재 증거로 새로 조사한다.",
	"ops_match_conflict":      "조사와 사건의 연결 불확실: 조사 요약에 다른 사건 번호가 함께 나온다. Kiro 보고를 요청하지 않았다. 조사 결과를 확인해 어느 사건의 조사인지 사람이 판단한다.",
	"ops_skipped":             "Ops Agent 조사 건너뜀: 조사가 Skipped 상태로 끝나 결과가 없다. Kiro 보고를 요청하지 않았다. 증거로 수동 조사한다.",
}

// rootTodo 는 예외 스레드 루트에 붙이는 안내다.
const rootTodo = "이 스레드가 이 사건의 정식 스레드다. Kiro 보고서와 승인은 이 스레드의 답글로만 유효하다."

// statusReleased 는 요청을 보내지 않고 내려놓은 선점이다(다른 작업자가 넘겨받을 수 있다).
const statusReleased = "released"

// neverSent 는 모든 시도가 "요청 미전송"이었는가.
func neverSent(h []opsagent.Attempt) bool {
	if len(h) == 0 {
		return false
	}
	for _, a := range h {
		if !strings.HasPrefix(a.Error, "not_sent:") {
			return false
		}
	}
	return true
}

var final = map[string]bool{opsagent.StatusSent: true, opsagent.StatusAmbiguous: true, opsagent.StatusFailed: true, opsagent.StatusRejected: true}

// errPending: 다른 작업자가 같은 단계를 진행 중이거나 선행 단계를 기다린다(시도 횟수를 늘리지 않고 나중에 다시 본다).
var errPending = errors.New("step pending")

// Pipeline 은 단계 실행기다.
type Pipeline struct {
	Mgr                 *incident.Manager
	Store               store.Store
	Evidence            Evidence
	Slack               Slack
	Summary             Summary
	Agent               Agent
	Bucket              string
	Channel             string // Slack 사건 채널 ID(thread.channel 기록용)
	AWSHints            string // Ops Agent 에 알려 줄 RDS·SQS 이름(읽기 전용 CloudWatch 확인용)
	StepMaxAttempts     int
	ClaimStaleAfter     time.Duration
	DescriptionMaxChars int
	Now                 func() time.Time
	Log                 *slog.Logger
}

func (p *Pipeline) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *Pipeline) log() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}

// result 는 단계 성공 시 상태에 반영할 내용이다.
type result struct {
	apply   func(*incident.State)
	status  string // 기본 done
	notices []incident.Notice
}

// Run 은 사건 하나의 남은 단계를 실행한다. 같은 사건을 여러 곳에서 동시에 실행해도 외부 호출은 한 번만 일어난다.
func (p *Pipeline) Run(ctx context.Context, stateKey, incidentID string) {
	steps := []struct {
		name string
		fn   func(context.Context, *incident.State) (result, error)
	}{
		{"evidence", p.evidence}, {"summary", p.summary}, {"investigation", p.investigation},
	}
	for _, s := range steps {
		if ctx.Err() != nil {
			return // 종료 중: 남은 단계는 pending 으로 남고 다음 감시 루프가 이어서 한다
		}
		p.step(ctx, stateKey, incidentID, s.name, s.fn)
	}
	p.notices(ctx, stateKey, incidentID)
}

func (p *Pipeline) step(ctx context.Context, key, id, name string, fn func(context.Context, *incident.State) (result, error)) {
	st, _, err := p.Mgr.Load(ctx, key)
	if err != nil {
		p.log().Warn("상태 읽기 실패", "incident_id", id, "step", name, "err", mask.Err(err))
		return
	}
	if st == nil || st.IncidentID != id || st.Steps[name] != incident.StepPending {
		return
	}
	res, err := fn(ctx, st)
	if errors.Is(err, errPending) {
		return
	}
	if err != nil {
		if ctx.Err() != nil {
			return // 종료로 취소된 것은 실패로 세지 않는다
		}
		p.log().Warn("step failed", "incident_id", id, "step", name, "err", mask.Err(err))
		max := p.StepMaxAttempts
		if max < 1 {
			max = 5
		}
		msg := mask.Cut(err.Error(), 300)
		_, merr := p.Mgr.Mutate(ctx, key, id, func(s *incident.State) bool {
			s.Attempts[name]++
			if s.Errors == nil {
				s.Errors = map[string]string{}
			}
			s.Errors[name] = msg
			if s.Attempts[name] >= max {
				s.Steps[name] = incident.StepFailed
				if name == "investigation" && errors.Is(err, secret.ErrUnavailable) {
					// 인증 정보를 끝내 읽지 못했다: 자동 재시도가 끝났으므로 사람에게 알린다(요청 미전송, 기존 알림 종류를 쓴다)
					s.AddNotice(incident.Notice{ID: "investigation", Kind: "investigation_failed", Detail: msg})
				}
			}
			return true
		})
		if merr != nil {
			p.log().Warn("실패 기록 저장 실패", "incident_id", id, "step", name, "err", mask.Err(merr))
		}
		return
	}
	status := res.status
	if status == "" {
		status = incident.StepDone
	}
	_, err = p.Mgr.Mutate(ctx, key, id, func(s *incident.State) bool {
		if res.apply != nil {
			res.apply(s)
		}
		s.Steps[name] = status
		for _, n := range res.notices {
			s.AddNotice(n)
		}
		return true
	})
	if err != nil {
		p.log().Warn("단계 결과 저장 실패(감시 루프가 다시 확인한다)", "incident_id", id, "step", name, "err", mask.Err(err))
	}
}

// --- 단계 ------------------------------------------------------------------------------------------------------------

// evidence: 수집의 부분 실패는 기록만 하고 단계는 성공이다. 증거 파일이나 manifest 를 S3 에 쓰지 못하면 단계 실패다(재시도).
func (p *Pipeline) evidence(ctx context.Context, st *incident.State) (result, error) {
	b := p.Evidence.Collect(ctx, st)
	if ctx.Err() != nil {
		return result{}, ctx.Err()
	}
	for _, name := range b.Names() {
		data, _ := json.Marshal(b.Files[name])
		if _, err := p.Store.Put(ctx, st.Prefix+"evidence/"+name+".json", data, store.Cond{}); err != nil {
			return result{}, fmt.Errorf("증거 저장 실패 %s: %w", name, err)
		}
	}
	errs := b.Errors
	if errs == nil {
		errs = []string{}
	}
	manifest, _ := json.Marshal(map[string]any{"incident_id": st.IncidentID, "key": st.Key, "collected_at": incident.ISO(p.now()),
		"files": b.Names(), "errors": errs, "highlights": b.Highlights})
	if _, err := p.Store.Put(ctx, st.Prefix+"manifest.json", manifest, store.Cond{}); err != nil {
		return result{}, fmt.Errorf("manifest 저장 실패: %w", err)
	}
	sum := &incident.EvidenceSummary{Highlights: b.Highlights, Errors: len(b.Errors), Files: b.Names()}
	return result{apply: func(s *incident.State) { s.EvidenceSummary = sum }}, nil
}

type claimRec struct {
	Status    string             `json:"status"`
	ClaimedAt incident.Timestamp `json:"claimed_at"`
	TS        string             `json:"ts,omitempty"`
	Error     string             `json:"error,omitempty"`
	Takeover  bool               `json:"takeover,omitempty"`
	PostedAt  incident.Timestamp `json:"posted_at"`
}

// claim 은 선점이다: (etag, 기존 기록 원문). 새로 선점하면 기존 기록은 nil. 다른 작업자가 먼저 만들었으면 errPending.
func (p *Pipeline) claim(ctx context.Context, key string) (string, []byte, error) {
	cur, err := p.Store.Get(ctx, key)
	if err != nil {
		return "", nil, err
	}
	if cur != nil {
		return cur.ETag, cur.Data, nil
	}
	b, _ := json.Marshal(map[string]any{"status": "claimed", "claimed_at": incident.TS(p.now())})
	etag, err := p.Store.Put(ctx, key, b, store.Cond{IfNoneMatch: true})
	if errors.Is(err, store.ErrPrecondition) {
		return "", nil, errPending
	}
	return etag, nil, err
}

func (p *Pipeline) stale(claimedAt incident.Timestamp) bool {
	stale := p.ClaimStaleAfter
	if stale <= 0 {
		stale = 5 * time.Minute
	}
	return p.now().Sub(claimedAt.Time) > stale
}

func (p *Pipeline) putJSON(ctx context.Context, key string, v any, etag string) (string, error) {
	b, _ := json.Marshal(v)
	return p.Store.Put(ctx, key, b, store.Cond{IfMatch: etag})
}

// noticeText 는 알림 한 건의 문구다(INC 없이).
func noticeText(st *incident.State, n incident.Notice) string {
	text := NoticeText[n.Kind]
	if text == "" {
		text = "자동화 예외: " + n.Kind
	}
	if strings.HasPrefix(n.Kind, "investigation_") && st.Investigation != nil && st.Investigation.HTTPStatus != 0 {
		text += fmt.Sprintf(" (HTTP %d)", st.Investigation.HTTPStatus)
	}
	if n.Detail != "" {
		text += " 상세: " + n.Detail
	}
	return text
}

// rootText 는 자동화 예외 스레드의 첫 메시지다: 대상, 증상, 실패 단계, 증거 위치, 사람이 할 일.
func (p *Pipeline) rootText(st *incident.State, first incident.Notice) string {
	k := st.Key
	lines := []string{
		fmt.Sprintf("[자동화 예외] *%s* `%s` %s/%s (%s/%s)", st.IncidentID, k.FaultClass, k.Namespace, k.Workload, k.Environment, k.Cluster),
		fmt.Sprintf("알림: %s (%s), 시작 %s, 상태 %s", st.Alertname, st.Severity, incident.ISO(st.OpenedAt.Time), st.Status),
		"실패 단계: " + noticeText(st, first),
	}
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
		lines = append(lines, fmt.Sprintf("증거: 저장 실패(s3://%s/%s 에 일부만 있을 수 있다)", p.Bucket, st.Prefix))
	case ev != nil && ev.Errors > 0:
		lines = append(lines, fmt.Sprintf("증거: s3://%s/%s (수집 실패 %d건)", p.Bucket, st.Prefix, ev.Errors))
	default:
		lines = append(lines, fmt.Sprintf("증거: s3://%s/%s", p.Bucket, st.Prefix))
	}
	lines = append(lines, rootTodo)
	return mask.Text(strings.Join(lines, "\n"))
}

// exceptionThread 는 정식 스레드가 없을 때 자동화 예외 루트를 게시하고 그 ts 를 돌려준다. 루트에 담은 알림(first)은 처리한 것으로 지운다.
// 상태 객체의 thread 필드를 If-Match 로 먼저 차지한 쪽만 게시한다. 승인 실행 Lambda 의 register_report 도 같은 필드를
// 조건부로 갱신하므로 Kiro 보고서와 예외 루트가 둘 다 "정식 스레드"가 될 수는 없다(메시지 중복 가능성은 남는다, 한계).
func (p *Pipeline) exceptionThread(ctx context.Context, token, key, id string, first incident.Notice) (string, error) {
	now := p.now()
	var existing string
	claimed := false
	st, err := p.Mgr.Mutate(ctx, key, id, func(s *incident.State) bool {
		existing, claimed = "", false
		if ts := s.ThreadTS(); ts != "" {
			existing = ts
			return false
		}
		if t := s.Thread; t != nil && t.Status == incident.ThreadClaimed && !p.stale(t.ClaimedAt) {
			return false // 다른 작업자가 게시 중
		}
		// 비었거나, 실패했거나, 작업자가 죽은 선점: 넘겨받는다(Slack 메시지 중복은 피해가 작다. 웹훅과 다른 점)
		s.Thread = &incident.Thread{Owner: incident.OwnerCollector, Status: incident.ThreadClaimed, Channel: p.Channel, ClaimedAt: incident.TS(now)}
		claimed = true
		return true
	})
	if err != nil {
		return "", err
	}
	if existing != "" {
		return existing, nil
	}
	if !claimed || st == nil {
		return "", errPending
	}
	ts, perr := p.Slack.Post(ctx, token, p.rootText(st, first), "")
	if perr != nil {
		msg := mask.Cut(perr.Error(), 300)
		_, _ = p.Mgr.Mutate(ctx, key, id, func(s *incident.State) bool {
			if s.Thread == nil || s.Thread.Owner != incident.OwnerCollector || s.Thread.Status != incident.ThreadClaimed {
				return false
			}
			s.Thread.Status, s.Thread.Error = incident.ThreadFailed, msg
			return true
		})
		return "", perr
	}
	fid := first.ID
	var other string
	if _, err := p.Mgr.Mutate(ctx, key, id, func(s *incident.State) bool {
		other = ""
		if s.Thread == nil || s.Thread.Owner != incident.OwnerCollector || s.Thread.Status != incident.ThreadClaimed {
			other = s.ThreadTS() // 그사이 다른 쪽이 정식 스레드를 정했다(선점 만료 후 넘겨받음): 이 루트는 중복 메시지로 남는다
			return false
		}
		s.Thread.Status, s.Thread.TS, s.Thread.PostedAt, s.Thread.Error = incident.ThreadPosted, ts, incident.TS(p.now()), ""
		s.PendingNotices = removeNotice(s.PendingNotices, fid)
		return true
	}); err != nil {
		p.log().Warn("예외 스레드 기록 실패", "incident_id", id, "err", mask.Err(err))
		return "", err
	}
	if other != "" {
		return other, nil
	}
	return ts, nil
}

// claimNotice 는 대기 중인 알림 하나를 게시 선점한다(상태 객체 If-Match). 성공한 작업자만 게시한다.
func (p *Pipeline) claimNotice(ctx context.Context, key, id, nid string) bool {
	now := p.now()
	ok := false
	_, err := p.Mgr.Mutate(ctx, key, id, func(s *incident.State) bool {
		ok = false
		for i := range s.PendingNotices {
			n := &s.PendingNotices[i]
			if n.ID != nid {
				continue
			}
			if n.ClaimedAt != "" && !p.stale(incident.TS(incident.ParseTime(n.ClaimedAt))) {
				return false
			}
			n.ClaimedAt, ok = incident.ISO(now), true
			return true
		}
		return false
	})
	return err == nil && ok
}

func (p *Pipeline) releaseNotice(ctx context.Context, key, id, nid string) {
	_, _ = p.Mgr.Mutate(ctx, key, id, func(s *incident.State) bool {
		for i := range s.PendingNotices {
			if s.PendingNotices[i].ID == nid && s.PendingNotices[i].ClaimedAt != "" {
				s.PendingNotices[i].ClaimedAt = ""
				return true
			}
		}
		return false
	})
}

func removeNotice(l []incident.Notice, id string) []incident.Notice {
	out := make([]incident.Notice, 0, len(l))
	for _, x := range l {
		if x.ID != id {
			out = append(out, x)
		}
	}
	return out
}

func (p *Pipeline) summary(ctx context.Context, st *incident.State) (result, error) {
	hl, errs := []string{}, 0
	if ev := st.EvidenceSummary; ev != nil {
		hl, errs = ev.Highlights, ev.Errors
	}
	err := p.Summary.Put(ctx, map[string]any{"incident_id": st.IncidentID, "key": st.KeyPath, "alertname": st.Alertname,
		"severity": st.Severity, "opened_at": st.OpenedAt, "highlights": hl, "evidence_errors": errs,
		"evidence": fmt.Sprintf("s3://%s/%s", p.Bucket, st.Prefix)}, p.now())
	return result{}, err
}

// description 은 조사 요청 설명이다. 잘리면 안 되는 것(사건, 증거 경로, 읽는 법)을 앞에, 길어질 수 있는 요약을 맨 뒤에 둔다.
func (p *Pipeline) description(st *incident.State) string {
	// 라벨이 비정상으로 길어도 증거 경로가 밀려 잘리지 않게 첫 줄은 전체의 1/4 까지만 쓴다
	head := mask.Cut(fmt.Sprintf("Incident %s key=%s alert=%s severity=%s opened_at=%s", st.IncidentID, st.KeyPath, st.Alertname,
		st.Severity, incident.ISO(st.OpenedAt.Time)), p.maxChars()/4)
	parts := []string{head, fmt.Sprintf("Evidence (S3, masked content): s3://%s/%s", p.Bucket, st.Prefix),
		"Read manifest.json first. Read-only investigation; do not take actions."}
	if p.AWSHints != "" {
		// CloudWatch(RDS·SQS)는 Collector 가 수집하지 않는다(권한 확대·중복 방지). 필요하면 Ops Agent 가 읽기 전용으로 본다.
		parts = append(parts, "AWS resources (read-only CloudWatch check if relevant, e.g. RDS CPU/connections/FreeStorage, SQS ApproximateAgeOfOldestMessage): "+p.AWSHints)
	}
	if ev := st.EvidenceSummary; ev != nil {
		parts = append(parts, "Files: "+strings.Join(ev.Files, ","), "Highlights:")
		for _, h := range ev.Highlights {
			parts = append(parts, "- "+h)
		}
	}
	return strings.Join(parts, "\n")
}

type invRec struct {
	Status             string             `json:"status"`
	ClaimedAt          incident.Timestamp `json:"claimed_at"`
	FinishedAt         incident.Timestamp `json:"finished_at"`
	Attempts           int                `json:"attempts"`
	HTTPStatus         int                `json:"http_status,omitempty"`
	Detail             string             `json:"detail,omitempty"`
	ResponseID         string             `json:"response_id,omitempty"`
	ResponseIDVerified bool               `json:"response_id_verified"` // 항상 false: 응답 형식 미확인(V2)
	History            []opsagent.Attempt `json:"history,omitempty"`
	Payload            *opsagent.Payload  `json:"payload,omitempty"`
}

func (r invRec) summary() *incident.InvestigationSummary {
	return &incident.InvestigationSummary{Status: r.Status, FinishedAt: r.FinishedAt, HTTPStatus: r.HTTPStatus, Attempts: r.Attempts, ResponseID: r.ResponseID}
}

// investigation: 조사는 사건당 한 번만 시도한다. investigation.json 을 먼저 선점(If-None-Match)한 작업자만 웹훅을 보낸다.
// 증거 단계가 끝나지 않았으면 기다리고, 증거 저장이 끝내 실패했으면 조사를 시작하지 않는다.
func (p *Pipeline) investigation(ctx context.Context, st *incident.State) (result, error) {
	switch st.Steps["evidence"] {
	case incident.StepPending:
		return result{}, errPending
	case incident.StepFailed, incident.StepSkipped:
		now := incident.TS(p.now())
		return result{status: incident.StepSkipped,
			apply: func(s *incident.State) {
				s.Investigation = &incident.InvestigationSummary{Status: "blocked", FinishedAt: now}
			},
			notices: []incident.Notice{{ID: "investigation", Kind: "investigation_blocked"}}}, nil
	}
	key := st.Prefix + "investigation.json"
	// 본문을 먼저 만든다: 선점 뒤 예외로 "선점만 남는" 경우를 줄인다
	payload := opsagent.BuildPayload(st, p.description(st), incident.ISO(p.now()), p.maxChars())
	// 인증 정보를 선점 전에 조회한다. 실패하면 선점하지 않고 요청도 보내지 않는다(단계 오류 -> 기존 재시도·감시 루프).
	// 그래서 조회 실패가 "선점만 남거나 rejected 로 끝난 조사"를 만들지 않는다.
	creds, err := p.Agent.Prepare(ctx)
	if err != nil {
		return result{}, fmt.Errorf("웹훅 인증 정보 조회 실패(요청 미전송): %w", err)
	}
	etag, raw, err := p.claim(ctx, key)
	if err != nil {
		return result{}, err
	}
	if raw != nil {
		var rec invRec
		_ = json.Unmarshal(raw, &rec)
		switch {
		case final[rec.Status]: // 이미 끝났다(다른 작업자, 재시작 전): 결과만 상태에 옮긴다
			return p.invResult(rec), nil
		case rec.Status == statusReleased: // 요청을 보내지 않은 채 종료된 선점: 넘겨받아 보낸다
			etag, err = p.putJSON(ctx, key, map[string]any{"status": "claimed", "claimed_at": incident.TS(p.now()), "takeover": true}, etag)
			if errors.Is(err, store.ErrPrecondition) {
				return result{}, errPending
			}
			if err != nil {
				return result{}, err
			}
		case !p.stale(rec.ClaimedAt):
			return result{}, errPending
		default:
			// 선점 뒤 결과가 없다: 요청이 나갔는지 알 수 없으므로 다시 보내지 않는다
			rec.Status, rec.FinishedAt, rec.Detail = opsagent.StatusAmbiguous, incident.TS(p.now()), "선점 후 결과 없음(작업자 중단). 다시 보내지 않는다"
			if _, err := p.putJSON(ctx, key, rec, etag); err != nil {
				return result{}, err
			}
			return p.invResult(rec), nil
		}
	}
	claimedAt := incident.TS(p.now())
	out := p.Agent.Trigger(ctx, creds, payload)
	// 종료 신호로 ctx 가 취소돼도 이미 시작한 웹훅의 결과는 기록한다(기록을 못 하면 선점 만료 -> ambiguous)
	wctx := context.WithoutCancel(ctx)
	if ctx.Err() != nil && out.Status == opsagent.StatusFailed && neverSent(out.History) {
		// 종료 때문에 한 번도 보내지 못했다: 다시 보내도 중복이 아니므로 선점을 풀고 단계는 pending 으로 둔다
		if _, err := p.putJSON(wctx, key, map[string]any{"status": statusReleased, "claimed_at": claimedAt,
			"detail": "종료로 중단(요청 미전송). 다음 작업자가 이어서 보낸다"}, etag); err != nil {
			p.log().Warn("선점 해제 기록 실패(선점 만료 후 ambiguous 로 보고된다)", "incident_id", st.IncidentID, "err", mask.Err(err))
		}
		return result{}, errPending
	}
	rec := invRec{Status: out.Status, ClaimedAt: claimedAt, FinishedAt: incident.TS(p.now()), Attempts: out.Attempts,
		HTTPStatus: out.HTTPStatus, Detail: mask.Text(out.Detail), ResponseID: out.ResponseID, History: out.History, Payload: &payload}
	if _, err := p.putJSON(wctx, key, rec, etag); err != nil {
		p.log().Error("investigation 기록 실패", "incident_id", st.IncidentID, "err", mask.Err(err))
	}
	return p.invResult(rec), nil
}

func (p *Pipeline) invResult(rec invRec) result {
	sum := rec.summary()
	r := result{apply: func(s *incident.State) {
		s.Investigation = sum
		// 응답 ID 는 후보로만 남긴다. task_id·match_method 는 L4 Lambda 가 조사 이벤트로 확인한 뒤에 쓴다.
		s.WebhookResponseID = rec.ResponseID
	}}
	if rec.Status != opsagent.StatusSent {
		r.notices = []incident.Notice{{ID: "investigation", Kind: "investigation_" + rec.Status}}
	}
	return r
}

func (p *Pipeline) maxChars() int {
	if p.DescriptionMaxChars > 0 {
		return p.DescriptionMaxChars
	}
	return 4000
}

// notices 는 대기 중인 알림 문구를 정식 스레드에 쓴다.
//   - 정식 스레드가 있으면 모두 답글로 쓴다.
//   - 없으면 자동화 예외가 있을 때만 예외 루트를 만든다(첫 예외가 루트 내용). 정보성 알림(해소·재발)은 스레드가 생길 때까지 기다린다.
//     그래서 정상 사건에서는 Kiro 보고서보다 먼저 Slack 에 아무것도 남지 않는다.
func (p *Pipeline) notices(ctx context.Context, key, id string) {
	st, _, err := p.Mgr.Load(ctx, key)
	if err != nil || st == nil || st.IncidentID != id || len(st.PendingNotices) == 0 {
		return
	}
	thread := st.ThreadTS()
	if thread == "" && !hasException(st.PendingNotices) {
		return // 정보성 알림만 있다: 정식 스레드를 기다린다(토큰도 조회하지 않는다)
	}
	// 토큰을 먼저 조회한다. 실패하면 스레드·알림을 선점하지 않고 게시하지 않는다(다음 감시 루프에서 다시 시도).
	token, terr := p.Slack.Token(ctx)
	if terr != nil {
		p.log().Warn("Slack 토큰 조회 실패(게시하지 않음, 다음 감시 루프에서 다시 시도)", "incident_id", id, "err", mask.Err(terr))
		return
	}
	if thread == "" {
		var first *incident.Notice
		for i := range st.PendingNotices {
			if !incident.IsInfoNotice(st.PendingNotices[i].Kind) {
				first = &st.PendingNotices[i]
				break
			}
		}
		if first == nil {
			return // 정보성 알림만 있다: 정식 스레드를 기다린다
		}
		if thread, err = p.exceptionThread(ctx, token, key, id, *first); err != nil {
			if !errors.Is(err, errPending) {
				p.log().Warn("예외 스레드 생성 실패(다음 감시 루프에서 다시 시도)", "incident_id", id, "err", mask.Err(err))
			}
			return
		}
		if st, _, err = p.Mgr.Load(ctx, key); err != nil || st == nil || st.IncidentID != id {
			return
		}
	}
	for _, n := range st.PendingNotices {
		nid := n.ID
		if !p.claimNotice(ctx, key, id, nid) {
			continue // 다른 작업자가 게시 중이거나 이미 게시했다
		}
		if _, err := p.Slack.Post(ctx, token, mask.Text(st.IncidentID+" "+noticeText(st, n)), thread); err != nil {
			p.log().Warn("notice failed", "incident_id", id, "err", mask.Err(err))
			p.releaseNotice(ctx, key, id, nid)
			return // 다음 감시 루프에서 다시 시도
		}
		if _, err := p.Mgr.Mutate(ctx, key, id, func(s *incident.State) bool {
			s.PendingNotices = removeNotice(s.PendingNotices, nid)
			return true
		}); err != nil {
			p.log().Warn("notice 기록 실패", "incident_id", id, "err", mask.Err(err))
			return
		}
	}
}

// hasException 은 자동화 예외(정보성이 아닌 알림)가 하나라도 있는지다.
func hasException(ns []incident.Notice) bool {
	for _, n := range ns {
		if !incident.IsInfoNotice(n.Kind) {
			return true
		}
	}
	return false
}
