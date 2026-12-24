package incident

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/mask"
)

// 사건 상태 JSON 형식(schema 1). L4 이벤트 처리 Lambda(Python)도 같은 객체를 읽고 쓴다.
// 형식을 바꾸면 testdata/state_v1.json(golden)과 L4 테스트를 함께 바꿔야 한다.

// Steps 는 후속 작업 단계 순서다. 정상 사건에서 Collector 는 Slack 에 게시하지 않는다(조사 보고는 DevOps Agent Slack 앱).
var Steps = []string{"evidence", "summary", "investigation"}

// 단계 값
const (
	StepPending = "pending"
	StepDone    = "done"
	StepFailed  = "failed"
	StepSkipped = "skipped" // 선행 조건 실패로 실행하지 않음(증거 저장 실패 -> 조사 시작 안 함)
)

// Timestamp 는 UTC 밀리초 ISO 문자열("2026-12-19T03:00:00.000Z")로 저장하는 시각이다. 0 이면 null.
type Timestamp struct{ time.Time }

// TS 는 시각을 Timestamp 로 감싼다.
func TS(t time.Time) Timestamp { return Timestamp{t} }

// ISO 는 저장 형식 문자열이다.
func ISO(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func (t Timestamp) MarshalJSON() ([]byte, error) {
	if t.IsZero() {
		return []byte("null"), nil
	}
	return json.Marshal(ISO(t.Time))
}

func (t *Timestamp) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) {
		t.Time = time.Time{}
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	t.Time = ParseTime(s)
	return nil
}

// ParseTime 은 RFC3339(나노초 포함) 문자열을 읽는다. 비었거나 틀리면 0 시각.
// Alertmanager 는 endsAt 이 없으면 "0001-01-01T00:00:00Z" 를 보내는데, 이것도 0 시각이 된다.
func ParseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	if err != nil || t.Year() <= 1 {
		return time.Time{}
	}
	return t.UTC()
}

// Fingerprint 는 Alertmanager 알림 하나(같은 라벨 집합)의 발생 상태다.
type Fingerprint struct {
	Status   string    `json:"status"` // firing | resolved
	StartsAt Timestamp `json:"starts_at"`
	EndsAt   Timestamp `json:"ends_at"`
}

// Notice 는 Slack 사건 스레드에 보낼 알림 문구(대기 중)다. Collector 외에 L4·L5 Lambda 도 If-Match 로 추가할 수 있다.
type Notice struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"` // 추가 설명(마스킹 후 저장)
	// ClaimedAt 은 게시 선점 시각(ISO, Collector 만 쓴다). 두 작업자가 같은 답글을 동시에 게시하지 않게 한다.
	// 게시 후 기록 전에 죽으면 선점 만료 뒤 한 번 더 게시될 수 있다(허용 한계).
	ClaimedAt string `json:"claimed_at,omitempty"`
}

// infoNotices 는 정보성 알림이다. 정식 스레드가 생길 때까지 기다린다(이 알림만으로 스레드를 만들지 않는다).
// 그 밖의 종류(모르는 종류 포함)는 자동화 예외로 보고 스레드가 없으면 Collector 가 예외 스레드를 만든다.
var infoNotices = map[string]bool{"resolved": true, "reopened": true, "recovery_confirmed": true,
	// 설정 복원 PR 알림. L6 는 사건 스레드가 있을 때만 PR 을 만들므로 예외 스레드를 새로 열지 않는다
	"config_pr_opened": true, "config_pr_refused": true, "config_pr_failed": true, "config_pr_uncertain": true, "config_pr_stale": true,
	"config_pr_closed": true, "config_pr_modified": true, "config_pr_check_failed": true, "config_pr_reminder": true,
	"config_pr_merged": true, "config_pr_applied": true}

// IsInfoNotice 는 정보성 알림인가.
func IsInfoNotice(kind string) bool { return infoNotices[kind] }

// 정식 사건 스레드(Thread) 값
const (
	ThreadClaimed = "claimed" // Collector 가 예외 스레드 루트를 게시하는 중
	ThreadPosted  = "posted"  // 게시·등록 완료. 승인은 이 스레드에서만 유효하다(L5)
	ThreadFailed  = "failed"  // 게시 실패(다시 시도할 수 있다)

	OwnerCollector = "collector" // 자동화 예외 스레드
	OwnerApproval  = "approval"  // 복구 승인 요청(이벤트 처리 Lambda 가 게시)
)

// Thread 는 사건의 정식 Slack 스레드다. 사건당 하나이며, 상태 객체의 조건부 쓰기(If-Match)로 먼저 차지한 쪽이 정한다.
// Collector(예외 루트 게시)와 이벤트 처리 Lambda(승인 요청 게시)가 같은 객체를 갱신하므로 둘이 동시에 정식 스레드를 만들 수 없다.
type Thread struct {
	Owner     string    `json:"owner"`
	Status    string    `json:"status"`
	Channel   string    `json:"channel,omitempty"`
	TS        string    `json:"ts,omitempty"` // 스레드 루트 메시지 ts
	ClaimedAt Timestamp `json:"claimed_at"`
	PostedAt  Timestamp `json:"posted_at"`
	Error     string    `json:"error,omitempty"`
}

// Report 는 복구 승인 요청의 진행이다. 이벤트 처리 Lambda(L4)가 기록한다: requested(게시 전 선점) -> bound(게시·기록 완료).
// skipped 는 자동 복구 대상이 아니어서 요청하지 않음, failed 는 게시 실패다. Collector 는 읽기만 한다(requested 시간 초과 감시).
type Report struct {
	Status      string    `json:"status"` // requested | bound | skipped | failed
	RequestID   string    `json:"request_id"`
	RequestedAt Timestamp `json:"requested_at"`
	Occurrence  int       `json:"occurrence"` // 요청 당시 reopen_count
	MessageTS   string    `json:"message_ts,omitempty"`
	BoundAt     Timestamp `json:"bound_at"`
}

// InvestigationEvent 는 L4 가 기록한 마지막 Ops Agent 조사 이벤트다. Collector 는 읽기만 한다.
type InvestigationEvent struct {
	Status string    `json:"status"` // created | completed | failed | timed_out | cancelled | linked | skipped
	TaskID string    `json:"task_id"`
	At     Timestamp `json:"at"`
}

// investigationFinal 은 더 기다릴 필요가 없는 조사 상태다.
var investigationFinal = map[string]bool{"completed": true, "failed": true, "timed_out": true, "cancelled": true, "linked": true, "skipped": true}

// IsInvestigationFinal 은 조사 이벤트가 끝난 상태인가.
func IsInvestigationFinal(status string) bool { return investigationFinal[status] }

// PendingAction 은 승인 대기 중인 복구안이다(L4 가 기록, L5 가 지움, 스레드당 하나). 새 복구안을 등록하면 이전 것은 대체되고 이전 승인은 무효다.
// Collector 는 쓰지 않고 보존만 한다.
type PendingAction struct {
	ActionID     string            `json:"action_id"` // 전체 해시(사용자에게 입력을 요구하지 않는다)
	Kind         string            `json:"kind"`      // pod_delete
	MessageTS    string            `json:"message_ts"`
	RegisteredAt Timestamp         `json:"registered_at"`
	Occurrence   int               `json:"occurrence"`
	Target       map[string]string `json:"target"` // pod·uid 또는 pr·head_sha·diff_hash·argo_app
}

// LastAction 은 마지막으로 실행한 복구 결과다(L5 가 기록). Collector 는 복구 후 상태 확인에만 쓴다.
type LastAction struct {
	ActionID   string    `json:"action_id"`
	Kind       string    `json:"kind"`   // pod_delete | pr_merge
	Status     string    `json:"status"` // executed | failed
	ExecutedAt Timestamp `json:"executed_at"`
	Occurrence int       `json:"occurrence"`
	MergeSHA   string    `json:"merge_sha,omitempty"`
	ArgoApp    string    `json:"argo_app,omitempty"`
	PodUID     string    `json:"pod_uid,omitempty"` // pod_delete 로 삭제한 Pod 의 UID(L5 가 기록). 재생성 확인에 쓴다
}

// 복구 후 상태 확인(RecoveryCheck.Status) 값. 앞의 셋은 진행 중, 뒤는 끝난 상태다.
const (
	RecoveryWaitingApply = "waiting_apply" // PR 병합 뒤 Argo 동기화·롤링 업데이트 대기
	RecoveryApplied      = "applied"       // 실제 적용 확인. 확인 시각부터 기다린다
	RecoveryStillFiring  = "still_firing"  // 첫 확인에서 알림 조건 유지(지표 창 때문일 수 있어 한 번 더 본다)
	RecoveryCleared      = "cleared"       // 알림 조건은 풀렸고 resolved 전달을 기다린다
	RecoveryResolved     = "resolved"
	RecoveryPersist      = "persist"     // 두 번 연속 알림 조건 유지: 복구 후 장애 지속 의심
	RecoveryUnconfirmed  = "unconfirmed" // 적용·해소를 확인하지 못함(실패로 단정하지 않는다)
	RecoverySuperseded   = "superseded"  // 실행 뒤 같은 사건이 재발했다
)

// RecoveryCheck 는 Collector 감시 루프의 복구 후 상태 확인 기록이다.
type RecoveryCheck struct {
	ActionID  string    `json:"action_id"`
	Status    string    `json:"status"`
	AppliedAt Timestamp `json:"applied_at"`
	CheckedAt Timestamp `json:"checked_at"`
	Detail    string    `json:"detail,omitempty"`
	Recorded  bool      `json:"recorded,omitempty"` // 이 결과를 사건 폴더(recovery/)에 저장했다
	// Observed 는 판정할 때 읽은 현재 값이다. 보고·감사 표시용이며 판정에는 쓰지 않는다.
	Observed *RecoveryObserved `json:"observed,omitempty"`
}

// RecoveryObserved 는 복구 판정 시점의 Deployment 상태다.
type RecoveryObserved struct {
	Deployment string        `json:"deployment"`
	Desired    int32         `json:"desired"`
	Ready      int32         `json:"ready"`
	NewPods    []ObservedPod `json:"new_pods,omitempty"`
	// 아래는 설정 복원 PR(pr_merge)에서만 채운다
	MemoryLimit  string `json:"memory_limit,omitempty"`
	ArgoRevision string `json:"argo_revision,omitempty"`
	ArgoSync     string `json:"argo_sync,omitempty"`
	ArgoHealth   string `json:"argo_health,omitempty"`
}

// ObservedPod 는 조치 뒤에 만들어진 Ready Pod 다.
type ObservedPod struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// Final 은 더 확인하지 않는 상태인가.
func (r *RecoveryCheck) Final() bool {
	switch r.Status {
	case RecoveryResolved, RecoveryPersist, RecoveryUnconfirmed, RecoverySuperseded:
		return true
	}
	return false
}

// EvidenceSummary 는 증거 수집 결과 요약이다(Slack·웹훅 설명에 쓴다).
type EvidenceSummary struct {
	Highlights []string `json:"highlights"`
	Errors     int      `json:"errors"`
	Files      []string `json:"files"`
}

// InvestigationSummary 는 investigation.json 결과 요약이다.
type InvestigationSummary struct {
	Status     string    `json:"status"`
	FinishedAt Timestamp `json:"finished_at"`
	HTTPStatus int       `json:"http_status,omitempty"`
	Attempts   int       `json:"attempts"`
	// ResponseID 는 웹훅 응답 본문에서 찾은 ID 후보다. 실제 조사 ID 인지 확인되지 않았으므로 task_id 로 쓰지 않는다.
	ResponseID string `json:"response_id,omitempty"`
}

// State 는 열린 사건 표지 객체(state/open/<key>.json)다.
type State struct {
	Schema         int                     `json:"schema"`
	IncidentID     string                  `json:"incident_id"`
	Key            Key                     `json:"key"`
	KeyPath        string                  `json:"key_path"`
	Status         string                  `json:"status"` // open | resolved
	Alertname      string                  `json:"alertname"`
	Severity       string                  `json:"severity"`
	Labels         map[string]string       `json:"labels"`
	OpenedAt       Timestamp               `json:"opened_at"`
	LastSeen       Timestamp               `json:"last_seen"`
	ResolvedAt     Timestamp               `json:"resolved_at"`
	ReopenCount    int                     `json:"reopen_count"`
	Fingerprints   map[string]*Fingerprint `json:"fingerprints"`
	Prefix         string                  `json:"prefix"`
	Steps          map[string]string       `json:"steps"`
	Attempts       map[string]int          `json:"attempts"`
	Errors         map[string]string       `json:"errors,omitempty"`
	Thread         *Thread                 `json:"thread"` // 정식 Slack 스레드(없으면 null)
	Investigation  *InvestigationSummary   `json:"investigation"`
	TaskID         *string                 `json:"task_id"`      // 확정된 조사 ID(L4 Lambda 가 매칭 후 기록)
	MatchMethod    *string                 `json:"match_method"` // L4 가 확정한 연결 방법: webhook_id(웹훅 응답 ID 후보 == 이벤트 task_id)만. 본문 INC·시간 근접은 연결하지 않는다(D33)
	Notices        map[string]string       `json:"notices"`
	PendingNotices []Notice                `json:"pending_notices"`

	PreviousIncidentID string           `json:"previous_incident_id,omitempty"`
	EvidenceSummary    *EvidenceSummary `json:"evidence_summary,omitempty"`
	WebhookResponseID  string           `json:"webhook_response_id,omitempty"` // 후보 ID(미확인). 확정은 L4 가 한다

	// 다른 구성 요소가 쓰는 필드. Collector 는 읽고 보존만 한다(RecoveryCheck 만 Collector 가 쓴다).
	InvestigationEvent *InvestigationEvent `json:"investigation_event"` // L4
	Report             *Report             `json:"report"`              // L4(requested)·L5(bound)
	PendingAction      *PendingAction      `json:"pending_action"`      // L5
	LastAction         *LastAction         `json:"last_action"`         // L5
	RecoveryCheck      *RecoveryCheck      `json:"recovery_check"`      // Collector

	// UnsavedRecoveries 는 이전 사건의 복구 확인 결과 중 사건 폴더에 아직 저장하지 못한 것이다. 감시 루프가 저장한 뒤 지운다.
	UnsavedRecoveries []RecoveryRecord `json:"unsaved_recoveries,omitempty"`

	// Extra 는 이 구조체가 모르는 필드(L4 Lambda 가 추가한 값)다. 읽고 다시 쓸 때 잃어버리지 않도록 보존한다.
	Extra map[string]json.RawMessage `json:"-"`
}

type stateAlias State

var knownFields = func() map[string]bool {
	m := map[string]bool{}
	t := reflect.TypeOf(stateAlias{})
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			m[name] = true
		}
	}
	return m
}()

func (s *State) UnmarshalJSON(b []byte) error {
	var a stateAlias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		return err
	}
	for k := range all {
		if knownFields[k] {
			delete(all, k)
		}
	}
	*s = State(a)
	if len(all) > 0 {
		s.Extra = all
	}
	return nil
}

func (s State) MarshalJSON() ([]byte, error) {
	b, err := json.Marshal(stateAlias(s))
	if err != nil || len(s.Extra) == 0 {
		return b, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	for k, v := range s.Extra {
		if _, ok := m[k]; !ok {
			m[k] = v
		}
	}
	return json.Marshal(m)
}

// Clone 은 깊은 복사본이다(JSON 왕복). 순수 함수 transition 이 입력을 바꾸지 않게 한다.
func (s *State) Clone() *State {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err) // State 는 항상 직렬화할 수 있다
	}
	var out State
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return &out
}

// Redact 는 S3 에 쓰기 전에 외부에서 온 문자열(라벨, 오류, 요약)을 마스킹한다.
// 사건 키·INC·ETag·Slack ts 같은 식별자는 형식이 검증된 값이라 그대로 둔다.
func (s *State) Redact() {
	s.Labels = mask.Strings(s.Labels)
	s.Alertname = mask.Text(s.Alertname)
	s.Severity = mask.Text(s.Severity)
	s.Errors = mask.Strings(s.Errors)
	for i := range s.PendingNotices {
		s.PendingNotices[i].Detail = mask.Text(s.PendingNotices[i].Detail)
	}
	if s.Thread != nil && s.Thread.Error != "" {
		t := *s.Thread
		t.Error = mask.Text(t.Error)
		s.Thread = &t
	}
	if s.RecoveryCheck != nil && s.RecoveryCheck.Detail != "" {
		r := *s.RecoveryCheck
		r.Detail = mask.Text(r.Detail)
		s.RecoveryCheck = &r
	}
	if s.EvidenceSummary != nil {
		// 제자리에서 바꾸지 않는다: 슬라이스가 다른 goroutine(같은 수집 결과를 받은 작업자)과 공유될 수 있다(-race 로 발견)
		ev := *s.EvidenceSummary
		ev.Highlights = mask.Value(ev.Highlights).([]string)
		s.EvidenceSummary = &ev
	}
}

// ThreadTS 는 게시된 정식 스레드의 ts 다(없으면 "").
func (s *State) ThreadTS() string {
	if s.Thread != nil && s.Thread.Status == ThreadPosted {
		return s.Thread.TS
	}
	return ""
}

// HasPendingWork 는 남은 단계나 지금 보낼 수 있는 알림 문구가 있는가.
// 정식 스레드가 없을 때 정보성 알림은 "할 일"로 세지 않는다(스레드가 생길 때까지 기다리며, 감시 루프가 1분마다 헛돌지 않게 한다).
func (s *State) HasPendingWork() bool {
	for _, st := range Steps {
		if s.Steps[st] == StepPending {
			return true
		}
	}
	posted := s.ThreadTS() != ""
	for _, n := range s.PendingNotices {
		if posted || !IsInfoNotice(n.Kind) {
			return true
		}
	}
	return false
}

// AddNotice 는 같은 ID 가 없을 때만 알림 문구를 추가한다.
func (s *State) AddNotice(n Notice) {
	for _, x := range s.PendingNotices {
		if x.ID == n.ID {
			return
		}
	}
	s.PendingNotices = append(s.PendingNotices, n)
}
