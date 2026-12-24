package incident

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Containerxox/IncidentOps/collector/internal/mask"
	"github.com/Containerxox/IncidentOps/collector/internal/store"
)

// RecoveryRecord 는 사건별 복구 확인 기록(incidents/.../recovery/<action_id>.json)이다.
// 상태 객체는 같은 장애의 새 사건이 생기면 바뀌므로, 판정 결과를 사건 폴더에 따로 남긴다. 판정은 감시 루프가 하고 여기서는 옮기기만 한다.
// Final=false 는 확인이 끝나기 전에 새 사건·새 조치로 바뀐 것이다. 복구 성공으로 읽지 않는다.
type RecoveryRecord struct {
	RecordVersion int       `json:"record_version"`
	IncidentID    string    `json:"incident_id"`
	StateKey      string    `json:"state_key"`
	TaskID        *string   `json:"task_id"`
	ActionID      string    `json:"action_id"`
	ActionRecord  string    `json:"action_record"` // L5 실행 기록 위치
	PlanID        string    `json:"plan_id,omitempty"`
	Kind          string    `json:"kind,omitempty"`
	ExecutedAt    Timestamp `json:"executed_at"`
	Occurrence    *int      `json:"occurrence"`
	MergeSHA      string    `json:"merge_sha,omitempty"`
	ArgoApp       string    `json:"argo_app,omitempty"`
	PodUID        string    `json:"pod_uid,omitempty"`
	Status        string    `json:"status"` // RecoveryCheck.Status
	Final         bool      `json:"final"`
	AppliedAt     Timestamp `json:"applied_at"`
	CheckedAt     Timestamp `json:"checked_at"`
	Detail        string    `json:"detail,omitempty"`
	// Observed 는 판정 시점의 복구 후 상태다(이전 기록에는 없다).
	Observed   *RecoveryObserved `json:"observed,omitempty"`
	ThreadTS   string            `json:"thread_ts,omitempty"`
	RecordedAt Timestamp         `json:"recorded_at"`
	Key        string            `json:"record_key"` // 이 기록의 S3 키
}

// maxUnsavedRecoveries 는 새 사건 상태에 실어 보내는 미저장 기록 수의 한도다(상태 객체가 계속 커지지 않게 한다).
const maxUnsavedRecoveries = 10

var (
	actionIDRe  = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
	errBadPlace = errors.New("복구 확인 기록 위치를 만들 수 없다(증거 경로·조치 ID 형식)")
)

// recoveryRecord 는 상태의 복구 확인 결과를 기록 형식으로 옮긴다(확인 결과가 없으면 nil).
// last_action 이 다른 조치로 바뀌었으면 조치 정보는 비워 둔다(추측하지 않는다. 실행 기록에서 찾는다).
func (s *State) recoveryRecord() *RecoveryRecord {
	rc := s.RecoveryCheck
	if rc == nil || rc.ActionID == "" {
		return nil
	}
	r := &RecoveryRecord{RecordVersion: 1, IncidentID: s.IncidentID, StateKey: s.Key.StateKey(), TaskID: s.TaskID, ActionID: rc.ActionID,
		ActionRecord: "actions/" + s.IncidentID + "/" + rc.ActionID + ".json", Status: rc.Status, Final: rc.Final(),
		AppliedAt: rc.AppliedAt, CheckedAt: rc.CheckedAt, Detail: mask.Text(rc.Detail), Observed: rc.Observed, ThreadTS: s.ThreadTS(),
		Key: s.Prefix + "recovery/" + rc.ActionID + ".json"}
	if la := s.LastAction; la != nil && la.ActionID == rc.ActionID {
		occ := la.Occurrence
		r.Kind, r.ExecutedAt, r.Occurrence, r.MergeSHA, r.ArgoApp, r.PodUID = la.Kind, la.ExecutedAt, &occ, la.MergeSHA, la.ArgoApp, la.PodUID
	}
	var ax struct {
		Last struct {
			ActionID string `json:"action_id"`
			PlanID   string `json:"plan_id"`
		} `json:"last"`
	}
	if json.Unmarshal(s.Extra["approval_executor"], &ax) == nil && ax.Last.ActionID == rc.ActionID {
		r.PlanID = ax.Last.PlanID
	}
	return r
}

// recoveryUnsaved 는 지금 저장해야 하는데 아직 저장하지 않은 확인 결과가 있는가다.
// 판정이 끝났거나, 다른 조치로 바뀌어 더 확인하지 않게 된 경우다.
func (s *State) recoveryUnsaved() bool {
	rc := s.RecoveryCheck
	return rc != nil && rc.ActionID != "" && !rc.Recorded &&
		(rc.Final() || (s.LastAction != nil && s.LastAction.ActionID != rc.ActionID))
}

// carryRecoveries 는 새 사건 상태로 바뀔 때 이전 상태에서 아직 저장하지 못한 기록이다(확인이 끝나지 않은 것도 Final=false 로 옮긴다).
// 새 상태를 만드는 쓰기에 함께 실으므로 새 사건 처리를 기다리게 하지 않고, 그 뒤 Collector 가 죽어도 남는다.
func (s *State) carryRecoveries() (out []RecoveryRecord, dropped int) {
	out = append(out, s.UnsavedRecoveries...)
	if s.RecoveryCheck != nil && !s.RecoveryCheck.Recorded {
		if r := s.recoveryRecord(); r != nil {
			out = append(out, *r)
		}
	}
	if n := len(out) - maxUnsavedRecoveries; n > 0 {
		return out[n:], n
	}
	return out, 0
}

// SetRecoveryCheck 는 확인 결과를 바꾼다. 다른 조치의 아직 저장하지 못한 결과가 있으면 버리지 않고 저장 대기로 옮긴다.
func (s *State) SetRecoveryCheck(rc RecoveryCheck) {
	if old := s.RecoveryCheck; old != nil && old.ActionID != rc.ActionID {
		s.UnsavedRecoveries, _ = s.carryRecoveries()
	}
	s.RecoveryCheck = &rc
}

// saveRecovery 는 기록을 조건부 쓰기로 저장한다. 이미 끝난 판정(Final)은 어떤 값으로도 덮지 않는다(먼저 저장된 판정이 남는다).
// 없는 키를 읽으면 403 이 올 수 있으므로(V55) 읽지 않고 If-None-Match 로 먼저 만들어 본다.
func (m *Manager) saveRecovery(ctx context.Context, r RecoveryRecord) error {
	if !strings.HasPrefix(r.Key, "incidents/") || !actionIDRe.MatchString(r.ActionID) {
		return errBadPlace
	}
	r.RecordedAt = TS(m.now())
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	for i := range MaxCASAttempts {
		if i > 0 {
			if err := backoff(ctx, i); err != nil {
				return err
			}
		}
		_, err := m.Store.Put(ctx, r.Key, b, store.Cond{IfNoneMatch: true})
		if err == nil {
			return nil
		}
		if !errors.Is(err, store.ErrPrecondition) {
			return err
		}
		cur, err := m.Store.Get(ctx, r.Key)
		if err != nil {
			return err
		}
		if cur == nil {
			continue
		}
		var old RecoveryRecord
		if err := json.Unmarshal(cur.Data, &old); err != nil || old.ActionID != r.ActionID {
			return fmt.Errorf("기존 복구 확인 기록을 해석할 수 없다(덮지 않는다): %s", r.Key)
		}
		if old.Final || !r.Final {
			if old.Status != r.Status {
				m.log().Warn("먼저 저장된 복구 확인 기록을 유지한다", "incident_id", r.IncidentID, "action_id", r.ActionID, "kept", old.Status, "ignored", r.Status)
			}
			return nil
		}
		_, err = m.Store.Put(ctx, r.Key, b, store.Cond{IfMatch: cur.ETag})
		if err == nil {
			return nil
		}
		if !errors.Is(err, store.ErrPrecondition) {
			return err
		}
	}
	return ErrConflictExhausted
}

// PersistRecovery 는 아직 저장하지 못한 복구 확인 기록을 사건 폴더에 쓰고, 성공한 것만 상태에서 "저장함"으로 표시한다.
// 실패하면 상태에 그대로 남아 다음 감시 루프가 다시 시도한다. 사건 처리(조사, 알림, 복구 확인)는 이 결과를 기다리지 않는다.
func (m *Manager) PersistRecovery(ctx context.Context, key string, st *State) *State {
	saved := map[string]bool{}
	var todo []RecoveryRecord
	todo = append(todo, st.UnsavedRecoveries...)
	own := st.recoveryUnsaved()
	if own {
		if r := st.recoveryRecord(); r != nil {
			todo = append(todo, *r)
		}
	}
	for _, r := range todo {
		if err := m.saveRecovery(ctx, r); err != nil {
			m.log().Warn("복구 확인 기록 저장 실패(다음 감시 루프에서 다시 시도)", "incident_id", r.IncidentID, "action_id", r.ActionID, "err", mask.Err(err))
			continue
		}
		saved[r.Key] = true
		m.log().Info("복구 확인 기록 저장", "incident_id", r.IncidentID, "action_id", r.ActionID, "status", r.Status, "final", r.Final)
	}
	if len(saved) == 0 {
		return st
	}
	next, err := m.Mutate(ctx, key, st.IncidentID, func(s *State) bool {
		changed := false
		var left []RecoveryRecord
		for _, r := range s.UnsavedRecoveries {
			if saved[r.Key] {
				changed = true
				continue
			}
			left = append(left, r)
		}
		s.UnsavedRecoveries = left
		if rc := s.RecoveryCheck; own && rc != nil && !rc.Recorded && rc.ActionID == st.RecoveryCheck.ActionID && rc.Status == st.RecoveryCheck.Status &&
			saved[s.Prefix+"recovery/"+rc.ActionID+".json"] {
			rc.Recorded, changed = true, true
		}
		return changed
	})
	if err != nil || next == nil {
		return st // 표시를 못 남기면 다음 루프가 다시 저장을 시도하고, 이미 있는 기록을 확인한 뒤 표시한다
	}
	return next
}
