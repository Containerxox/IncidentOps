package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/evidence"
	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	"github.com/Containerxox/IncidentOps/collector/internal/mask"
	"github.com/Containerxox/IncidentOps/collector/internal/opsagent"
)

// Recovery 는 복구 후 상태 확인에 쓰는 조회다(evidence.Collector 가 구현한다). 읽기만 한다.
type Recovery interface {
	// Applied 는 실행된 복구가 실제로 적용됐는가다. Pod 삭제는 새 Pod 가 Ready 가 된 시각, PR 병합은 Argo CD 동기화와 롤링 업데이트 완료 시각이다.
	// 판단할 수 없으면 evidence.ErrUncertain 을 감싼 오류다(바로 "확인 필요"). 그 밖의 오류는 일시적 조회 실패로 보고 마감까지 기다린다.
	Applied(ctx context.Context, st *incident.State) (applied bool, at time.Time, detail string, err error)
	// Firing 은 Prometheus 에서 이 사건의 알림 조건이 아직 참인가(ALERTS)다. 규칙 평가를 확인할 수 없으면 오류다.
	Firing(ctx context.Context, st *incident.State) (bool, error)
}

// Watcher 는 감시 루프다(기본 1분). Collector 가 재시작돼도 S3 상태만 보고 끝나지 않은 단계를 다시 시작한다.
// "아무 일도 일어나지 않음"(조사 결과·승인 요청이 끝나지 않음, 복구 후 해소되지 않음)도 여기서 감지한다.
// 이벤트로만 깨어나는 Lambda 는 이것을 감지할 수 없으므로, 새 스케줄러를 두지 않고 이미 1분마다 도는 이 루프를 쓴다.
type Watcher struct {
	Mgr                  *incident.Manager
	Queue                Submitter
	NoTaskAfter          time.Duration // 웹훅 성공 후 확정 조사 ID 가 이 시간 동안 없으면 보고(기본 10분)
	InvestigationTimeout time.Duration // 조사 연결 후 끝난 이벤트가 이 시간 동안 없으면 보고(기본 60분 [가정])
	ReportTimeout        time.Duration // 승인 요청 선점 후 완료가 이 시간 동안 없으면 보고(기본 30분 [가정])
	RecoveryCheckAfter   time.Duration // 복구 적용 확인 후 알림 상태를 볼 때까지(기본 15분 [가정])
	ApplyDeadline        time.Duration // 복구 실행 후 적용 확인을 기다리는 한도(기본 30분 [가정])
	Recovery             Recovery      // nil 이면 복구 후 확인을 하지 않는다
	Now                  func() time.Time
	Log                  *slog.Logger
}

func (w *Watcher) now() time.Time {
	if w.Now != nil {
		return w.Now().UTC()
	}
	return time.Now().UTC()
}

func dflt(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// Tick 은 한 번 훑는다. 다시 넣은 작업 수를 돌려준다.
func (w *Watcher) Tick(ctx context.Context) (int, error) {
	keys, err := w.Mgr.Store.List(ctx, "state/open/")
	if err != nil {
		return 0, err
	}
	resumed := 0
	for _, key := range keys {
		if ctx.Err() != nil {
			return resumed, ctx.Err()
		}
		st, _, err := w.Mgr.Load(ctx, key)
		if err != nil || st == nil {
			continue
		}
		st = w.timeouts(ctx, key, st)
		st = w.recovery(ctx, key, st)
		st = w.Mgr.PersistRecovery(ctx, key, st)
		if st.HasPendingWork() && w.Queue.Submit(Job{key, st.IncidentID}) {
			resumed++
		}
	}
	return resumed, nil
}

// flag 는 알림을 한 번만 추가한다(notices[id] 로 중복 방지). 갱신된 상태를 돌려준다.
func (w *Watcher) flag(ctx context.Context, key string, st *incident.State, id, kind, detail string) *incident.State {
	now := w.now()
	s, err := w.Mgr.Mutate(ctx, key, st.IncidentID, func(s *incident.State) bool {
		if s.Notices == nil {
			s.Notices = map[string]string{}
		}
		if s.Notices[id] != "" {
			return false
		}
		s.Notices[id] = incident.ISO(now)
		if kind != "" {
			s.AddNotice(incident.Notice{ID: id, Kind: kind, Detail: mask.Cut(detail, 300)})
		}
		return true
	})
	if err != nil || s == nil {
		if err != nil {
			w.log().Warn("감시 루프 기록 실패", "incident_id", st.IncidentID, "notice", id, "err", mask.Err(err))
		}
		return st
	}
	return s
}

func (w *Watcher) log() *slog.Logger {
	if w.Log != nil {
		return w.Log
	}
	return slog.Default()
}

// timeouts 는 조사 미시작, 조사 결과 대기 초과, 승인 요청 미완료를 감지한다. 사건·요청마다 한 번만 보고한다.
func (w *Watcher) timeouts(ctx context.Context, key string, st *incident.State) *incident.State {
	now := w.now()
	inv := st.Investigation
	if inv != nil && inv.Status == opsagent.StatusSent && st.TaskID == nil && st.Notices["no_task"] == "" &&
		now.Sub(inv.FinishedAt.Time) > dflt(w.NoTaskAfter, 10*time.Minute) {
		st = w.flag(ctx, key, st, "no_task", "no_task", "")
	}
	if ie := st.InvestigationEvent; ie != nil && st.TaskID != nil && !incident.IsInvestigationFinal(ie.Status) &&
		st.Notices["investigation_timeout"] == "" && now.Sub(ie.At.Time) > dflt(w.InvestigationTimeout, 60*time.Minute) {
		st = w.flag(ctx, key, st, "investigation_timeout", "investigation_timeout",
			fmt.Sprintf("마지막 이벤트 %s(%s)", ie.Status, incident.ISO(ie.At.Time)))
	}
	if r := st.Report; r != nil && r.Status == "requested" && now.Sub(r.RequestedAt.Time) > dflt(w.ReportTimeout, 30*time.Minute) {
		id := "report_timeout-" + r.RequestID
		if st.Notices[id] == "" {
			st = w.flag(ctx, key, st, id, "report_timeout", "요청 시각 "+incident.ISO(r.RequestedAt.Time))
		}
	}
	return st
}

// recovery 는 복구 실행 뒤 실제 적용과 장애 해소를 확인한다.
//   - PR 병합은 병합 시각이 아니라 Argo CD 동기화와 롤링 업데이트 완료를 "적용"으로 본다(Recovery.Applied).
//   - 적용 뒤 RecoveryCheckAfter 가 지나면 Prometheus 의 알림 조건(ALERTS)을 본다. 규칙의 지표 창(예: 15분 increase) 때문에
//     잠시 참으로 남을 수 있으므로 한 번 더 확인한 뒤에만 "지속 의심"으로 보고한다.
//   - 알림 조건이 풀렸는데 resolved 가 오지 않거나, 적용·조회를 확인할 수 없으면 실패로 단정하지 않고 "확인 필요"로 보고한다.
func (w *Watcher) recovery(ctx context.Context, key string, st *incident.State) *incident.State {
	la := st.LastAction
	if w.Recovery == nil || la == nil || la.Status != "executed" || la.ActionID == "" {
		return st
	}
	rc := st.RecoveryCheck
	if rc != nil && rc.ActionID == la.ActionID && rc.Final() {
		return st
	}
	if rc == nil || rc.ActionID != la.ActionID {
		rc = &incident.RecoveryCheck{ActionID: la.ActionID, Status: incident.RecoveryWaitingApply}
	} else {
		c := *rc
		rc = &c
	}
	now := w.now()
	after := dflt(w.RecoveryCheckAfter, 15*time.Minute)
	short := la.ActionID
	if len(short) > 12 {
		short = short[:12]
	}
	// commit 은 판정(rc)을 상태에 쓰고, kind 가 있으면 알림을 같은 쓰기로 한 번만 추가한다.
	// 조회하는 동안 다른 Collector 가 판정을 바꿨거나 재발·해소로 상태가 달라졌으면 쓰지 않는다(오래된 값으로 최신·최종 판정을 덮지 않는다).
	// 그때는 다음 감시 루프가 새 상태로 다시 판단한다.
	commit := func(kind, detail string) *incident.State {
		rc.Detail = mask.Cut(detail, 300)
		// 결과를 알리는 판정이면 보고에 보여 줄 현재 값을 읽는다. 실패해도 판정과 알림은 그대로다.
		if obs, ok := w.Recovery.(RecoveryObserver); ok && kind != "" {
			if o, err := obs.Observe(ctx, st); err != nil {
				w.log().Warn("복구 후 상태 조회 실패(판정에는 영향 없음)", "incident_id", st.IncidentID, "err", mask.Err(err))
			} else {
				rc.Observed = o
			}
		}
		next, id := *rc, "recovery-"+short+"-"+kind
		s, err := w.Mgr.Mutate(ctx, key, st.IncidentID, func(s *incident.State) bool {
			if s.LastAction == nil || s.LastAction.ActionID != next.ActionID || !sameCheck(s.RecoveryCheck, st.RecoveryCheck) ||
				s.Status != st.Status || s.ReopenCount != st.ReopenCount {
				return false
			}
			s.SetRecoveryCheck(next)
			if kind != "" && s.Notices[id] == "" {
				if s.Notices == nil {
					s.Notices = map[string]string{}
				}
				s.Notices[id] = incident.ISO(now)
				s.AddNotice(incident.Notice{ID: id, Kind: kind, Detail: rc.Detail})
			}
			return true
		})
		if err != nil || s == nil {
			if err != nil {
				w.log().Warn("복구 확인 결과 저장 실패", "incident_id", st.IncidentID, "err", mask.Err(err))
			}
			return st
		}
		return s
	}
	save := func() *incident.State { return commit("", rc.Detail) }

	if la.Occurrence != st.ReopenCount {
		rc.Status, rc.Detail = incident.RecoverySuperseded, "복구 실행 뒤 같은 사건이 재발했다(이전 발생의 복구 결과로 판단하지 않는다)"
		return save()
	}
	resolved := st.Status == "resolved"

	// 적용 확인. resolved 를 받았더라도 적용(새 Pod Ready, Argo 동기화·롤링 완료)을 확인하기 전에는 정상 복구로 기록하지 않는다.
	if rc.Status == incident.RecoveryWaitingApply {
		applied, at, detail, err := w.Recovery.Applied(ctx, st)
		switch {
		case err == nil && applied:
			if at.IsZero() {
				at = now
			}
			rc.Status, rc.AppliedAt, rc.Detail = incident.RecoveryApplied, incident.TS(at), detail
			if !resolved {
				if la.Kind == "pr_merge" {
					return commit("config_pr_applied", detail) // 배포 확인을 알린다. 복구 확인은 아직이다
				}
				return save()
			}
		case errors.Is(err, evidence.ErrUncertain):
			rc.Status = incident.RecoveryUnconfirmed
			return commit("recovery_unconfirmed", "변경 적용 확인 불가("+la.Kind+"): "+mask.Err(err))
		case now.Sub(la.ExecutedAt.Time) > dflt(w.ApplyDeadline, 30*time.Minute):
			if err != nil {
				detail = "적용 여부 조회 실패: " + mask.Err(err)
			}
			rc.Status = incident.RecoveryUnconfirmed
			if resolved {
				detail = "resolved 를 받았지만 " + detail
			}
			return commit("recovery_unconfirmed", "변경 적용 확인 안 됨("+la.Kind+"): "+detail)
		default:
			return st // 아직 진행 중: 다음 감시 루프에서 다시 본다
		}
	}

	// resolved 를 받았고 적용도 확인됐다: Prometheus 에서 규칙이 평가되고 있고 조건이 거짓인지 한 번 더 확인한 뒤에만 정상 복구로 기록한다.
	if resolved {
		firing, err := w.Recovery.Firing(ctx, st)
		rc.CheckedAt = incident.TS(now)
		switch {
		case err != nil:
			rc.Status = incident.RecoveryUnconfirmed
			return commit("recovery_unconfirmed", "resolved 를 받았지만 Prometheus 확인 불가: "+mask.Err(err))
		case firing:
			return st // resolved 직후 다시 참이 됐다: 재발(reopen)로 처리되거나 다음 루프에서 다시 본다
		}
		rc.Status = incident.RecoveryResolved
		return commit("recovery_confirmed", fmt.Sprintf("적용 확인 %s, resolved 수신, 알림 조건 거짓 확인 %s (조치 %s, %s)",
			incident.ISO(rc.AppliedAt.Time), incident.ISO(now), short, la.Kind))
	}

	switch rc.Status {
	case incident.RecoveryApplied, incident.RecoveryStillFiring:
		due := rc.AppliedAt.Add(after)
		if rc.Status == incident.RecoveryStillFiring {
			due = rc.AppliedAt.Add(2 * after)
		}
		if now.Before(due) {
			return st
		}
		firing, err := w.Recovery.Firing(ctx, st)
		rc.CheckedAt = incident.TS(now)
		switch {
		case err != nil:
			rc.Status = incident.RecoveryUnconfirmed
			return commit("recovery_unconfirmed", "알림 상태 조회 실패: "+mask.Err(err))
		case firing && rc.Status == incident.RecoveryApplied:
			rc.Status, rc.Detail = incident.RecoveryStillFiring, "적용 후 첫 확인에서 알림 조건 유지(지표 창 때문일 수 있어 다시 확인)"
			return save()
		case firing:
			rc.Status = incident.RecoveryPersist
			return commit("recovery_persist", fmt.Sprintf("적용 %s 이후 %s 동안 알림 조건 유지", incident.ISO(rc.AppliedAt.Time), now.Sub(rc.AppliedAt.Time).Round(time.Minute)))
		default:
			rc.Status, rc.Detail = incident.RecoveryCleared, "알림 조건 해소, resolved 전달 대기"
			return save()
		}
	case incident.RecoveryCleared:
		if now.Sub(rc.CheckedAt.Time) > after {
			rc.Status = incident.RecoveryUnconfirmed
			return commit("recovery_unconfirmed", "알림 조건은 풀렸지만 Alertmanager resolved 가 오지 않았다")
		}
	}
	return st
}

// RecoveryObserver 는 복구 보고에 보여 줄 값을 읽을 수 있는 Recovery 구현이다(선택). 판정에는 쓰지 않는다.
type RecoveryObserver interface {
	Observe(ctx context.Context, st *incident.State) (*incident.RecoveryObserved, error)
}

// sameCheck 는 두 확인 상태가 같은 조치의 같은 판정인가다.
func sameCheck(a, b *incident.RecoveryCheck) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ActionID == b.ActionID && a.Status == b.Status
}

// Run 은 ctx 가 끝날 때까지 주기적으로 Tick 한다. 시작 직후 한 번 실행한다(재시작 복구).
func (w *Watcher) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if n, err := w.Tick(ctx); err != nil && ctx.Err() == nil {
			w.log().Warn("감시 루프 실패", "err", mask.Err(err))
		} else if n > 0 {
			w.log().Info("감시 루프가 작업을 다시 넣었다", "resumed", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
