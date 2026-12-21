package incident

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/mask"
	"github.com/Containerxox/IncidentOps/collector/internal/store"
)

// CounterKey 는 INC 번호 객체다.
const CounterKey = "state/counter.json"

// MaxCASAttempts 는 조건부 쓰기 경합 재시도 횟수다.
const MaxCASAttempts = 5

// ErrConflictExhausted 는 경합이 계속돼 포기한 경우다. ErrUnavailable 로 감싸므로 수신 API 는 503 을 준다.
var ErrConflictExhausted = fmt.Errorf("%w: conditional write contention", store.ErrUnavailable)

// backoff 는 조건부 쓰기 충돌 뒤 짧게 무작위로 기다린다. 여러 작업자가 같은 객체를 동시에 고칠 때 같은 순간에 다시 부딪히지 않게 한다.
func backoff(ctx context.Context, attempt int) error {
	d := time.Duration(rand.Int64N(int64(5*time.Millisecond) * int64(attempt+1)))
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("%w: %v", store.ErrUnavailable, ctx.Err())
	case <-t.C:
		return nil
	}
}

// Event 는 처리 결과(작업 큐에 넣을 일)다.
type Event struct {
	Kind       Kind   `json:"kind"`
	IncidentID string `json:"incident_id"`
	StateKey   string `json:"-"`
}

// Manager 는 알림을 사건 상태로 반영한다. 수신 API 경로에서 불리므로 무거운 일(증거, Slack, 웹훅)은 하지 않는다.
type Manager struct {
	Store    store.Store
	Env      string
	Cluster  string
	Cooldown time.Duration
	Now      func() time.Time
	Log      *slog.Logger
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

// AllocateID 는 counter 객체를 조건부로 증가시켜 INC 번호를 받는다. 경합에서 진 생성 요청 때문에 빈 번호가 생길 수 있다(겹치지는 않는다).
func (m *Manager) AllocateID(ctx context.Context) (string, error) {
	for i := range MaxCASAttempts * 2 {
		if i > 0 {
			if err := backoff(ctx, i); err != nil {
				return "", err
			}
		}
		cur, err := m.Store.Get(ctx, CounterKey)
		if err != nil {
			return "", err
		}
		n, cond := 1, store.Cond{IfNoneMatch: true}
		if cur != nil {
			var c struct {
				Next int `json:"next"`
			}
			if err := json.Unmarshal(cur.Data, &c); err != nil || c.Next < 1 {
				return "", fmt.Errorf("%w: counter 형식 오류", store.ErrUnavailable)
			}
			n, cond = c.Next, store.Cond{IfMatch: cur.ETag}
		}
		b, _ := json.Marshal(map[string]int{"next": n + 1})
		if _, err := m.Store.Put(ctx, CounterKey, b, cond); err != nil {
			if errors.Is(err, store.ErrPrecondition) {
				continue
			}
			return "", err
		}
		return fmt.Sprintf("INC-%03d", n), nil
	}
	return "", ErrConflictExhausted
}

// Load 는 상태를 읽는다(없으면 nil).
func (m *Manager) Load(ctx context.Context, key string) (*State, string, error) {
	o, err := m.Store.Get(ctx, key)
	if err != nil || o == nil {
		return nil, "", err
	}
	var st State
	if err := json.Unmarshal(o.Data, &st); err != nil {
		return nil, "", fmt.Errorf("%w: 상태 JSON 오류 %s: %v", store.ErrUnavailable, key, err)
	}
	return &st, o.ETag, nil
}

func (m *Manager) put(ctx context.Context, key string, st *State, c store.Cond) error {
	st.Redact()
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = m.Store.Put(ctx, key, b, c)
	return err
}

// Apply 는 webhook 본문의 알림들을 처리한다. 반환: 이벤트, 건너뛴 알림 사유.
// 오류: *InvalidError(400), store.ErrUnavailable(503).
func (m *Manager) Apply(ctx context.Context, raws []RawAlert) ([]Event, []string, error) {
	type group struct {
		key    Key
		alerts []Alert
	}
	var order []Key
	groups := map[Key]*group{}
	var skipped []string
	for _, r := range raws {
		a, err := ParseAlert(r)
		if err != nil {
			return nil, nil, err
		}
		k, err := KeyFromLabels(a.Labels, m.Env, m.Cluster)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", mask.Text(a.Labels["alertname"]), err))
			continue
		}
		if groups[k] == nil {
			groups[k] = &group{key: k}
			order = append(order, k)
		}
		groups[k].alerts = append(groups[k].alerts, a)
	}
	var events []Event
	for _, k := range order {
		ev, err := m.applyKey(ctx, k, groups[k].alerts)
		if err != nil {
			return events, skipped, err
		}
		if ev != nil {
			events = append(events, *ev)
		}
	}
	return events, skipped, nil
}

func (m *Manager) applyKey(ctx context.Context, k Key, alerts []Alert) (*Event, error) {
	for i := range MaxCASAttempts {
		if i > 0 {
			if err := backoff(ctx, i); err != nil {
				return nil, err
			}
		}
		now := m.now()
		cur, etag, err := m.Load(ctx, k.StateKey())
		if err != nil {
			return nil, err
		}
		next, kind, firing := Transition(cur, alerts, now, m.Cooldown)
		if kind == KindNoop {
			return nil, nil
		}
		if kind == KindCreated {
			id, err := m.AllocateID(ctx)
			if err != nil {
				return nil, err
			}
			next = NewState(k, id, firing, now)
			cond := store.Cond{IfNoneMatch: true}
			if cur != nil { // 쿨다운이 지난 해소 사건을 새 사건으로 바꾼다. 이전 INC 증거는 incidents/ 에 남는다
				next.PreviousIncidentID = cur.IncidentID
				var dropped int
				if next.UnsavedRecoveries, dropped = cur.carryRecoveries(); dropped > 0 {
					m.log().Warn("저장하지 못한 복구 확인 기록이 한도를 넘어 오래된 것을 버린다", "incident_id", id, "dropped", dropped)
				}
				cond = store.Cond{IfMatch: etag}
			}
			err = m.put(ctx, k.StateKey(), next, cond)
			if err != nil {
				if errors.Is(err, store.ErrPrecondition) {
					continue // 그사이 다른 요청이 만들었다: 다시 읽고 updated 로 처리한다
				}
				return nil, err
			}
		} else if err := m.put(ctx, k.StateKey(), next, store.Cond{IfMatch: etag}); err != nil {
			if errors.Is(err, store.ErrPrecondition) {
				continue
			}
			return nil, err
		}
		m.recordNotification(ctx, next, alerts, kind, now)
		m.log().Info("incident", "incident_id", next.IncidentID, "kind", string(kind), "key", k.Path())
		return &Event{kind, next.IncidentID, k.StateKey()}, nil
	}
	return nil, ErrConflictExhausted
}

// recordNotification 은 받은 알림 요약을 남긴다(라벨은 마스킹). 실패해도 사건 처리는 이미 끝났으므로 무시한다.
func (m *Manager) recordNotification(ctx context.Context, st *State, alerts []Alert, kind Kind, now time.Time) {
	type rec struct {
		Fingerprint string            `json:"fingerprint"`
		Status      string            `json:"status"`
		StartsAt    Timestamp         `json:"starts_at"`
		EndsAt      Timestamp         `json:"ends_at"`
		Labels      map[string]string `json:"labels"`
	}
	body := struct {
		ReceivedAt Timestamp `json:"received_at"`
		Kind       Kind      `json:"kind"`
		Alerts     []rec     `json:"alerts"`
	}{TS(now), kind, nil}
	for _, a := range alerts {
		body.Alerts = append(body.Alerts, rec{a.Fingerprint, a.Status, TS(a.StartsAt), TS(a.EndsAt), mask.Strings(a.Labels)})
	}
	b, _ := json.Marshal(body)
	key := fmt.Sprintf("%snotifications/%s-%s.json", st.Prefix, now.UTC().Format("20060102T150405.000000"), kind)
	if _, err := m.Store.Put(ctx, key, b, store.Cond{}); err != nil {
		m.log().Warn("알림 기록 저장 실패", "incident_id", st.IncidentID, "err", mask.Err(err))
	}
}

// Mutate 는 상태를 읽고 fn 으로 고쳐 조건부로 쓴다. fn 이 false 를 돌려주면 쓰지 않는다.
// INC 가 바뀌었으면(쿨다운 뒤 새 사건) 고치지 않고 nil 을 돌려준다.
func (m *Manager) Mutate(ctx context.Context, key, incidentID string, fn func(*State) bool) (*State, error) {
	for i := range MaxCASAttempts {
		if i > 0 {
			if err := backoff(ctx, i); err != nil {
				return nil, err
			}
		}
		cur, etag, err := m.Load(ctx, key)
		if err != nil {
			return nil, err
		}
		if cur == nil || cur.IncidentID != incidentID {
			return nil, nil
		}
		next := cur.Clone()
		if !fn(next) {
			return cur, nil
		}
		if err := m.put(ctx, key, next, store.Cond{IfMatch: etag}); err != nil {
			if errors.Is(err, store.ErrPrecondition) {
				continue
			}
			return nil, err
		}
		return next, nil
	}
	return nil, ErrConflictExhausted
}
