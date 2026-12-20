package incident

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// Alert 는 Alertmanager webhook v4 의 알림 하나다.
type Alert struct {
	Fingerprint string
	Status      string // firing | resolved
	StartsAt    time.Time
	EndsAt      time.Time // 0 이면 없음
	Labels      map[string]string
}

// RawAlert 는 webhook 본문의 알림 원문이다.
type RawAlert struct {
	Status      string            `json:"status"`
	Labels      map[string]string `json:"labels"`
	StartsAt    string            `json:"startsAt"`
	EndsAt      string            `json:"endsAt"`
	Fingerprint string            `json:"fingerprint"`
}

// InvalidError 는 형식이 틀린 알림이다(400: 다시 보내도 소용없다).
type InvalidError struct{ Reason string }

func (e *InvalidError) Error() string { return "invalid alert: " + e.Reason }

// ParseAlert 는 원문을 검증해 Alert 로 바꾼다.
func ParseAlert(r RawAlert) (Alert, error) {
	if r.Status != "firing" && r.Status != "resolved" {
		return Alert{}, &InvalidError{fmt.Sprintf("status 가 잘못됐다: %q", r.Status)}
	}
	fp := r.Fingerprint
	if fp == "" { // Alertmanager 는 항상 보낸다. 없으면 라벨로 만든다
		b, _ := json.Marshal(r.Labels) // map 은 키 순서로 직렬화된다
		h := sha256.Sum256(b)
		fp = hex.EncodeToString(h[:])[:16]
	}
	return Alert{fp, r.Status, ParseTime(r.StartsAt), ParseTime(r.EndsAt), r.Labels}, nil
}

// Kind 는 상태 전이 결과다.
type Kind string

const (
	KindCreated  Kind = "created"
	KindReopened Kind = "reopened"
	KindUpdated  Kind = "updated"
	KindResolved Kind = "resolved"
	KindNoop     Kind = "noop"
)

// staleFiring: 해소된 fingerprint 의 늦은 firing 재전송인가. startsAt <= 기록된 endsAt 이면 같은 발생이다(진짜 재발은 새 startsAt).
func staleFiring(fp *Fingerprint, a Alert) bool {
	return fp != nil && fp.Status == "resolved" && !fp.EndsAt.IsZero() && !a.StartsAt.After(fp.EndsAt.Time)
}

// staleResolved: 지금 firing 중인 발생보다 오래된 발생의 resolved 인가.
// 재발(새 startsAt) 뒤에 이전 발생의 resolved 재전송이 늦게 도착해도 현재 장애를 닫지 않는다.
func staleResolved(fp *Fingerprint, a Alert) bool {
	cur := fp.StartsAt.Time
	if cur.IsZero() {
		return false
	}
	if !a.StartsAt.IsZero() && a.StartsAt.Before(cur) {
		return true
	}
	return !a.EndsAt.IsZero() && a.EndsAt.Before(cur)
}

func firingFP(a Alert) *Fingerprint {
	return &Fingerprint{Status: "firing", StartsAt: TS(a.StartsAt)}
}

// Transition 은 순수 함수다: 현재 상태(없으면 nil)와 같은 사건 키의 알림들로 다음 상태를 계산한다. 입력은 바꾸지 않는다.
// KindCreated 이면 next 는 nil 이고 firing 에 새 사건을 만들 알림이 담긴다(INC 번호는 호출자가 발급한다).
func Transition(cur *State, alerts []Alert, now time.Time, cooldown time.Duration) (next *State, kind Kind, firing []Alert) {
	if cur == nil {
		for _, a := range alerts {
			if a.Status == "firing" {
				firing = append(firing, a)
			}
		}
		if len(firing) == 0 {
			return nil, KindNoop, nil
		}
		return nil, KindCreated, firing
	}

	st := cur.Clone()
	fps := st.Fingerprints
	if fps == nil {
		fps = map[string]*Fingerprint{}
		st.Fingerprints = fps
	}

	if st.Status == "resolved" {
		var fresh []Alert
		for _, a := range alerts {
			if a.Status == "firing" && !staleFiring(fps[a.Fingerprint], a) {
				fresh = append(fresh, a)
			}
		}
		if len(fresh) == 0 {
			return nil, KindNoop, nil // 해소 재전송, 늦은 firing, 해소 상태의 resolved
		}
		if now.Sub(st.ResolvedAt.Time) <= cooldown {
			for _, a := range fresh {
				fps[a.Fingerprint] = firingFP(a)
			}
			st.Status, st.ResolvedAt, st.LastSeen = "open", Timestamp{}, TS(now)
			st.ReopenCount++
			st.AddNotice(Notice{ID: fmt.Sprintf("reopen-%d", st.ReopenCount), Kind: "reopened"})
			return st, KindReopened, nil
		}
		return nil, KindCreated, fresh // 쿨다운이 지났다: 새 사건
	}

	// open
	sawFiring, changed := false, false
	for _, a := range alerts {
		fp := fps[a.Fingerprint]
		if a.Status == "firing" {
			if staleFiring(fp, a) {
				continue
			}
			sawFiring = true
			switch {
			case fp == nil || fp.Status != "firing":
				fps[a.Fingerprint] = firingFP(a)
				changed = true
			case a.StartsAt.After(fp.StartsAt.Time):
				fp.StartsAt = TS(a.StartsAt) // 해소를 못 본 채 새 발생이 왔다: 최신 발생 기준으로 비교한다
				changed = true
			}
			continue
		}
		// resolved
		if fp == nil || fp.Status != "firing" || staleResolved(fp, a) {
			continue
		}
		ends := a.EndsAt
		if ends.IsZero() {
			ends = now
		}
		fp.Status, fp.EndsAt = "resolved", TS(ends)
		changed = true
	}
	if len(fps) > 0 && allResolved(fps) {
		st.Status, st.ResolvedAt, st.LastSeen = "resolved", TS(now), TS(now)
		st.AddNotice(Notice{ID: fmt.Sprintf("resolved-%d", st.ReopenCount), Kind: "resolved"})
		return st, KindResolved, nil
	}
	if sawFiring {
		st.LastSeen = TS(now)
		return st, KindUpdated, nil
	}
	if changed {
		return st, KindUpdated, nil
	}
	return nil, KindNoop, nil
}

func allResolved(fps map[string]*Fingerprint) bool {
	for _, f := range fps {
		if f.Status != "resolved" {
			return false
		}
	}
	return true
}

// NewState 는 새 사건 상태다.
func NewState(k Key, id string, firing []Alert, now time.Time) *State {
	first := firing[0].Labels
	st := &State{
		Schema: 1, IncidentID: id, Key: k, KeyPath: k.Path(), Status: "open",
		Alertname: first["alertname"], Severity: first["severity"], Labels: first,
		OpenedAt: TS(now), LastSeen: TS(now), Fingerprints: map[string]*Fingerprint{},
		Prefix: fmt.Sprintf("incidents/%04d/%02d/%s/", now.UTC().Year(), int(now.UTC().Month()), id),
		Steps:  map[string]string{}, Attempts: map[string]int{}, Notices: map[string]string{}, PendingNotices: []Notice{},
	}
	for _, a := range firing {
		st.Fingerprints[a.Fingerprint] = firingFP(a)
	}
	for _, s := range Steps {
		st.Steps[s] = StepPending
	}
	return st
}
