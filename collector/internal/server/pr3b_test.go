package server_test

import (
	"bufio"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Containerxox/IncidentOps/collector/internal/config"
	"github.com/Containerxox/IncidentOps/collector/internal/incident"
	tk "github.com/Containerxox/IncidentOps/collector/internal/testkit"
)

// 연결 시험용 가짜 알림(environment 가 다르다)은 인증을 통과해도 상태·조사·Slack 을 만들지 않는다.
// 대조군: 같은 알림의 environment 만 dev 로 바꾸면 사건과 조사가 생긴다(시험이 실제로 구분하는지 확인).
func TestDeliveryProbeCreatesNothing(t *testing.T) {
	for _, env := range []string{"delivery-test", "dev"} {
		e := tk.NewEnv(t)
		h := handler(e)
		for _, st := range []string{"firing", "firing", "resolved"} {
			a := tk.Alert("not-ready", "io-live-web", tk.Label("environment", env), tk.Status(st))
			code, out := call(h, body(a), "Bearer "+token)
			if code != 200 {
				t.Fatal(env, st, code)
			}
			if env == "delivery-test" && (out["skipped"] != float64(1) || len(out["events"].([]any)) != 0) {
				t.Fatal(out)
			}
		}
		e.Tick()
		keys, calls, posts := len(e.Store.Keys()), len(e.Transport.Calls()), len(e.Slack.Posts())
		if env == "delivery-test" && (keys != 0 || calls != 0 || posts != 0 || e.Evidence.Count() != 0) {
			t.Fatalf("가짜 알림이 흔적을 남겼다: 객체 %d 조사 %d Slack %d", keys, calls, posts)
		}
		if env == "dev" && calls != 1 {
			t.Fatalf("대조군은 조사 1회여야 한다: %d", calls)
		}
	}
}

// 실제 Alertmanager 가 보낸 본문(IO_CAPTURED 파일, 한 줄에 하나)으로 같은 것을 확인한다.
func TestCapturedAlertmanagerBodies(t *testing.T) {
	p := os.Getenv("IO_CAPTURED")
	if p == "" {
		t.Skip("IO_CAPTURED 없음")
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	probe, real := tk.NewEnv(t), tk.NewEnv(t)
	np, nr := 0, 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		e := real
		if strings.Contains(sc.Text(), `"delivery-test"`) {
			e = probe
			np++
		} else {
			nr++
		}
		if code, _ := call(handler(e), sc.Bytes(), "Bearer "+token); code != 200 {
			t.Fatal(code)
		}
	}
	if np < 2 || nr < 2 {
		t.Fatalf("firing·resolved 가 모두 있어야 한다: 가짜 %d 대조 %d", np, nr)
	}
	if len(probe.Store.Keys()) != 0 || len(probe.Transport.Calls()) != 0 {
		t.Fatal("가짜 알림이 상태 또는 조사를 만들었다", probe.Store.Keys())
	}
	if n := len(real.Transport.Calls()); n != 1 {
		t.Fatalf("대조군 조사 %d", n)
	}
	if s := real.State("not-ready", "io-live-web"); s == nil || s.Status != "resolved" {
		t.Fatal("대조군 사건이 resolved 가 아니다")
	}
}

// 배포 값 IO_COOLDOWN=12h: 12시간 안 재발은 조사 1회, 그 뒤 재발과 다른 장애 유형은 새 조사다(전체 상한이 아니다).
func TestTemporaryCooldown12h(t *testing.T) {
	s, err := config.FromEnv(func(k string) string { return map[string]string{"IO_COOLDOWN": "12h"}[k] })
	if err != nil || s.Cooldown != 12*time.Hour {
		t.Fatal(s.Cooldown, err)
	}
	e := tk.NewEnv(t)
	e.Mgr.Cooldown = s.Cooldown
	h := handler(e)
	send := func(fc, status string) {
		now := incident.ISO(e.Clock.Now())
		a := tk.Alert(fc, "io-live-web", tk.Status(status), tk.Starts(now))
		if status == "resolved" {
			a.EndsAt = now
		}
		if code, _ := call(h, body(a), "Bearer "+token); code != 200 {
			t.Fatal(code)
		}
		e.Clock.Advance(time.Minute)
	}
	want := func(n int, why string) {
		t.Helper()
		if got := len(e.Transport.Calls()); got != n {
			t.Fatalf("%s: 조사 %d, 기대 %d", why, got, n)
		}
	}
	send("not-ready", "firing")
	send("not-ready", "resolved")
	want(1, "첫 장애")
	e.Clock.Advance(11 * time.Hour)
	send("not-ready", "firing")
	send("not-ready", "resolved")
	want(1, "12시간 안 재발")
	e.Clock.Advance(13 * time.Hour)
	send("not-ready", "firing")
	want(2, "12시간 뒤 재발")
	send("crash", "firing")
	want(3, "다른 장애 유형")
}
