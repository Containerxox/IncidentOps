package secret

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"
)

// fakeSM 은 Secrets Manager 흉내다. fail 이 참이면 실패, gate 가 있으면 닫힐 때까지 기다린다.
type fakeSM struct {
	mu    sync.Mutex
	value string
	fail  error
	gate  chan struct{}
	calls atomic.Int32
	names []string
}

func (f *fakeSM) GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.calls.Add(1)
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.names = append(f.names, *in.SecretId)
	if f.fail != nil {
		return nil, f.fail
	}
	v := f.value
	return &secretsmanager.GetSecretValueOutput{SecretString: &v}, nil
}

func (f *fakeSM) set(value string, fail error) {
	f.mu.Lock()
	f.value, f.fail = value, fail
	f.mu.Unlock()
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

const webhookJSON = `{"url":"https://hooks.example/abc","secret":"whsec-VALUE-123"}`

var denied = &smithy.GenericAPIError{Code: "AccessDeniedException",
	Message: "User arn:aws:sts::111122223333:assumed-role/x is not authorized on secret incidentops/dev/ops-agent-webhook value=whsec-VALUE-123"}

func newCached(f *fakeSM, c *clock) *Cached {
	return &Cached{Client: f, Name: "incidentops/dev/ops-agent-webhook", Now: c.now}
}

func TestCacheWithinTTL(t *testing.T) {
	f, c := &fakeSM{value: webhookJSON}, &clock{t: time.Unix(0, 0)}
	s := newCached(f, c)
	for range 3 {
		u, err := s.Field("url").Get(context.Background())
		if err != nil || u != "https://hooks.example/abc" {
			t.Fatal(u, err)
		}
		if v, err := s.Field("secret").Get(context.Background()); err != nil || v != "whsec-VALUE-123" {
			t.Fatal(v, err)
		}
		c.advance(time.Minute)
	}
	if f.calls.Load() != 1 || f.names[0] != "incidentops/dev/ops-agent-webhook" {
		t.Fatalf("5분 안에는 한 번만 조회한다: %d %v", f.calls.Load(), f.names)
	}
}

func TestExpiredValueIsNotUsedWhenRefreshFails(t *testing.T) {
	f, c := &fakeSM{value: webhookJSON}, &clock{t: time.Unix(0, 0)}
	s := newCached(f, c)
	if _, err := s.Field("secret").Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.advance(DefaultTTL) // 정확히 5분: 만료
	f.set("", denied)
	v, err := s.Field("secret").Get(context.Background())
	if !errors.Is(err, ErrUnavailable) || v != "" {
		t.Fatalf("만료 뒤 조회 실패면 이전 값을 쓰지 않는다: %q %v", v, err)
	}
	// 계속 실패하는 동안 매번 다시 조회한다(실패는 캐시하지 않는다)
	if _, err := s.Field("secret").Get(context.Background()); err == nil || f.calls.Load() != 3 {
		t.Fatal(err, f.calls.Load())
	}
	// 복구: 새 값(교체된 비밀)을 쓴다
	f.set(`{"url":"https://hooks.example/new","secret":"whsec-NEW"}`, nil)
	if v, err := s.Field("secret").Get(context.Background()); err != nil || v != "whsec-NEW" {
		t.Fatal(v, err)
	}
}

func TestRotatedValueSeenAfterTTL(t *testing.T) {
	f, c := &fakeSM{value: webhookJSON}, &clock{t: time.Unix(0, 0)}
	s := newCached(f, c)
	_, _ = s.Field("secret").Get(context.Background())
	f.set(`{"url":"u2","secret":"s2"}`, nil)
	c.advance(DefaultTTL - time.Second)
	if v, _ := s.Field("secret").Get(context.Background()); v != "whsec-VALUE-123" {
		t.Fatal("TTL 안에서는 캐시 값", v)
	}
	c.advance(2 * time.Second)
	if v, _ := s.Field("secret").Get(context.Background()); v != "s2" {
		t.Fatal("TTL 뒤에는 새 값", v)
	}
}

func TestConcurrentGetsCallOnce(t *testing.T) {
	f, c := &fakeSM{value: webhookJSON, gate: make(chan struct{})}, &clock{t: time.Unix(0, 0)}
	s := newCached(f, c)
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := "url"
			if i%2 == 0 {
				key = "secret"
			}
			if v, err := s.Field(key).Get(context.Background()); err != nil || v == "" {
				bad.Add(1)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(f.gate)
	wg.Wait()
	if f.calls.Load() != 1 || bad.Load() != 0 {
		t.Fatalf("동시 조회는 한 번: calls=%d bad=%d", f.calls.Load(), bad.Load())
	}
}

func TestWaiterHonorsContext(t *testing.T) {
	f, c := &fakeSM{value: webhookJSON, gate: make(chan struct{})}, &clock{t: time.Unix(0, 0)}
	s := newCached(f, c)
	go func() { _, _ = s.Field("url").Get(context.Background()) }() // 조회 중(잠금 보유)
	time.Sleep(20 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := s.Field("url").Get(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("기다리는 쪽도 ctx 로 끝낼 수 있다", err)
	}
	close(f.gate)
}

func TestFetchTimeout(t *testing.T) {
	f, c := &fakeSM{value: webhookJSON, gate: make(chan struct{})}, &clock{t: time.Unix(0, 0)}
	s := newCached(f, c)
	s.Timeout = 30 * time.Millisecond
	_, err := s.Field("url").Get(context.Background())
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "timeout") {
		t.Fatal(err)
	}
	close(f.gate)
}

func TestErrorsDoNotLeakValueOrMessage(t *testing.T) {
	f, c := &fakeSM{fail: denied}, &clock{t: time.Unix(0, 0)}
	s := newCached(f, c)
	_, err := s.Field("secret").Get(context.Background())
	if err == nil {
		t.Fatal("실패해야 한다")
	}
	msg := err.Error()
	for _, bad := range []string{"whsec-VALUE-123", "111122223333", "arn:", "not authorized"} {
		if strings.Contains(msg, bad) {
			t.Fatalf("오류에 %q 가 들어 있다: %s", bad, msg)
		}
	}
	if !strings.Contains(msg, "AccessDeniedException") {
		t.Fatal("오류 종류는 남긴다", msg)
	}
	// 형식 오류도 값을 담지 않는다
	f.set(`{"url":"https://hooks.example/abc","secret":`, nil)
	_, err = s.Field("secret").Get(context.Background())
	if err == nil || strings.Contains(err.Error(), "hooks.example") {
		t.Fatal(err)
	}
}

func TestFieldFormats(t *testing.T) {
	cases := []struct {
		name, raw, key string
		token          bool
		want           string
		ok             bool
	}{
		{"JSON 필드", webhookJSON, "url", false, "https://hooks.example/abc", true},
		{"필드 없음", `{"url":"x"}`, "secret", false, "", false},
		{"빈 필드", `{"url":"x","secret":"  "}`, "secret", false, "", false},
		{"숫자 필드", `{"secret":5}`, "secret", false, "", false},
		{"JSON 아님(Field)", "plain", "secret", false, "", false},
		{"빈 비밀", "   ", "secret", false, "", false},
		{"토큰 문자열", "xoxb-plain", "token", true, "xoxb-plain", true},
		{"토큰 JSON", `{"token":"xoxb-json"}`, "token", true, "xoxb-json", true},
		{"토큰 JSON 필드 없음", `{"bot":"x"}`, "token", true, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newCached(&fakeSM{value: tc.raw}, &clock{t: time.Unix(0, 0)})
			src := s.Field(tc.key)
			if tc.token {
				src = s.TokenField(tc.key)
			}
			v, err := src.Get(context.Background())
			if tc.ok != (err == nil) || v != tc.want {
				t.Fatalf("%q %v", v, err)
			}
			if err != nil && !errors.Is(err, ErrUnavailable) {
				t.Fatal("실패는 ErrUnavailable", err)
			}
		})
	}
}

func TestMissingConfig(t *testing.T) {
	if _, err := (&Cached{}).Field("x").Get(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := Static("").Get(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

// 빈 값은 캐시하지 않는다: 값을 채운 뒤에는 5분을 기다리지 않고 바로 새 값을 읽는다(음성 대조 G13 에서 찾은 빈틈).
func TestEmptyValueIsNotCached(t *testing.T) {
	f, c := &fakeSM{value: "  "}, &clock{t: time.Unix(0, 0)}
	s := newCached(f, c)
	for _, src := range []Source{s.Field("url"), s.TokenField("token")} {
		if v, err := src.Get(context.Background()); !errors.Is(err, ErrUnavailable) || v != "" {
			t.Fatalf("빈 비밀은 실패: %q %v", v, err)
		}
	}
	f.set(webhookJSON, nil)
	if v, err := s.Field("url").Get(context.Background()); err != nil || v != "https://hooks.example/abc" || f.calls.Load() != 3 {
		t.Fatal(v, err, f.calls.Load())
	}
}
