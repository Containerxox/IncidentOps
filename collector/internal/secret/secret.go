// Package secret 는 Collector 가 Secrets Manager 에서 직접 읽는 비밀이다(D45: Ops Agent 웹훅, Slack 봇 토큰).
// Pod Identity 역할의 secretsmanager:GetSecretValue 로 읽는다. 환경변수에는 비밀 이름만 있다.
//
// 규칙
//   - 읽은 값은 메모리에만 TTL(기본 5분) 동안 둔다. 파일·로그·S3 상태에 쓰지 않는다.
//   - TTL 이 지나면 이전 값을 버리고 다시 읽는다. 다시 읽기에 실패하면 만료된 값을 쓰지 않고 오류를 돌려준다
//     (비밀이 교체·폐기됐을 수 있다). 호출자는 외부 요청을 보내지 않고 나중에 다시 시도한다.
//   - 동시에 여러 작업자가 읽어도 Secrets Manager 호출은 한 번이다(나머지는 끝날 때까지 기다리고 같은 결과를 쓴다).
//   - 오류 문자열에는 비밀 값·내용을 넣지 않는다(오류 종류만).
package secret

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"
)

// ErrUnavailable 은 비밀을 지금 쓸 수 없다는 뜻이다(조회 실패, 빈 값, 형식 오류).
var ErrUnavailable = errors.New("secret unavailable")

// Source 는 비밀 값 하나다.
type Source interface {
	Get(ctx context.Context) (string, error)
}

// API 는 Secrets Manager 클라이언트 중 쓰는 부분이다(테스트에서 가짜로 바꾼다).
type API interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// DefaultTTL 은 캐시 유지 시간이다(2026-12-20 승인).
const DefaultTTL = 5 * time.Minute

// Cached 는 Secrets Manager 비밀 하나(SecretString 전체)를 캐시한다. 필드는 Field·TokenField 로 꺼낸다.
type Cached struct {
	Client  API
	Name    string        // 비밀 이름(값이 아니다)
	TTL     time.Duration // 0 이면 DefaultTTL
	Timeout time.Duration // 조회 한 번의 제한 시간. 0 이면 3초
	Now     func() time.Time

	once    sync.Once
	sem     chan struct{} // 조회를 하나로 줄이는 잠금(ctx 로 기다림을 끊을 수 있다)
	mu      sync.Mutex
	val     string
	fetched time.Time
	ok      bool
}

func (c *Cached) init() { c.once.Do(func() { c.sem = make(chan struct{}, 1) }) }

func (c *Cached) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Cached) ttl() time.Duration {
	if c.TTL > 0 {
		return c.TTL
	}
	return DefaultTTL
}

// fresh 는 만료되지 않은 캐시 값이다.
func (c *Cached) fresh() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok && c.now().Sub(c.fetched) < c.ttl() {
		return c.val, true
	}
	// 만료: 이전 값을 버린다(조회에 실패해도 다시 쓰지 않는다)
	c.ok, c.val = false, ""
	return "", false
}

// raw 는 SecretString 전체다.
func (c *Cached) raw(ctx context.Context) (string, error) {
	if v, ok := c.fresh(); ok {
		return v, nil
	}
	c.init()
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return "", fmt.Errorf("%w: %s", ErrUnavailable, "canceled")
	}
	defer func() { <-c.sem }()
	// 기다리는 동안 다른 작업자가 읽었으면 그 값을 쓴다
	if v, ok := c.fresh(); ok {
		return v, nil
	}
	if c.Client == nil || c.Name == "" {
		return "", fmt.Errorf("%w: 설정 없음", ErrUnavailable)
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	name := c.Name
	out, err := c.Client.GetSecretValue(cctx, &secretsmanager.GetSecretValueInput{SecretId: &name})
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrUnavailable, errKind(err))
	}
	if out == nil || out.SecretString == nil || strings.TrimSpace(*out.SecretString) == "" {
		return "", fmt.Errorf("%w: 빈 값", ErrUnavailable)
	}
	c.mu.Lock()
	c.val, c.fetched, c.ok = *out.SecretString, c.now(), true
	c.mu.Unlock()
	return *out.SecretString, nil
}

// errKind 는 오류 종류만 돌려준다(메시지에 ARN 등이 섞이지 않게).
func errKind(err error) string {
	var ae smithy.APIError
	switch {
	case errors.As(err, &ae):
		return ae.ErrorCode()
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return "request failed"
}

// Field 는 JSON 객체 비밀의 문자열 필드다(예: Ops Agent 웹훅 {"url","secret"}). 없거나 비면 오류.
func (c *Cached) Field(key string) Source { return field{c: c, key: key} }

// TokenField 는 문자열 그대로이거나 JSON 객체의 key 필드다(Slack 봇 토큰: L4·L5 와 같은 형식).
func (c *Cached) TokenField(key string) Source { return field{c: c, key: key, plainOK: true} }

type field struct {
	c       *Cached
	key     string
	plainOK bool
}

func (f field) Get(ctx context.Context) (string, error) {
	raw, err := f.c.raw(ctx)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "{") {
		if f.plainOK {
			return s, nil
		}
		return "", fmt.Errorf("%w: JSON 객체가 아니다", ErrUnavailable)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return "", fmt.Errorf("%w: JSON 형식 오류", ErrUnavailable)
	}
	v, ok := m[f.key].(string)
	if !ok || strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("%w: 필드 %q 없음", ErrUnavailable, f.key)
	}
	return strings.TrimSpace(v), nil
}

// Static 은 고정 값이다(시험·로컬 실행용). 빈 값이면 오류.
type Static string

func (s Static) Get(context.Context) (string, error) {
	if strings.TrimSpace(string(s)) == "" {
		return "", fmt.Errorf("%w: 빈 값", ErrUnavailable)
	}
	return string(s), nil
}
