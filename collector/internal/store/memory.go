package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Memory 는 S3 와 같은 조건부 쓰기 의미를 가진 메모리 저장소다(테스트용).
type Memory struct {
	mu   sync.Mutex
	objs map[string]Object
	seq  int

	// Hook 은 각 작업 시작 전에 불린다(op = "get" | "put" | "list"). 오류를 돌려주면 그 오류로 실패한다.
	// 테스트에서 장애 주입·경합 강제(여러 goroutine 이 같은 값을 읽게 기다리기)에 쓴다. 잠금 밖에서 불린다.
	Hook func(op, key string) error
}

// NewMemory 는 빈 메모리 저장소를 만든다.
func NewMemory() *Memory { return &Memory{objs: map[string]Object{}} }

func (m *Memory) hook(op, key string) error {
	if m.Hook != nil {
		return m.Hook(op, key)
	}
	return nil
}

func (m *Memory) Get(ctx context.Context, key string) (*Object, error) {
	if err := m.hook("get", key); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, unavailable("get", key, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.objs[key]
	if !ok {
		return nil, nil
	}
	return &Object{Data: append([]byte(nil), o.Data...), ETag: o.ETag}, nil
}

func (m *Memory) Put(ctx context.Context, key string, data []byte, c Cond) (string, error) {
	if err := m.hook("put", key); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", unavailable("put", key, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, exists := m.objs[key]
	if c.IfNoneMatch && exists {
		return "", ErrPrecondition
	}
	if c.IfMatch != "" && (!exists || cur.ETag != c.IfMatch) {
		return "", ErrPrecondition
	}
	m.seq++
	etag := fmt.Sprintf(`"e%d"`, m.seq)
	m.objs[key] = Object{Data: append([]byte(nil), data...), ETag: etag}
	return etag, nil
}

func (m *Memory) List(ctx context.Context, prefix string) ([]string, error) {
	if err := m.hook("list", prefix); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for k := range m.objs {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Keys 는 저장된 모든 키(테스트 확인용)다.
func (m *Memory) Keys() []string {
	out, _ := m.List(context.Background(), "")
	return out
}
