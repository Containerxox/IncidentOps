// Package store 는 사건 상태와 증거를 담는 객체 저장소(S3)를 다룬다.
//
// 동시성 제어는 S3 조건부 쓰기로 한다.
//   - 생성: If-None-Match: *  -> 이미 있으면 412(ErrPrecondition)
//   - 갱신: If-Match: <ETag>  -> 그사이 바뀌었으면 412(ErrPrecondition)
//
// "없음"은 404 일 때만이다. 403(권한 오류)을 없음으로 보면 같은 장애로 사건이 계속 새로 생기므로 오류로 돌려준다.
package store

import (
	"context"
	"errors"
	"fmt"
)

// ErrPrecondition 은 조건부 쓰기 실패(412, 409 ConditionalRequestConflict)다. 호출자는 다시 읽고 재시도한다.
var ErrPrecondition = errors.New("store: precondition failed")

// ErrUnavailable 은 저장소 오류(권한, 네트워크, 5xx 등)다. 수신 API 는 503 으로 바꿔 Alertmanager 재전송을 받는다.
var ErrUnavailable = errors.New("store: unavailable")

// Object 는 읽은 객체와 ETag 다.
type Object struct {
	Data []byte
	ETag string
}

// Cond 는 쓰기 조건이다. 둘 다 비면 무조건 쓴다(증거 파일).
type Cond struct {
	IfNoneMatch bool   // 없을 때만 생성
	IfMatch     string // 이 ETag 일 때만 갱신
}

// Store 는 Collector 가 쓰는 최소 기능이다(Delete 없음: 권한에도 없다).
type Store interface {
	// Get 은 키가 없으면 (nil, nil) 을 돌려준다.
	Get(ctx context.Context, key string) (*Object, error)
	Put(ctx context.Context, key string, data []byte, c Cond) (etag string, err error)
	List(ctx context.Context, prefix string) ([]string, error)
}

func unavailable(op, key string, err error) error {
	return fmt.Errorf("%w: %s %s: %v", ErrUnavailable, op, key, err)
}
