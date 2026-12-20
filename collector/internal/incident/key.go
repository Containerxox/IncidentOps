// Package incident 는 Alertmanager 알림을 사건(INC) 상태로 바꾼다.
//
// 사건 키 하나(environment/cluster/namespace/workload/fault_class)에 S3 상태 객체 하나를 두고,
// 조건부 쓰기로 동시에 여러 요청이 와도 사건이 하나만 생기게 한다. 같은 알림을 여러 번 받아도 결과가 같다(멱등).
package incident

import (
	"fmt"
	"regexp"
	"strings"
)

// 쿠버네티스 이름·노드 이름(점 포함)에 맞춘 허용 문자. S3 키 경로에 그대로 쓰므로 '/', '..' 등은 거부한다.
var segment = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`)

// FaultClasses 는 L1 규칙의 장애 종류와 서비스 신호다. 목록 밖의 값은 받지 않는다(감지 범위를 넓히지 않는다).
var FaultClasses = map[string]bool{
	"image-pull": true, "oom": true, "crash": true, "not-ready": true, "rollout-stalled": true, "http-probe": true,
	"node-not-ready": true, "node-pressure": true, "keda-max": true, "keda-error": true, "karpenter-limit": true, "signal": true,
}

// IsNodeClass 는 노드 장애 종류인가(workload 가 노드 이름).
func IsNodeClass(fc string) bool { return fc == "node-not-ready" || fc == "node-pressure" }

// IsKedaClass 는 KEDA 장애 종류인가.
func IsKedaClass(fc string) bool { return fc == "keda-max" || fc == "keda-error" }

// Key 는 사건 키다. JSON 필드 이름은 L4 Lambda(Python)와 공유하는 상태 형식이다.
type Key struct {
	Environment string `json:"environment"`
	Cluster     string `json:"cluster"`
	Namespace   string `json:"namespace"`
	Workload    string `json:"workload"`
	FaultClass  string `json:"fault_class"`
}

// Path 는 "dev/pg-dev/parking-guardian/inference-worker/oom" 형식이다.
func (k Key) Path() string {
	return strings.Join([]string{k.Environment, k.Cluster, k.Namespace, k.Workload, k.FaultClass}, "/")
}

// StateKey 는 열린 사건 표지 객체의 S3 키다.
func (k Key) StateKey() string { return "state/open/" + k.Path() + ".json" }

// RejectedError 는 이 Collector 가 처리하지 않는 알림이다(건너뛰고 200 을 준다).
type RejectedError struct{ Reason string }

func (e *RejectedError) Error() string { return "rejected: " + e.Reason }

// KeyFromLabels 는 알림 라벨로 사건 키를 만든다. environment·cluster 라벨이 없으면 설정값을 쓰고, 다르면 거부한다.
func KeyFromLabels(labels map[string]string, env, cluster string) (Key, error) {
	if labels["incidentops"] != "true" {
		return Key{}, &RejectedError{"incidentops 라벨이 true 가 아니다"}
	}
	e, c := labels["environment"], labels["cluster"]
	if e == "" {
		e = env
	}
	if c == "" {
		c = cluster
	}
	if e != env || c != cluster {
		return Key{}, &RejectedError{fmt.Sprintf("다른 환경의 알림이다: %s/%s", e, c)}
	}
	fc := labels["fault_class"]
	if !FaultClasses[fc] {
		return Key{}, &RejectedError{fmt.Sprintf("알 수 없는 fault_class: %q", fc)}
	}
	k := Key{e, c, labels["namespace"], labels["workload"], fc}
	for _, p := range []string{k.Environment, k.Cluster, k.Namespace, k.Workload, k.FaultClass} {
		if !segment.MatchString(p) || strings.Contains(p, "..") {
			return Key{}, &RejectedError{fmt.Sprintf("사건 키에 쓸 수 없는 값: %q", p)}
		}
	}
	return k, nil
}
