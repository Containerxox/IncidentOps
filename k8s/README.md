# k8s

Argo CD Application `incidentops`(Config 저장소에 추가, 연동 변경 I4)가 이 경로를 배포한다. **아직 매니페스트가 없다.**

| 구성 | 단계 | 내용 |
|---|---|---|
| PrometheusRule(장애 규칙) | 2 | 사건 키 라벨(`workload`, `fault_class`), 원인 우선순위 `unless`, promtool 테스트 |
| Blackbox Exporter 값과 Probe | 2 | `http://frontend.parking-guardian.svc:8080/`, 30초 간격, `http_2xx` |
| Evidence Collector | 5 | Deployment, ClusterIP Service, ServiceAccount, RBAC(읽기 전용, secrets 제외), ExternalSecret |
| 승인 실행 Lambda용 RBAC | 8 | `parking-guardian` 네임스페이스의 `pods get/list/delete`만 |
