# k8s

Argo CD Application `incidentops`(Config 저장소에 추가, 연동 변경 I4)가 이 경로를 배포한다.

| 구성 | 단계 | 상태 | 내용 |
|---|---|---|---|
| `rules/incidentops-rules.yaml`(PrometheusRule) | L1·2 | **작성 완료(L1), 배포 전** | 장애 유형 11개. 사건 키 라벨, 원인 우선순위. 설명은 규칙 파일 주석 참고 |
| `rules/tests/` | L1 | 작성 완료 | promtool 시험 18개, CR 변환기 |
| Blackbox Exporter 값과 Probe | 2 | 미작성 | `http://frontend.parking-guardian.svc:8080/`, 30초 간격, `http_2xx`, `jobName: incidentops-frontend` |
| Evidence Collector | 5 | 미작성 | Deployment, ClusterIP Service, ServiceAccount, RBAC(읽기 전용, secrets 제외), ExternalSecret |
| 승인 실행 Lambda용 RBAC | 8 | 미작성 | `parking-guardian` 네임스페이스의 `pods get/list/delete`만 |

## 규칙 시험 실행
운영 Prometheus와 같은 v3.15.1 promtool을 Docker로 실행한다(Git Bash, 저장소 루트).
```bash
python k8s/rules/tests/build_rules.py      # PrometheusRule CR → promtool용 규칙 파일(build/, Git 제외)
W="$(cygpath -w "$PWD/k8s/rules")"
MSYS_NO_PATHCONV=1 docker run --rm --entrypoint /bin/promtool -v "$W":/w:ro quay.io/prometheus/prometheus:v3.15.1 check rules /w/tests/build/incidentops-rules.yaml
MSYS_NO_PATHCONV=1 docker run --rm --entrypoint /bin/promtool -v "$W":/w:ro -w /w/tests quay.io/prometheus/prometheus:v3.15.1 test rules incidentops-rules.test.yaml
```
