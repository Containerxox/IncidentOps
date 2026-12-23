# Kiro 복구 Runbook: image-pull

## 복구 분기
| 근본 원인 유형 | 조치 | 적용 조건 | 보류 조건 | 복구 확인 |
|---|---|---|---|---|
| `config_regression` | `config_pr` | 대상이 frontend 또는 inference-worker 이미지다. 직전 정상 태그가 증거나 조사 결과에 있다 | 공유 이미지(backend·relay·backend-migrate), 직전 태그가 증거에 없다 | 새 Pod 가 Ready, ImagePullBackOff·ErrImagePull 이 사라짐 |
| `registry_or_permission` | `none` | — | 항상 보고만. ECR 권한·저장소·이미지 푸시 확인을 운영자 작업으로 적는다 | — |
| `unclassified` | `none` | — | 항상 보고만 | — |
