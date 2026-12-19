# kiro (Kiro Crew)

- 단계: 6. **아직 설정이 없다.**
- 실행 환경: 서울 리전 EC2, non-root 사용자, systemd 서비스, Slack Socket Mode. 시험할 때만 켠다.
- 역할:
  - 한국어 보고서를 작성한다.
  - Config Dev overlay 수정 PR을 만든다(Kiro GitHub App).
  - 조치안을 Slack에 올리고, 승인되면 승인 실행 Lambda를 호출한다.
  - 복구 후 정상화를 검증한다.
- 권한: EKS view, 증거 S3 읽기, CloudWatch 읽기, 승인 실행 Lambda Invoke만. `sts:AssumeRole`, kubectl 쓰기, main push, 상태 검사 설정 권한은 없다.
- 둘 파일(예정): systemd 유닛, Crew 설정, 권한 YAML(deny 규칙), 설치 스크립트, 보고서 형식
- 주의:
  - `dangerously_skip_permissions`는 쓰지 않는다.
  - Kiro 설정이 뚫려도 실행 권한이 없도록 IAM으로 막는다([docs/DECISIONS.md](../docs/DECISIONS.md) D3).
