---
name: incidentops-report-ko
description: Korean format for the Slack incident summary card and thread replies of Parking Guardian IncidentOps investigations. Use for every IncidentOps investigation when the Incident UI agent writes the Slack card or a reply. Keeps the report short and in Korean, with a fixed list of items taken only from the investigation result. Do not use to investigate, to choose a root cause, or to propose or run any recovery action.
---

# Slack 사건 보고 형식

## 1. 원칙
- 한국어로 쓴다. 리소스·지표·파일 이름은 원문 그대로 쓴다.
- 조사 결과에 있는 내용만 쓴다. 새 원인·조치·값·링크를 만들지 않는다.
- 운영자가 30초 안에 읽을 수 있게 쓴다. 항목마다 한두 줄이다.
- 확정이 아닌 내용에는 "추정" 또는 "확인 못 함"을 붙인다.
- 직접 원인(증상을 바로 일으킨 것)과 근본 원인(그것이 생긴 이유)을 나눠 쓴다. 직접 원인만 확인했으면 근본 원인은 "추정" 또는 "확인 못 함"이다.
- 사실은 "확인", 추론은 "추정", 근거가 없으면 "확인 못 함"으로 구분한다.
- 조사 결과의 확실성을 높여 쓰지 않는다. 조사 요약이 "추정"·"확인 못 함"이라고 한 것을 카드나 답글에서 확정처럼 쓰지 않는다.
- 빈칸을 채우려고 쓰지 않는다. 간결함과 정확성이 우선이다.

## 2. 요약 카드
카드에는 세 가지만 짧게 쓴다: 사건 ID와 심각도, 장애 대상과 증상, 직접 원인과 근본 원인(확정·추정·미분류). 확인하지 못한 근본 원인은 "확인 못 함"이라고 쓴다.

## 3. 원인 확인 또는 종료 답글
아래 순서를 따른다. 9칸을 채우는 것보다 핵심을 간결하고 정확하게 전달하는 것이 우선이다. 내용이 없는 항목은 합치거나 생략하되 1·3·6·7번은 생략하지 않는다.
| 번호 | 항목 | 내용 |
|---|---|---|
| 1 | 사건 ID·심각도 | 이 사건의 ID 하나 |
| 2 | 대상·증상 | workload와 지금 상태 |
| 3 | 근본 원인 | 직접 원인과 근본 원인을 나눠 쓰고 확정·추정·미분류를 표시. 확인하지 못했으면 "근본 원인 확인 못 함" |
| 4 | 핵심 근거 | 가장 중요한 근거 3개 이내 |
| 5 | 최근 배포 연관성 | 있음·없음·확인 못 함과 근거 한 줄 |
| 6 | 권장 복구 | [승인 후 자동 검토]·[운영자 직접]·[개발팀 요청] 표시 |
| 7 | 자동 복구 가능 여부 | "승인 검토 가능" 또는 "수동"과 보류 사유 |
| 8 | 복구 확인 기준 | 어떤 값이 어떻게 되면 복구인지 |
| 9 | 상세 결과 | 카드의 조사 보기 버튼을 안내한다. 주소를 직접 만들지 않는다 |

## 4. 넣지 않는 것
- `IO-RECOMMEND` 줄, `IO-CONFIG` 줄, 셸·kubectl 명령, 비밀값, 다른 사건의 ID.
- 승인하라는 요청이나 승인 문구. 승인 요청은 IncidentOps가 별도 메시지로 올린다.
- 증거 원문 로그의 긴 인용.
