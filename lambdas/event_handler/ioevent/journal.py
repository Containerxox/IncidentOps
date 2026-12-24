"""Ops Agent 조사 요약 조회(ListJournalRecords).

[확인: EventBridge 연동 문서·API 문서]
- 요약 본문은 이벤트에 없다. agentSpaceId·executionId 로 기록 목록을 받아 recordId == summary_record_id 인 기록의 content 를 읽는다.
- 기록 하나만 조회하는 API 는 없다. 결과는 페이지(최대 100건)로 나뉘므로 모든 페이지를 본다.
- IAM 액션: aidevops:ListJournalRecords. 읽기 전용이라 SDK 기본 재시도를 그대로 쓴다(다시 읽어도 부작용이 없다).
"""

from __future__ import annotations

import json
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

RECORD_TYPE = "investigation_summary_md"
MAX_PAGES = 50  # [가정] 한 실행의 기록이 이보다 많으면 찾지 못한 것으로 본다(Lambda 시간 보호)


class SummaryUnavailable(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


REPORT_TYPES = ("investigation_summary", "finding", "mitigation_summary")
REPORT_PAGES = 5  # 종류별. 보고서 표시용이라 다 읽지 못해도 된다


def fetch_report_records(client: Any, agent_space_id: str, execution_id: str | None) -> dict[str, Any]:
    """보고서 대체 표시에 쓰는 구조화 기록. 어떤 실패도 빈 값이다(승인 절차에 영향이 없다)."""
    out: dict[str, Any] = {}
    if not execution_id:
        return out
    for kind in REPORT_TYPES:
        try:
            pages = client.get_paginator("list_journal_records").paginate(
                agentSpaceId=agent_space_id, executionId=execution_id, recordType=kind)
            found: list[dict[str, Any]] = []
            for n, page in enumerate(pages, start=1):
                for rec in page.get("records", []) or []:
                    if rec.get("recordType") != kind:
                        continue
                    content = rec.get("content")
                    if isinstance(content, str):
                        content = json.loads(content)
                    if isinstance(content, dict):
                        found.append(content)
                if n >= REPORT_PAGES:
                    break
            if found:
                out["findings" if kind == "finding" else kind] = found if kind == "finding" else found[-1]
        except Exception:  # noqa: BLE001
            continue
    return out


def fetch_summary(client: Any, agent_space_id: str, execution_id: str | None, record_id: str | None) -> str:
    if not execution_id:
        raise SummaryUnavailable("이벤트에 execution_id 가 없다")
    if not record_id:
        raise SummaryUnavailable("이벤트에 summary_record_id 가 없다(요약 미작성)")
    try:
        pages = client.get_paginator("list_journal_records").paginate(
            agentSpaceId=agent_space_id, executionId=execution_id, recordType=RECORD_TYPE)
        for n, page in enumerate(pages, start=1):
            for rec in page.get("records", []) or []:
                if rec.get("recordId") != record_id:
                    continue
                content = rec.get("content")
                if isinstance(content, str):
                    text = content
                elif content is None:
                    text = ""
                else:
                    text = json.dumps(content, ensure_ascii=False)  # content 는 JSON 값이다 [확인: JournalRecord]
                if not text.strip():
                    raise SummaryUnavailable("요약 기록의 내용이 비어 있다")
                return text
            if n >= MAX_PAGES:
                raise SummaryUnavailable(f"기록을 {MAX_PAGES} 페이지 안에서 찾지 못했다")
    except ClientError as e:
        code = (e.response.get("Error", {}) or {}).get("Code", "ClientError")
        raise SummaryUnavailable(f"ListJournalRecords 실패({code})") from e
    except BotoCoreError as e:
        raise SummaryUnavailable(f"ListJournalRecords 실패({type(e).__name__})") from e
    raise SummaryUnavailable("summary_record_id 와 같은 기록이 없다")
