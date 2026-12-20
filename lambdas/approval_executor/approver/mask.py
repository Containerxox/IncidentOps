"""S3·Slack·로그로 나가는 문자열에서 비밀을 가린다. L4 `ioevent/mask.py` 사본이다(규칙을 바꾸면 Go·L4·L5 를 함께 고친다).

Collector(Go) `collector/internal/mask/mask.go` 의 규칙을 그대로 옮겼다. 규칙을 바꾸면 두 언어를 함께 바꾼다.
1차 방어는 비밀을 읽지 않는 것이고, 이 모듈은 조사 요약 등 외부에서 온 글에 실수로 남은 값을 줄이는 2차 방어다.
"""

from __future__ import annotations

import re
from typing import Any

# 순서가 중요하다: 긴 형식(URL, 키 블록)을 먼저 가리고 일반 규칙을 나중에 적용한다.
_RULES: list[tuple[re.Pattern[str], str]] = [
    # 개인 키 블록
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "<private-key>"),
    # Slack Webhook URL, SQS URL(계정 ID 포함)
    (re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"), "<slack-webhook-url>"),
    (re.compile(r"https://sqs\.[a-z0-9-]+\.amazonaws\.com/\S+"), "<sqs-url>"),
    # 토큰류
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]+"), "<slack-token>"),
    (re.compile(r"\bxapp-[A-Za-z0-9-]+"), "<slack-app-token>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<github-token>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), "<jwt>"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "<aws-access-key-id>"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 <redacted>"),
    # DB URL 비밀번호: scheme://user:pass@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^:/\s@]+):[^@\s]+@"), r"\1:<redacted>@"),
    # 키=값, "키": "값" 형태(장비 키 헤더 X-Device-Key 포함)
    (
        re.compile(
            r"""(?i)("?(?:x-device-key|device[_-]?key|api[_-]?key|access[_-]?key|secret(?:[_-]?access[_-]?key)?|"""
            r"""password|passwd|pwd|token|authorization|credentials?)"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}]+)"""
        ),
        r"\1<redacted>",
    ),
    # 이메일(관리자 계정 등 개인정보)
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<email>"),
]

# 12자리 AWS 계정 ID. Go 와 같게 "연속 숫자의 길이가 정확히 12"로 판단한다(13자리 이상·11자리 이하는 그대로).
_DIGITS = re.compile(r"[0-9]+")


def text(s: str) -> str:
    """문자열 하나를 마스킹한다."""
    if not s:
        return s
    for pattern, repl in _RULES:
        s = pattern.sub(repl, s)
    return _DIGITS.sub(lambda m: "<acct>" if len(m.group(0)) == 12 else m.group(0), s)


def cut(s: str, n: int) -> str:
    """마스킹한 뒤 n 자로 자른다. 먼저 자르면 비밀이 잘린 조각으로 남아 규칙에 걸리지 않을 수 있다."""
    s = text(s)
    return s if len(s) <= n else s[:n]


def value(v: Any) -> Any:
    """JSON 값(dict·list·str) 안의 모든 문자열을 마스킹한 사본. 키는 바꾸지 않는다."""
    if isinstance(v, str):
        return text(v)
    if isinstance(v, dict):
        return {k: value(e) for k, e in v.items()}
    if isinstance(v, (list, tuple)):
        return [value(e) for e in v]
    return v


def err(e: BaseException | None) -> str:
    """예외 문자열을 마스킹한다(로그용)."""
    if e is None:
        return ""
    return text(f"{type(e).__name__}: {e}")
