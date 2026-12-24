"""Kubernetes 매니페스트에서 대상 컨테이너의 limits.memory 한 값만 읽고 바꾼다.

YAML 을 다시 쓰지 않는다. 값이 있는 글자 범위만 바꿔 주석·들여쓰기·따옴표를 그대로 둔다.
바꾼 뒤 다시 해석해 그 값 하나만 달라졌는지 확인한다.
"""

from __future__ import annotations

import copy
import re
from typing import Any

import yaml

_UNITS = {"Ki": 1024, "Mi": 1024**2, "Gi": 1024**3}


class ManifestError(ValueError):
    pass


def quantity(v: Any) -> int:
    """"128Mi" -> 바이트. Ki·Mi·Gi 정수만 다룬다(그 밖의 표기는 자동 처리하지 않는다)."""
    m = re.fullmatch(r"([1-9][0-9]{0,6})(Ki|Mi|Gi)", str(v))
    if not m:
        raise ManifestError(f"메모리 값 형식을 처리할 수 없다: {str(v)[:20]}")
    return int(m[1]) * _UNITS[m[2]]


def _docs(text: str) -> list[Any]:
    try:
        return [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError:
        raise ManifestError("YAML 을 해석할 수 없다") from None


def _resources(docs: list[Any], deployment: str, container: str) -> dict[str, Any]:
    found = []
    for d in docs:
        if isinstance(d, dict) and d.get("kind") == "Deployment" and (d.get("metadata") or {}).get("name") == deployment:
            try:
                found += [c for c in d["spec"]["template"]["spec"]["containers"] if c.get("name") == container]
            except (KeyError, TypeError, AttributeError):
                raise ManifestError("Deployment 구조가 다르다") from None
    if len(found) != 1:
        raise ManifestError(f"대상 Deployment·컨테이너가 {len(found)}개다(정확히 1개여야 한다)")
    return found[0].get("resources") or {}


def read(text: str, deployment: str, container: str) -> tuple[str, str]:
    """(limits.memory, requests.memory 또는 "")."""
    res = _resources(_docs(text), deployment, container)
    limit = (res.get("limits") or {}).get("memory")
    if limit is None:
        raise ManifestError("limits.memory 가 없다")
    return str(limit), str((res.get("requests") or {}).get("memory") or "")


def _child(node: Any, key: str) -> Any:
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if getattr(k, "value", None) == key:
                return v
    return None


def _walk(node: Any, *keys: str) -> Any:
    for k in keys:
        node = _child(node, k)
    return node


def replace(text: str, deployment: str, container: str, old: str, new: str) -> str:
    """limits.memory 를 old 에서 new 로 바꾼 본문. 다른 것이 달라지면 오류."""
    spots = []
    try:
        for doc in yaml.compose_all(text):
            if getattr(_child(doc, "kind"), "value", None) != "Deployment" or getattr(_walk(doc, "metadata", "name"), "value", None) != deployment:
                continue
            seq = _walk(doc, "spec", "template", "spec", "containers")
            for c in getattr(seq, "value", None) or []:
                if getattr(_child(c, "name"), "value", None) == container:
                    node = _walk(c, "resources", "limits", "memory")
                    if isinstance(node, yaml.ScalarNode):
                        spots.append(node)
    except yaml.YAMLError:
        raise ManifestError("YAML 을 해석할 수 없다") from None
    if len(spots) != 1 or spots[0].value != old:
        raise ManifestError("바꿀 limits.memory 위치를 하나로 정하지 못했다")
    n = spots[0]
    quote = n.style if n.style in ("'", '"') else ""
    out = text[: n.start_mark.index] + quote + new + quote + text[n.end_mark.index :]
    before, after = _docs(text), _docs(out)
    expect = copy.deepcopy(before)
    _resources(expect, deployment, container)["limits"]["memory"] = new
    if after != expect:
        raise ManifestError("limits.memory 밖의 내용이 달라진다")
    return out
