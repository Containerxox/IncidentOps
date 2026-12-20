"""R3-8: PR 변경이 승인 대상 workload 의 변경인지 매니페스트 구조로 확인한다(순수 함수).

파일 이름이나 diff 에 workload 이름이 나오는지만 보지 않는다. 허용 파일 하나의 base(main 최신)·head 내용을 YAML 로 읽어
바뀐 항목을 하나씩 대조한다. 대조 규칙과 Config 저장소 구조는 config.EDITABLE_FILE·IMAGE_USERS·WORKLOAD_OBJECTS 에 있다.
관계를 확정할 수 없는 변경(모르는 항목·공유 이미지·대상이 없는 patch·파일에서 읽는 patch 등)은 모두 거부한다.
"""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

from . import config

_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,251}[a-z0-9])?$")  # 정규식 문자 없는 이름만(kustomize target 의 name 은 정규식이다)
_TARGET_KEYS = {"kind", "name", "namespace", "group", "version"}


class ManifestError(ValueError):
    pass


def _load(text: str | None, where: str) -> dict[str, Any]:
    if text is None:
        raise ManifestError(f"{where} 내용을 읽을 수 없다")
    if len(text.encode("utf-8")) > config.MAX_MANIFEST_BYTES:
        raise ManifestError(f"{where} 파일이 너무 크다")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        raise ManifestError(f"{where} YAML 을 해석할 수 없다") from None
    if not isinstance(data, dict) or data.get("kind") != "Kustomization":
        raise ManifestError(f"{where} 이 Kustomization 이 아니다")
    return data


def _canon(v: Any) -> str:
    return json.dumps(v, sort_keys=True, ensure_ascii=False, default=str)


def _images(v: Any, where: str) -> dict[str, str]:
    if v is None:
        return {}
    if not isinstance(v, list):
        raise ManifestError(f"{where} images 형식 오류")
    out: dict[str, str] = {}
    for e in v:
        if not isinstance(e, dict) or not isinstance(e.get("name"), str):
            raise ManifestError(f"{where} images 항목 형식 오류")
        if e["name"] in out:
            raise ManifestError(f"{where} images 에 같은 이름이 두 번 있다({e['name'][:60]})")
        out[e["name"]] = _canon(e)
    return out


def _patch_changes(base: Any, head: Any) -> list[dict[str, Any]]:
    """추가·삭제·수정된 patch 항목(수정은 이전·이후 두 항목으로 나온다)."""
    for v, where in ((base, "base"), (head, "head")):
        if v is not None and (not isinstance(v, list) or any(not isinstance(e, dict) for e in v)):
            raise ManifestError(f"{where} patches 형식 오류")
    b = [_canon(e) for e in base or []]
    h = [_canon(e) for e in head or []]
    out: list[dict[str, Any]] = []
    rest = list(h)
    for c, e in zip(b, base or []):
        if c in rest:
            rest.remove(c)
        else:
            out.append(e)
    rest_b = list(b)
    for c, e in zip(h, head or []):
        if c in rest_b:
            rest_b.remove(c)
        else:
            out.append(e)
    return out


def _target_problem(p: dict[str, Any], allowed: set[tuple[str, str]], namespace: str | None) -> str | None:
    if "path" in p:
        return "파일에서 읽는 patch(path)는 내용을 확인할 수 없다"
    if not isinstance(p.get("patch"), str):
        return "patch 본문이 없다"
    t = p.get("target")
    if not isinstance(t, dict):
        return "대상(target)을 지정하지 않은 patch 다(어느 객체에 적용될지 확정할 수 없다)"
    if set(t) - _TARGET_KEYS:
        return "대상을 라벨·주석 선택자로 고르는 patch 다(여러 객체에 적용될 수 있다)"
    kind, name = t.get("kind"), t.get("name")
    if not isinstance(kind, str) or not isinstance(name, str) or not _NAME.match(name):
        return "대상 kind·name 이 없거나 정규식 문자가 들어 있다"
    if namespace is not None and t.get("namespace") not in (None, namespace):
        return f"대상 네임스페이스가 {namespace} 가 아니다"
    if (kind, name) not in allowed:
        return f"대상 {kind}/{name} 은 사건 workload 의 객체가 아니다"
    return None


def relation(key: dict[str, Any], argo_app: str, files: list[dict[str, Any]], base_text: str | None,
             head_text: str | None) -> tuple[list[str], list[str]]:
    """(거부 사유, 확인한 변경 요약). base_text = main 최신의 허용 파일, head_text = PR head 의 허용 파일."""
    wl, fc = str(key.get("workload", "")), str(key.get("fault_class", ""))
    path = config.EDITABLE_FILE.get(argo_app)
    if path is None:
        return [f"R3-8: Argo 앱 {argo_app} 은 workload 와 매니페스트의 관계를 확인하는 규칙이 없다(자동 병합하지 않는다)"], []
    names = [str(f.get("filename")) for f in files]
    if names != [path] or files[0].get("status") != "modified":
        return [f"R3-8: 자동 병합은 {path} 한 파일의 수정만 허용한다(관계를 확정할 수 없는 파일이 있다)"], []
    if argo_app == "parking-guardian":
        allowed = set(config.WORKLOAD_OBJECTS.get(wl, ()))
        namespace: str | None = config.TARGET_NAMESPACE
        if not allowed:
            return [f"R3-8: workload {wl} 의 매니페스트 대응표가 없다"], []
    else:
        if fc != "karpenter-limit" or wl not in config.NODEPOOLS:
            return [f"R3-8: 이 사건({fc}, {wl})과 NodePool 의 관계를 확정할 수 없다"], []
        allowed, namespace = {("NodePool", wl)}, None
    try:
        base, head = _load(base_text, "main 의 파일"), _load(head_text, "PR 의 파일")
        editable = config.EDITABLE_KEYS[argo_app]
        out: list[str] = []
        other = sorted(k for k in set(base) | set(head) if k not in editable and _canon(base.get(k)) != _canon(head.get(k)))
        if other:
            out.append("R3-8: 자동 병합에서 바꿀 수 없는 항목이 바뀌었다(" + ", ".join(str(k)[:40] for k in other[:5]) + ")")
        summary: list[str] = []
        if "images" in editable:
            bi, hi = _images(base.get("images"), "main"), _images(head.get("images"), "PR")
            for name in sorted(set(bi) | set(hi)):
                if bi.get(name) == hi.get(name):
                    continue
                users = config.IMAGE_USERS.get(name)
                if users is None:
                    out.append(f"R3-8: 모르는 이미지 {name[:60]} 가 바뀌었다")
                elif wl not in users:
                    out.append(f"R3-8: 이미지 {name} 은 {', '.join(users)} 의 것이다(사건 workload {wl} 의 이미지가 아니다)")
                elif users != (wl,):
                    out.append(f"R3-8: 이미지 {name} 은 {', '.join(users)} 가 함께 쓴다(한 workload 의 변경이 아니다)")
                else:
                    before = json.loads(bi[name]).get("newTag") if name in bi else None
                    after = json.loads(hi[name]).get("newTag") if name in hi else None
                    summary.append(f"이미지 {name} newTag {before} -> {after}")
        for p in _patch_changes(base.get("patches"), head.get("patches")):
            why = _target_problem(p, allowed, namespace)
            if why:
                out.append("R3-8: " + why)
            else:
                t = p["target"]
                summary.append(f"patch {t['kind']}/{t['name']}")
        if not out and not summary:
            out.append("R3-8: 대조할 변경이 없다(형식만 바뀌었거나 내용이 같다)")
        return out, summary
    except ManifestError as e:
        return ["R3-8: " + str(e)], []
