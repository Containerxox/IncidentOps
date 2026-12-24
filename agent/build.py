#!/usr/bin/env python3
"""Ops Agent Skill 업로드용 ZIP 을 만든다(로컬 전용, AWS 호출 없음).

사용법(저장소 루트): python agent/build.py
결과: agent/dist/<skill 이름>.zip (ZIP 루트에 SKILL.md)와 agent/dist/instructions.md
같은 원본이면 ZIP 의 SHA256 이 같다(줄바꿈 LF, 파일 시각 고정).
"""
from __future__ import annotations

import hashlib
import io
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
SKILLS = ("common", "kubernetes", "node", "autoscaling", "application", "report-ko")


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def skill_name(text: str) -> str:
    m = re.match(r"---\nname: ([a-z0-9-]+)\n", text)
    if not m:
        raise ValueError("SKILL.md 앞부분(frontmatter)에 name 이 없다")
    return m.group(1)


def make_zip(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("SKILL.md", date_time=(2026, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3
        info.external_attr = 0o644 << 16
        z.writestr(info, text.encode("utf-8"))
    return buf.getvalue()


def main() -> int:
    DIST.mkdir(exist_ok=True)
    for d in SKILLS:
        text = read(ROOT / "skills" / d / "SKILL.md")
        data = make_zip(text)
        out = DIST / f"{skill_name(text)}.zip"
        out.write_bytes(data)
        print(f"{out.name}  {len(data)} bytes  sha256={hashlib.sha256(data).hexdigest()[:16]}")
    (DIST / "instructions.md").write_bytes(read(ROOT / "instructions.md").encode("utf-8"))
    print("instructions.md")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
