"""PrometheusRule(CR)에서 spec.groups만 꺼내 promtool이 읽는 일반 규칙 파일로 쓴다(시험용).

    python k8s/rules/tests/build_rules.py
    → k8s/rules/tests/build/incidentops-rules.yaml (build/는 .gitignore 대상)

운영 Prometheus는 이 파일이 아니라 CR을 Prometheus Operator가 변환해 읽는다.
같은 방식의 변환기가 Config 저장소 platform/monitoring/config/rules/tests/extract_rules.py에 있다(참고만 함).
"""
import pathlib

import yaml

here = pathlib.Path(__file__).resolve().parent
src = here.parent / "incidentops-rules.yaml"
out = here / "build" / "incidentops-rules.yaml"

doc = yaml.safe_load(src.read_text(encoding="utf-8"))
assert doc.get("kind") == "PrometheusRule", "PrometheusRule CR이 아니다"
groups = doc["spec"]["groups"]
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(yaml.safe_dump({"groups": groups}, allow_unicode=True, sort_keys=False), encoding="utf-8")
print(f"{len(groups)} group(s), {sum(len(g['rules']) for g in groups)} rule(s) -> {out}")
