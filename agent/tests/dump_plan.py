#!/usr/bin/env python3
"""Collector 의 PlanFor(Go)를 실제로 실행해 장애별 수집 계획을 evidence_plan.json 에 저장한다.

Collector 폴더는 읽기 전용으로 붙이고, 컨테이너 안의 사본에만 임시 main 을 넣는다. evidence 코드가 바뀌면 다시 실행한다.
사용법: python agent/tests/dump_plan.py   (Docker 필요)
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
COLLECTOR = HERE.parents[1] / "collector"
SOURCES = ("internal/evidence/plan.go", "internal/evidence/collector.go")
IMAGE = "golang:1.27.5"

MAIN = r'''package main

import (
	"encoding/json"
	"os"

	"github.com/Containerxox/IncidentOps/collector/internal/evidence"
	"github.com/Containerxox/IncidentOps/collector/internal/incident"
)

func main() {
	cases := [][2]string{{"image-pull", "frontend"}, {"oom", "inference-worker"}, {"crash", "backend"}, {"not-ready", "relay"},
		{"rollout-stalled", "backend"}, {"node-not-ready", "node-a"}, {"node-pressure", "node-a"}, {"keda-max", "inference-worker"},
		{"keda-error", "inference-worker"}, {"karpenter-limit", "inference"}, {"http-probe", "frontend"}, {"signal", "backend"}, {"signal", "pipeline"}}
	out := map[string]evidence.Plan{}
	for _, c := range cases {
		name := c[0]
		if name == "signal" {
			name += "/" + c[1]
		}
		out[name] = evidence.PlanFor(incident.Key{Environment: "dev", Cluster: "c", Namespace: "parking-guardian", Workload: c[1], FaultClass: c[0]}, "parking-guardian", evidence.PlanOptions{})
	}
	json.NewEncoder(os.Stdout).Encode(out)
}
'''


def source_hash() -> str:
    h = hashlib.sha256()
    for s in SOURCES:
        h.update((COLLECTOR / s).read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def main() -> int:
    cmd = "cp -r /src /tmp/w && mkdir -p /tmp/w/cmd/plandump && cat > /tmp/w/cmd/plandump/main.go && cd /tmp/w && go run ./cmd/plandump"
    p = subprocess.run(["docker", "run", "--rm", "-i", "-v", "io-gomod:/go/pkg/mod", "-v", "io-gobuild:/root/.cache/go-build", "-v", f"{COLLECTOR}:/src:ro", IMAGE, "sh", "-c", cmd],
                       input=MAIN.encode(), stdout=subprocess.PIPE)
    if p.returncode:
        return p.returncode
    data = {"source_sha256": source_hash(), "plans": json.loads(p.stdout)}
    (HERE / "evidence_plan.json").write_text(json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
    print("저장:", len(data["plans"]), "종류")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
