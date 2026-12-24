#!/usr/bin/env bash
# Git 추적 파일만으로 빌드·시험이 되는지 확인한다. 저장소 루트에서: bash scripts/verify.sh  (Docker 필요)
# AWS·Slack 을 호출하지 않는다. 패키지와 Go 모듈은 내려받는다.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST="$ROOT"; if command -v cygpath >/dev/null 2>&1; then HOST="$(cygpath -w "$ROOT")"; fi
export MSYS_NO_PATHCONV=1

echo "== Collector: gofmt, vet, test, build"
docker run --rm -v "$HOST:/repo:ro" -w /repo/collector golang:1.27.5 sh -ec \
  'test -z "$(gofmt -l .)"; go vet ./...; go test -count=1 ./...; CGO_ENABLED=0 go build -o /tmp/collector ./cmd/collector'

echo "== Lambda, Listener, Agent: test"
docker run --rm -v "$HOST:/src:ro" python:3.14-slim sh -ec '
  cp -r /src /repo; cd /repo
  pip install -q --disable-pip-version-check --root-user-action=ignore \
    -r lambdas/approval_executor/requirements.txt -r lambdas/event_handler/requirements.txt \
    -r listener/requirements.txt -r requirements-test.txt
  export PYTHONDONTWRITEBYTECODE=1
  for d in lambdas/approval_executor lambdas/event_handler listener; do echo "-- $d"; (cd $d && python -m pytest -q -p no:cacheprovider tests); done
  echo "-- agent"; python agent/build.py >/dev/null; python agent/tests/check_agent.py | tail -3'
