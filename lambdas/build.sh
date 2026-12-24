#!/usr/bin/env bash
# Lambda 배포 묶음(ZIP)을 만든다. Terraform(terraform/envs/dev)이 lambdas/dist/<이름>.zip 을 직접 업로드한다.
#
# 사용법(저장소 루트, Git Bash 또는 Linux):  bash lambdas/build.sh [event_handler|approval_executor|config_pr ...]
#   인자를 주지 않으면 event_handler 와 approval_executor 를 만든다. config_pr(L6)은 이름을 줘야 만든다(기본 꺼진 기능). 결과물 lambdas/dist/ 는 Git 에 올리지 않는다(.gitignore 의 dist/).
#
# 왜 Docker 인가: Lambda(python3.14, x86_64, Amazon Linux 2023)와 같은 Python 에서 의존성을 받고 import 를 시험한다.
#
# 묶음 내용: handler.py + 패키지 폴더(ioevent/ 또는 approver/) + requirements.txt 의 의존성.
# event_handler 와 config_pr 은 approval_executor/approver 도 함께 넣는다(대상 선정·조건 규칙을 L5 와 같은 소스로 쓴다).
# 넣지 않는 것: tests/, README·*.md, __pycache__, *.pyc
# 재현성: 파일을 이름순으로 넣고 수정 시각을 고정한다. 같은 소스·같은 의존성 버전이면 SHA256 이 같다.
#   한계: requirements.txt 는 직접 의존성만 고정한다(botocore 등 간접 의존성은 pip 가 고른다). 실제 버전은 dist/<이름>.freeze.txt 에 남긴다.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAMBDAS="$ROOT/lambdas"
DIST="$LAMBDAS/dist"
IMAGE="python:3.14-slim"                        # 빌드용(pip). Lambda 런타임과 같은 Python 3.14
TEST_IMAGE="public.ecr.aws/lambda/python:3.14"  # AWS 공식 Lambda 기본 이미지로 import 시험(AWS 리소스를 만들지 않는다)

declare -A PKG=([event_handler]=ioevent [approval_executor]=approver [config_pr]=iopr)
targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(event_handler approval_executor)

# Git Bash 에서 Docker 볼륨 경로를 Windows 경로로 바꾼다
host_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

mkdir -p "$DIST"
for name in "${targets[@]}"; do
  pkg="${PKG[$name]:-}"
  [ -n "$pkg" ] || { echo "알 수 없는 대상: $name" >&2; exit 2; }
  src="$LAMBDAS/$name"
  [ -f "$src/handler.py" ] && [ -d "$src/$pkg" ] && [ -f "$src/requirements.txt" ] || { echo "$name: 소스가 없다" >&2; exit 2; }

  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  cp "$src/handler.py" "$src/requirements.txt" "$work/"
  cp -r "$src/$pkg" "$work/$pkg"
  extra=""
  if [ "$name" = event_handler ] || [ "$name" = config_pr ]; then extra=approver; cp -r "$LAMBDAS/approval_executor/approver" "$work/approver"; fi

  echo "== $name: 의존성 설치(linux/amd64, wheel 만)"
  MSYS_NO_PATHCONV=1 docker run --rm --platform linux/amd64 -v "$(host_path "$work")":/w -w /w "$IMAGE" sh -euc '
    pip install --quiet --disable-pip-version-check --no-compile --only-binary=:all: -r requirements.txt -t /w/build
    pip freeze --path /w/build > /w/freeze.txt
    cp handler.py /w/build/
    for d in '"$pkg $extra"'; do cp -r "$d" "/w/build/$d"; done
    python - <<"PY"
import os, zipfile
root = "/w/build"
skip_dirs = {"__pycache__", "tests"}
files = []
for d, dirs, names in os.walk(root):
    dirs[:] = sorted(x for x in dirs if x not in skip_dirs)
    for n in sorted(names):
        if n.endswith((".pyc", ".md")):
            continue
        files.append(os.path.join(d, n))
files.sort(key=lambda p: os.path.relpath(p, root))
with zipfile.ZipFile("/w/out.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for p in files:
        rel = os.path.relpath(p, root)
        info = zipfile.ZipInfo(rel, date_time=(2020, 1, 1, 0, 0, 0))   # 수정 시각 고정
        info.external_attr = (0o755 if os.access(p, os.X_OK) else 0o644) << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(p, "rb") as f:
            z.writestr(info, f.read(), compresslevel=9)
print(f"{len(files)} files")
PY
    chmod -R a+rw /w'

  echo "== $name: Lambda 공식 이미지에서 import 시험"
  MSYS_NO_PATHCONV=1 docker run --rm --platform linux/amd64 -v "$(host_path "$work")":/w:ro --entrypoint python3 "$TEST_IMAGE" -c '
import importlib, sys, zipfile
zipfile.ZipFile("/w/out.zip").extractall("/tmp/task")   # Lambda 가 /var/task 에 푸는 것과 같은 구조
sys.path.insert(0, "/tmp/task")
import handler
assert callable(handler.lambda_handler)
for m in sys.argv[1:]:
    importlib.import_module(m)
print("import ok:", ", ".join(sys.argv[1:]))
' "$pkg" $extra boto3

  cp "$work/out.zip" "$DIST/$name.zip"
  cp "$work/freeze.txt" "$DIST/$name.freeze.txt"
  size=$(wc -c < "$DIST/$name.zip")
  [ "$size" -le 52428800 ] || { echo "$name: ZIP 이 50 MB 를 넘는다(직접 업로드 한도)" >&2; exit 1; }
  sha=$(sha256sum "$DIST/$name.zip" | cut -d' ' -f1)
  echo "$sha  $name.zip" > "$DIST/$name.sha256"
  echo "== $name: $size bytes, sha256 $sha"
  rm -rf "$work"; trap - EXIT
done
