#!/usr/bin/env bash
# Collector 이미지를 만든다. push 는 하지 않는다(배포 단계에서 사람이 직접 한다).
#
# 사용법(Git Bash 또는 Linux):  bash collector/build.sh [--no-cache]
#
# 재료는 작업 폴더가 아니라 커밋(HEAD)이다. 로컬 전용 시험·문서나 커밋하지 않은 수정이 이미지에 들어가지 않고,
# 태그(커밋 앞 7자리)만 보면 어떤 코드인지 알 수 있다. 추적 파일에 커밋하지 않은 변경이 있으면 멈춘다.
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash 가 /collector 같은 컨테이너 경로를 Windows 경로로 바꾸지 않게 한다

cd "$(dirname "${BASH_SOURCE[0]}")/.."
IMAGE=incidentops/collector
extra=()
case "${1:-}" in
  "") ;;
  --no-cache) extra=(--no-cache) ;;
  *) echo "사용법: bash collector/build.sh [--no-cache]" >&2; exit 2 ;;
esac

changed="$(git status --porcelain --untracked-files=no -- collector)"
if [ -n "$changed" ]; then
  echo "중단: collector/ 에 커밋하지 않은 변경이 있다. 커밋한 뒤 다시 실행한다." >&2
  echo "$changed" >&2
  exit 1
fi
rev="$(git rev-parse HEAD)"
tag="${rev:0:7}"

# autocrlf=false: Windows 에서도 저장소에 있는 줄바꿈 그대로 꺼낸다(PC 설정에 따라 결과가 달라지지 않게).
# provenance=false: 부가 항목 없이 이미지 하나만 만든다(ECR 은 최근 5개만 남긴다).
git -c core.autocrlf=false archive --format=tar HEAD:collector |
  docker buildx build --platform linux/amd64 --provenance=false --load ${extra[@]+"${extra[@]}"} \
    --build-arg "REVISION=$rev" -t "$IMAGE:$tag" -f Dockerfile -

cid="$(docker create "$IMAGE:$tag")"
trap 'docker rm "$cid" >/dev/null' EXIT
sha="$(docker cp "$cid:/collector" - | tar -xO | sha256sum | cut -d' ' -f1)"

echo
echo "이미지           $IMAGE:$tag"
echo "커밋             $rev"
echo "로컬 이미지 ID   $(docker image inspect "$IMAGE:$tag" --format '{{.Id}}')"
echo "실행 파일 SHA256 $sha"
echo "로컬 크기        $(docker image ls "$IMAGE:$tag" --format '{{.Size}}')"
echo "배포용 digest    ECR 에 push 한 뒤 ECR 이 알려 주는 값을 쓴다(로컬 이미지 ID 로 대신하지 않는다)"
