# Evidence Collector 이미지. 빌드는 collector/build.sh 로 한다(커밋된 코드만 재료로 쓴다).
#
# 두 단계: ① Go 로 컴파일 ② 완성된 실행 파일만 작은 이미지로 옮긴다. 컴파일러와 소스는 최종 이미지에 남지 않는다.
# 기본 이미지는 태그와 digest 를 함께 적는다. 태그의 내용이 바뀌어도 같은 이미지를 쓴다.
#   대신 보안 업데이트가 저절로 들어오지 않는다. 올릴 때: docker buildx imagetools inspect <태그> 로 새 digest 를 확인해 바꾼다.

FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
# 의존성 목록이 그대로면 내려받기 결과를 다시 쓴다(소스만 바뀌면 이 층은 캐시)
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY internal ./internal
# CGO_ENABLED=0: C 라이브러리 없이 실행된다(실행 이미지에 libc 가 없다). -trimpath: 빌드 경로를 남기지 않는다. -s -w: 디버그 정보를 뺀다
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/collector ./cmd/collector

# distroless static: 셸·패키지 관리자가 없고 HTTPS 인증서 목록(ca-certificates)과 시간대 정보만 있다
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/Containerxox/IncidentOps" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /out/collector /collector
# 숫자로 적어야 Kubernetes 의 runAsNonRoot 가 루트가 아님을 확인할 수 있다
USER 65532:65532
EXPOSE 8080
# exec 형식: 셸을 거치지 않으므로 SIGTERM 이 collector 에 바로 전달된다. 상태 확인은 Kubernetes 가 /healthz 로 한다
ENTRYPOINT ["/collector"]
