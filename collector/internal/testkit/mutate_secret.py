"""D45(비밀 직접 조회) 음성 대조. 로컬 전용(testkit/ 은 Git 제외). 원본은 바꾸지 않는다.

python collector/internal/testkit/mutate_secret.py <작업 폴더(Windows 경로)>
사본에 결함 하나씩 넣고 `go test ./...` 가 실패하는지 본다.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SRC = Path(__file__).resolve().parents[2]  # collector/

MUTANTS = [
    ("G01", "internal/pipeline/pipeline.go",
     "\tcreds, err := p.Agent.Prepare(ctx)\n\tif err != nil {\n\t\treturn result{}, fmt.Errorf(\"웹훅 인증 정보 조회 실패(요청 미전송): %w\", err)\n\t}\n\tetag, raw, err := p.claim(ctx, key)",
     "\tetag, raw, err := p.claim(ctx, key)\n\tcreds, perr := p.Agent.Prepare(ctx)\n\tif perr != nil {\n\t\treturn result{}, fmt.Errorf(\"x: %w\", perr)\n\t}",
     "인증 정보 조회를 선점 뒤로"),
    ("G02", "internal/pipeline/pipeline.go",
     "\tcreds, err := p.Agent.Prepare(ctx)\n\tif err != nil {\n\t\treturn result{}, fmt.Errorf(\"웹훅 인증 정보 조회 실패(요청 미전송): %w\", err)\n\t}",
     "\tcreds, _ := p.Agent.Prepare(ctx)",
     "조회 실패를 무시하고 진행"),
    ("G03", "internal/opsagent/opsagent.go",
     "return Outcome{Status: StatusFailed, Detail: \"웹훅 인증 정보 없음(요청 미전송)\",",
     "return Outcome{Status: StatusRejected, Detail: \"웹훅 인증 정보 없음(요청 미전송)\",",
     "인증 정보 없음을 최종 거부(이전 동작)"),
    ("G04", "internal/secret/secret.go",
     "if c.ok && c.now().Sub(c.fetched) < c.ttl() {",
     "if c.ok {",
     "캐시 만료 없음"),
    ("G05", "internal/secret/secret.go",
     "\t// 만료: 이전 값을 버린다(조회에 실패해도 다시 쓰지 않는다)\n\tc.ok, c.val = false, \"\"\n\treturn \"\", false",
     "\treturn \"\", false",
     "만료 값을 버리지 않음(아래 G05b 와 함께)"),
    ("G05b", "internal/secret/secret.go",
     "\tif err != nil {\n\t\treturn \"\", fmt.Errorf(\"%w: %s\", ErrUnavailable, errKind(err))\n\t}",
     "\tif err != nil {\n\t\tc.mu.Lock()\n\t\tstale := c.val\n\t\tc.mu.Unlock()\n\t\tif stale != \"\" {\n\t\t\treturn stale, nil\n\t\t}\n\t\treturn \"\", fmt.Errorf(\"%w: %s\", ErrUnavailable, errKind(err))\n\t}",
     "조회 실패 시 만료된 값 사용"),
    ("G06", "internal/secret/secret.go",
     "\t// 기다리는 동안 다른 작업자가 읽었으면 그 값을 쓴다\n\tif v, ok := c.fresh(); ok {\n\t\treturn v, nil\n\t}\n\tif c.Client",
     "\tif c.Client",
     "동시 조회 합치기 제거"),
    ("G07", "internal/secret/secret.go",
     "\t\treturn \"\", fmt.Errorf(\"%w: %s\", ErrUnavailable, errKind(err))",
     "\t\treturn \"\", fmt.Errorf(\"%w: %v\", ErrUnavailable, err)",
     "오류에 원문 메시지 포함"),
    ("G08", "internal/pipeline/pipeline.go",
     "\ttoken, terr := p.Slack.Token(ctx)\n\tif terr != nil {",
     "\ttoken, terr := p.Slack.Token(ctx)\n\tif terr != nil && false {",
     "Slack 토큰 실패를 무시하고 선점"),
    ("G09", "internal/pipeline/pipeline.go",
     "\tif thread == \"\" && !hasException(st.PendingNotices) {\n\t\treturn // 정보성 알림만 있다: 정식 스레드를 기다린다(토큰도 조회하지 않는다)\n\t}",
     "",
     "정보성 알림만 있어도 토큰 조회"),
    ("G10", "internal/secret/secret.go",
     "func (c *Cached) Field(key string) Source { return field{c: c, key: key} }",
     "func (c *Cached) Field(key string) Source { return field{c: c, key: key, plainOK: true} }",
     "웹훅 비밀이 JSON 이 아니어도 통과"),
    ("G11", "internal/notify/notify.go",
     "\tif token == \"\" {\n\t\treturn \"\", errors.New(\"slack: 토큰 없음(요청 미전송)\")\n\t}",
     "",
     "빈 토큰으로 Slack 요청"),
    ("G12", "internal/config/config.go",
     "!secretName.MatchString(v) || strings.HasPrefix(v, \"xox\") || strings.Contains(v, \"//\")",
     "!secretName.MatchString(v)",
     "환경변수에 토큰·URL 값 허용"),
    ("G13", "internal/secret/secret.go",
     "\tif out == nil || out.SecretString == nil || strings.TrimSpace(*out.SecretString) == \"\" {",
     "\tif out == nil || out.SecretString == nil {",
     "빈 비밀 허용"),
    ("G14", "internal/pipeline/pipeline.go",
     "if name == \"investigation\" && errors.Is(err, secret.ErrUnavailable) {",
     "if false && errors.Is(err, secret.ErrUnavailable) {",
     "비밀 조회 5회 실패 뒤 운영자 알림 없음"),
]


def go_test(src: Path) -> int:
    """Docker golang 에서 go test. bash 래퍼를 쓰지 않는다(Windows 에서 bash 가 WSL 로 잡힐 수 있다)."""
    return subprocess.run(["docker", "run", "--rm", "-v", f"{src}:/src", "-v", "io-gomod:/go/pkg/mod",
                           "-v", "io-gobuild:/root/.cache/go-build", "-w", "/src", "golang:1.27.5",
                           "sh", "-c", "go vet ./... >/dev/null 2>&1 || exit 3; go test -count=1 ./... >/dev/null 2>&1 || exit 1"]).returncode


def main() -> int:
    work = Path(sys.argv[1])
    # 대조군: 변형 없는 사본은 통과해야 한다(실행 환경 오류를 "검출"로 세지 않기 위해)
    ctl = work / "control"
    if ctl.exists():
        shutil.rmtree(ctl)
    shutil.copytree(SRC, ctl, ignore=shutil.ignore_patterns("collector.exe"))
    rc = go_test(ctl)
    shutil.rmtree(ctl, ignore_errors=True)
    if rc != 0:
        print("대조군 실패: 실행 환경을 먼저 고친다(결과 무효)")
        return 2
    print("대조군 통과", flush=True)
    groups: dict[str, list] = {}
    for m in MUTANTS:
        groups.setdefault(m[0].rstrip("b"), []).append(m)

    def run(item):
        mid, ms = item
        dst = work / mid
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(SRC, dst, ignore=shutil.ignore_patterns("collector.exe"))
        desc = " + ".join(m[4] for m in ms)
        ok = True
        for _, f, old, new, _ in ms:
            p = dst / f
            t = p.read_text(encoding="utf-8")
            if t.count(old) != 1:
                ok = False
                break
            p.write_text(t.replace(old, new), encoding="utf-8", newline="\n")
        if not ok:
            r = (mid, desc, "적용 실패")
        else:
            rc = go_test(dst)
            # 1 = go test 실패(검출), 3 = 컴파일·vet 실패, 그 밖(125 등) = docker 오류: 검출로 세지 않는다
            r = (mid, desc, {0: "미검출", 1: "검출", 3: "컴파일 실패(무효)"}.get(rc, f"실행 오류 {rc}(무효)"))
        shutil.rmtree(dst, ignore_errors=True)
        print(r, flush=True)
        return r

    with ThreadPoolExecutor(3) as ex:
        results = list(ex.map(run, groups.items()))
    missed = [r for r in results if r[2] != "검출"]
    print(f"\n총 {len(results)}, 검출 {len(results) - len(missed)}")
    for r in missed:
        print(" -", r)
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
