"""L9 이미지 자체 검사와 음성 대조. python image_check.py <임시 폴더> <bash> [content|repro|dirty|mutants]. T1(내용) T2(설정) T9(인증서 목록) T10(재현) T11(거부) T13(크기)."""
import hashlib, io, json, re, subprocess, sys, tarfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

W = Path(sys.argv[1]).resolve()
REPO, IMG = W / "repo", (W / "image").read_text().strip()
BASE = "gcr.io/distroless/static-debian13:nonroot"


def run(*a, **k):
    return subprocess.run(a, capture_output=True, **k)


def files(img):
    c = run("docker", "create", img, "x").stdout.decode().strip()
    raw = run("docker", "export", c).stdout
    run("docker", "rm", c)
    t = tarfile.open(fileobj=io.BytesIO(raw))
    return {m.name: (t.extractfile(m).read() if m.isfile() else None) for m in t.getmembers() if not m.isdir()}


def check(img, base, rev=None):
    e, f = [], files(img)
    cfg = json.loads(run("docker", "image", "inspect", img).stdout)[0]
    c = cfg["Config"]
    extra = set(f) - set(base) - {".dockerenv", "etc/hostname", "etc/hosts", "etc/resolv.conf", "etc/mtab", "dev/console"}
    if extra != {"collector"}:
        e.append(f"T1 추가 파일 {sorted(extra)[:4]}")
    if set(base) - set(f):
        e.append(f"T1 빠진 기본 파일 {sorted(set(base) - set(f))[:3]}")
    if any(re.search(r"(^|/)(sh|bash|busybox|apt|dpkg|go)$", x) for x in f):
        e.append("T1 셸·패키지 관리자")
    b = f.get("collector") or b""
    if b[:4] != b"\x7fELF" or b[18:20] != b"\x3e\x00":
        e.append("T2 amd64 ELF 아님")
    if b"/src/cmd" in b or b"/src/internal" in b or b".debug_info" in b or b"C:/" in b and b"Users" in b:
        e.append("T1 빌드 경로·디버그 정보")
    if (cfg["Architecture"], cfg["Os"], c["User"], c["Entrypoint"], c.get("Cmd")) != ("amd64", "linux", "65532:65532", ["/collector"], None):
        e.append(f"T2 설정 {cfg['Architecture']} {c['User']} {c['Entrypoint']} {c.get('Cmd')}")
    if any(re.search(r"SECRET|TOKEN|KEY|PASSWORD", x, re.I) for x in c.get("Env") or []):
        e.append("T1 환경변수에 비밀")
    if rev and c["Labels"].get("org.opencontainers.image.revision") != rev:
        e.append("T2 커밋 label")
    ca = f.get("etc/ssl/certs/ca-certificates.crt") or b""
    if ca.count(b"BEGIN CERTIFICATE") < 100:
        e.append("T9 인증서 목록 없음")
    return e, hashlib.sha256(b).hexdigest(), len(b)


def build(df, tag, ctx=None):
    """변형 Dockerfile 로 빌드한다. ctx 가 없으면 커밋에서 꺼낸 재료를 쓴다."""
    tar = run("git", "-C", str(REPO), "-c", "core.autocrlf=false", "archive", "--format=tar", "HEAD:collector").stdout
    src = tarfile.open(fileobj=io.BytesIO(tar))
    out = io.BytesIO()
    dst = tarfile.open(fileobj=out, mode="w")
    for m in src.getmembers():
        if m.name != "Dockerfile":
            dst.addfile(m, src.extractfile(m) if m.isfile() else None)
    i = tarfile.TarInfo("Dockerfile")
    i.size = len(df.encode())
    dst.addfile(i, io.BytesIO(df.encode()))
    dst.close()
    p = run("docker", "buildx", "build", "-q", "--platform", "linux/amd64", "--provenance=false", "--load", "-t", tag, "-", input=out.getvalue())
    if p.returncode:
        raise RuntimeError(p.stderr.decode()[-300:])


def sizes(img):
    t = tarfile.open(fileobj=io.BytesIO(run("docker", "save", img).stdout))
    idx = json.load(t.extractfile("index.json"))
    man = json.load(t.extractfile("blobs/sha256/" + idx["manifests"][0]["digest"].split(":")[1]))
    c = json.loads(run("docker", "image", "inspect", img).stdout)[0]
    unpacked = sum(len(v or b"") for v in files(img).values())
    return {"압축 크기(전송되는 층 합계)": sum(x["size"] for x in man["layers"]), "풀었을 때 파일 합계": unpacked,
            "docker image ls": run("docker", "image", "ls", img, "--format", "{{.Size}}").stdout.decode().strip(),
            "로컬 이미지 ID": c["Id"], "로컬 manifest digest": idx["manifests"][0]["digest"], "config digest": man["config"]["digest"]}


def sh(cmd):
    return run(BASH, "-c", cmd, cwd=REPO, text=True, encoding="utf-8")


BASH = sys.argv[2] if len(sys.argv) > 2 else "bash"


PART = sys.argv[3] if len(sys.argv) > 3 else "all"


def on(p):
    return PART in ("all", p)


def clean_compile(_):
    """빈 Go 컴파일 캐시에서 새로 컴파일한다. build.sh --no-cache 는 Dockerfile 의 캐시 마운트를 비우지 않는다."""
    p = run("docker", "run", "--rm", "--cpus", "3", "-v", f"{REPO}:/repo:ro", "-v", "io-gomod:/go/pkg/mod", "-w", "/src", "golang:1.27.5", "sh", "-c",
            "git -c safe.directory='*' -C /repo -c core.autocrlf=false archive HEAD:collector | tar -x -C /src && test -z \"$(ls -A /root/.cache/go-build 2>/dev/null)\" && "
            "CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags '-s -w' -o /c ./cmd/collector && sha256sum /c")
    return p.stdout.decode().split(" ")[0] or p.stderr.decode()[-300:]


def main():
    bad = []
    run("docker", "pull", "-q", BASE)
    base = files(BASE)
    rev = run("git", "-C", str(REPO), "rev-parse", "HEAD").stdout.decode().strip()
    e, sha, n = check(IMG, base, rev)
    if on("content"):
        print("T1·T2·T9 이미지", "통과" if not e else e, f"실행 파일 {n:,} bytes")
        bad += e
        for k, v in sizes(IMG).items():
            print("  ", k, f"{v:,}" if isinstance(v, int) else v)

    def again(_):
        p = sh("bash collector/build.sh --no-cache")
        return re.search(r"SHA256 (\w+)", p.stdout)[1] if p.returncode == 0 else p.stderr[-200:]
    if on("repro"):
        got = [again(0), again(1)]
        with ThreadPoolExecutor(2) as ex:
            got += ex.map(clean_compile, range(2))
        ok = set(got) == {sha}
        print("T10 build.sh --no-cache 2회 + 빈 컴파일 캐시 2회", "통과" if ok else "실패", sha, [x[:12] for x in got])
        bad += [] if ok else ["T10"]

    # T11: 추적 파일 변경(수정·스테이징)은 거부, 추적하지 않는 파일은 재료에 들어가지 않는다
    def dirty(change, undo, want):
        before = run("docker", "images", "-q", "incidentops/collector").stdout
        sh(change)
        p = sh("bash collector/build.sh")
        sh(undo)
        return (p.returncode == want and (want == 0 or before == run("docker", "images", "-q", "incidentops/collector").stdout)), p
    for name, a, b, want in (("수정", "echo '// x' >> collector/cmd/collector/main.go", "git checkout -q collector", 1),
                             ("스테이징", "echo '// x' >> collector/go.mod; git add collector/go.mod 2>/dev/null", "git reset -q; git checkout -q collector", 1),
                             ("추적하지 않는 파일", "echo secret > collector/internal/x_test.go", "rm collector/internal/x_test.go", 0)) if on("dirty") else ():
        ok, p = dirty(a, b, want)
        print("T11", name, "통과" if ok else f"실패 {p.returncode} {p.stderr[-200:]}")
        bad += [] if ok else ["T11 " + name]
    t = (REPO / "collector/build.sh").read_text(encoding="utf-8")
    if re.search(r"\b(docker|buildx|crane|skopeo)\b[^\n#]*\bpush\b|--push", re.sub(r"^\s*(#|echo).*$", "", t, flags=re.M)):
        bad.append("build.sh 에 push")
    df = (REPO / "collector/Dockerfile").read_text(encoding="utf-8")
    fr = re.findall(r"^FROM (\S+)", df, re.M)
    if len(fr) != 2 or not all(re.search(r":[\w.-]+@sha256:[0-9a-f]{64}$", x) for x in fr):
        bad.append("digest 고정")

    muts = [("루트 사용자", "USER 65532:65532", "USER 0:0"), ("소스를 함께 복사", "COPY --from=build /out/collector /collector", "COPY --from=build /out/collector /collector\nCOPY --from=build /src /src"),
            ("디버그 정보·경로 유지", '-trimpath -buildvcs=false -ldflags "-s -w"', "-buildvcs=false"), ("인증서 목록 없음", "FROM " + fr[1], "FROM scratch"),
            ("셸 형식 ENTRYPOINT", 'ENTRYPOINT ["/collector"]', "ENTRYPOINT /collector"), ("셸이 있는 기본 이미지", "FROM " + fr[1], "FROM python:3.14-slim"),
            ("커밋 label 빠짐", "ARG REVISION=unknown", "ARG REVISION=x"), ("arm64", "GOARCH=amd64", "GOARCH=arm64")]

    def mut(x):
        i, (name, a, b) = x
        assert df.count(a) == 1, name
        tag = f"io-l9-mut:{i}"
        build(df.replace(a, b), tag)
        r = check(tag, base, rev)[0]
        run("docker", "rmi", tag)
        only = [y for y in r if "label" not in y] if name != "커밋 label 빠짐" else r
        return name, only
    with ThreadPoolExecutor(2) as ex:
        for name, r in ex.map(mut, enumerate(muts if on("mutants") else [])):
            print("음성 대조", name, "검출" if r else "미검출", r[:2])
            bad += [] if r else ["미검출 " + name]
    if not on("dirty"):
        print("문제:", bad or "없음")
        return bool(bad)
    # build.sh 의 거부를 없애면 수정된 작업 폴더에서도 빌드된다 → T11 이 잡는다
    s = REPO / "collector/build.sh"
    s.write_text(t.replace('if [ -n "$changed" ]', "if false"), encoding="utf-8", newline="\n")
    r = sh("bash collector/build.sh").returncode
    sh("git checkout -q collector")
    print("음성 대조 거부 제거", "검출" if r == 0 else "미검출")
    bad += [] if r == 0 else ["미검출 거부 제거"]
    print("문제:", bad or "없음")
    return bool(bad)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
