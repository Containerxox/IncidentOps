"""C2·C4 음성 대조. 로컬 전용. 원본은 바꾸지 않는다.

python collector/internal/testkit/mutate_c2c4.py
사본에 결함을 하나씩 넣고 관련 시험이 실패하는지 본다(컴파일 오류는 검출로 세지 않는다). 컨테이너 3개로 나눠 동시에 돌린다.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SRC = Path(__file__).resolve().parents[2]  # collector/
A, P = "internal/opsagent/opsagent.go", "internal/pipeline/pipeline.go"
C, L, S = "internal/evidence/collector.go", "internal/evidence/plan.go", "internal/evidence/summarize.go"
MUTANTS = [
    ("P01", P, "p.Bucket, st.Prefix),\n\t\t\"Read manifest", "p.Bucket+\"-123456789012\", st.Prefix),\n\t\t\"Read manifest", "버킷 이름에 계정 ID(원래 결함)"),
    ("P03", A, "desc := mask.Text(description)", "desc := description", "본문 마스킹 제거"),
    ("P04", P, "p.maxChars()/4)", "p.maxChars()*4)", "긴 라벨이 경로를 밀어냄"),
    ("P09", P, "parts := []string{head, fmt.Sprintf(\"Evidence (S3, masked content): s3://%s/%s\", p.Bucket, st.Prefix),", "defer func() { _ = fmt.Sprintf(\"%s%s\", p.Bucket, st.Prefix) }()\n\tparts := []string{head,", "증거 경로 빠짐"),
    ("P10", P, "\"Files: \"+strings.Join(ev.Files, \",\"), \"Highlights:\")", "\"Files: \"+strings.Join(ev.Files, \",\"), \"Highlights:\")\n\t\tparts[1], parts[2] = parts[2], parts[1]", "안내와 경로 순서 바뀜"),
    ("T01", L, "pg_worker_messages_total{%s}[5m]))`, pod)", "pg_worker_messages_total{%s}[5m]))`, `namespace=\"parking-guardian\"`)", "처리량 대상이 메모리와 다름"),
    ("T02", C, "end := r.end\n", "end := r.c.now()\n", "질의마다 다른 시간 구간"),
    ("T03", C, 'out := map[string]any{"metric": name, "status": "query_failed"}', 'out := map[string]any{"metric": name, "status": "zero"}', "조회 실패를 0 으로"),
    ("T04", C, 'out["status"] = "no_data"', 'out["status"] = "zero"', "결과 없음을 0 으로"),
    ("T05", L, "\t\tp.Notes = append(p.Notes, wl+", "\t\tp.Throughput = \"none\"\n\t\t_ = append(p.Notes, wl+", "frontend 안내 제거"),
    ("I01", C, "if c.initFailed() {", "if true {", "정상 완료도 요약에 넣음"),
    ("I02", S, 'c.State.Reason != "PodInitializing" && ', "", "단순 대기를 실패로"),
    ("I03", S, "return waiting || bad(c.State) || bad(c.LastState)", "return waiting || (false && bad(c.State))", "OOMKilled init 을 놓침"),
    ("I04", C, "if c.started() {", "if true {", "시작 전 컨테이너 로그 조회"),
    ("I05", C, "s = mask.Text(s) // 자르기", "s = mask.Text(tailLog(s, initLogTail, initLogBytes)) // 자르기", "마스킹 전에 자름"),
    ("I06", C, "all[k] = tailLog(s, initLogTail, keep)", "all[k] = s", "init 로그 한도 제거"),
    ("I12", C, "\t\t\ts = mask.Text(s) // 자르기", "\t\t\t// 자르기", "init 로그 마스킹 제거"),
    ("I07", C, "s = s[len(s)-(maxBytes-len(mark)):]", "s = s[:maxBytes-len(mark)]", "앞쪽을 남김"),
    ("I08", C, "if b, _ := json.Marshal(all); len(b) <= limit {", "if true {", "크기 제한 무시"),
    ("I09", C, "if b, _ := json.Marshal(all); len(b) <= limit {", "n := 0\n\t\tfor _, x := range all {\n\t\t\tn += len(x.(string))\n\t\t}\n\t\tif n <= limit {", "이스케이프 전 크기로 판단"),
    ("I10", C, "min(c.Cfg.FileMaxBytes, c.Cfg.TotalMaxBytes-total)", "c.Cfg.FileMaxBytes", "전체 제한 무시"),
    ("I11", C, "into, lines = \"init-\"+name, key+\" (init)\", r.initLogs, initLogTail", "into, lines = \"init-\"+name, key+\" (init)\", r.logs, initLogTail", "init 로그를 본 로그와 같은 순위로"),
]
PKGS = {A: "./internal/opsagent ./internal/pipeline", P: "./internal/pipeline", C: "./internal/evidence", L: "./internal/evidence", S: "./internal/evidence"}
KNOWN: set[str] = set()


def shard(ms: list) -> dict[str, str]:
    with tempfile.TemporaryDirectory() as d:
        lines = ["run() { go vet $1 >/dev/null 2>/tmp/vet || { echo COMPILE; head -3 /tmp/vet; return; }; "
                 "go test -timeout 60s $1 >/tmp/out 2>&1 && echo PASS || echo \"FAIL $(grep -m1 -oE '^ *--- FAIL: [A-Za-z0-9_]+' /tmp/out)\"; }",
                 "cp -r /src /w && cd /w", "echo '== control'", "run './internal/opsagent ./internal/pipeline ./internal/evidence'"]
        for i, (mid, rel, old, new, _) in enumerate(ms):
            s = (SRC / rel).read_text(encoding="utf-8")
            if s.count(old) != 1:
                raise SystemExit(f"{mid}: 원문 {s.count(old)}개")
            s = s.replace(old, new)
            (Path(d) / f"{i}.go").write_text(s, encoding="utf-8", newline="\n")
            lines.append(f"cp /mut/{i}.go {rel}; echo '== {mid}'; run '{PKGS[rel]}'; cp /src/{rel} {rel}")
        (Path(d) / "run.sh").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        out = subprocess.run(["docker", "run", "--rm", "--cpus", "3", "-v", f"{SRC}:/src:ro", "-v", f"{d}:/mut:ro", "-v", "io-gomod:/go/pkg/mod",
                              "-v", "io-gobuild:/root/.cache/go-build", "golang:1.27.5", "sh", "/mut/run.sh"],
                             capture_output=True, text=True, encoding="utf-8").stdout
    return {b.split("\n", 1)[0].strip() if b.split("\n", 1)[0].strip() != "control" else f"control{ms[0][0]}": b.split("\n", 1)[1].strip()
            for b in out.split("== ")[1:]}


def main() -> int:
    ms = [m for m in MUTANTS if not sys.argv[1:] or m[0] in sys.argv[1:]]
    res: dict[str, str] = {}
    with ThreadPoolExecutor(3) as ex:
        for r in ex.map(shard, [x for x in (ms[i::3] for i in range(3)) if x]):
            res.update(r)
    ctl = [v for k, v in res.items() if k.startswith("control")]
    print("대조군:", ctl)
    if not ctl or any(v != "PASS" for v in ctl):
        return 1
    missed = []
    for mid, *_, why in ms:
        r = res.get(mid, "없음")
        ok = r.startswith("FAIL")
        print(mid, "검출" if ok else "미검출", why, r)
        if not ok and mid not in KNOWN:
            missed.append(mid)
    print(f"{len(ms)}개 중 문제:", missed or "없음")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
