"""C3(복구 확인 기록) 음성 대조. 로컬 전용. 원본은 바꾸지 않는다.

python collector/internal/testkit/mutate_recovery.py
컨테이너 하나 안의 사본에 결함을 하나씩 넣고 관련 패키지 시험이 실패하는지 본다(컴파일 오류는 검출로 세지 않는다).
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

SRC = Path(__file__).resolve().parents[2]  # collector/
R, M, W = "internal/incident/recovery_record.go", "internal/incident/manager.go", "internal/pipeline/watcher.go"
MUTANTS = [
    ("R01", R, "store.Cond{IfNoneMatch: true}", "store.Cond{}", "첫 기록의 If-None-Match 제거"),
    ("R02", R, "store.Cond{IfMatch: cur.ETag}", "store.Cond{}", "갱신의 If-Match 제거"),
    ("R03", R, "if old.Final || !r.Final {", "if !r.Final {", "최종 판정을 다른 최종 판정으로 덮음"),
    ("R04", R, "if old.Final || !r.Final {", "if old.Final && r.Final {", "진행 중인 값이 최종 판정을 덮음"),
    ("R05", M, "if next.UnsavedRecoveries, dropped = cur.carryRecoveries(); dropped > 0 {", "if _, dropped = cur.carryRecoveries(); dropped > 0 {", "새 사건으로 바뀔 때 미저장 결과를 버림"),
    ("R06", R, "\tout = append(out, s.UnsavedRecoveries...)\n", "", "연속된 새 사건에서 이전 미저장 결과를 버림"),
    ("R07", R, "\t\t\tcontinue\n\t\t}\n\t\tsaved[r.Key] = true", "\t\t}\n\t\tsaved[r.Key] = true", "저장 실패를 저장됨으로 표시"),
    ("R08", R, "Final: rc.Final(),", "Final: true,", "확인이 끝나지 않은 결과를 최종으로 기록"),
    ("R09", R, "la != nil && la.ActionID == rc.ActionID {", "la != nil {", "다른 조치의 정보로 기록을 채움"),
    ("R10", R, "err != nil || old.ActionID != r.ActionID {", "(err != nil || old.ActionID != r.ActionID) && false {", "해석할 수 없는 기존 기록을 덮음"),
    ("R11", R, "|| !actionIDRe.MatchString(r.ActionID) {", "{", "조치 ID 형식 확인 제거"),
    ("R12", W, "!sameCheck(s.RecoveryCheck, st.RecoveryCheck) ||", "", "다른 Collector 가 바꾼 판정을 덮음"),
    ("R13", W, "s.Status != st.Status || s.ReopenCount != st.ReopenCount {", "false {", "조회 중 재발을 무시하고 복구 확인"),
    ("R14", W, 'kind != "" && s.Notices[id] == "" {', "false {", "복구 확인 알림을 남기지 않음"),
    ("R15", W, "\t\tst = w.recovery(ctx, key, st)\n\t\tst = w.Mgr.PersistRecovery(ctx, key, st)\n", "\t\tst = w.recovery(ctx, key, st)\n", "판정 직후 저장 제거"),
    ("R16", R, "old != nil && old.ActionID != rc.ActionID {", "old != nil && old.ActionID != rc.ActionID && false {", "새 조치의 확인이 저장 못한 이전 결과를 버림"),
    ("R17", R, "Detail: mask.Text(rc.Detail)", "Detail: rc.Detail", "기록 생성 단계의 상세 문구 마스킹 제거"),
    # 기대값을 바꾼 시험이 지키던 조건(2026-12-21 커밋 전 확인)
    ("R18", W, "\t\tcase firing:\n\t\t\treturn st // resolved", "\t\tcase firing && false:\n\t\t\treturn st // resolved", "알림 조건이 아직 참인데 복구 확인"),
    ("R19", W, "\t\tcase err != nil:\n\t\t\trc.Status = incident.RecoveryUnconfirmed\n\t\t\treturn commit(\"recovery_unconfirmed\", \"resolved 를", "\t\tcase false:\n\t\t\trc.Status = incident.RecoveryUnconfirmed\n\t\t\treturn commit(\"recovery_unconfirmed\", \"resolved 를", "Prometheus 확인 실패인데 복구 확인"),
    ("R20", W, "case err == nil && applied:", "case applied || resolved:", "적용 확인 전 resolved 만으로 복구 확인"),
    ("R21", W, 'return commit("recovery_confirmed", fmt', 'commit("recovery_unconfirmed", "x")\n\t\treturn commit("recovery_confirmed", fmt', "정상 복구에 다른 복구 알림을 함께 게시"),
]
KNOWN: set[str] = set()  # 사유를 아는 미검출(없음)


def main() -> int:
    global MUTANTS
    if sys.argv[1:]:
        MUTANTS = [m for m in MUTANTS if m[0] in sys.argv[1:]]
    with tempfile.TemporaryDirectory() as d:
        lines = ["set -u", "run() { go vet ./internal/incident ./internal/pipeline >/dev/null 2>/tmp/vet || { echo COMPILE; head -3 /tmp/vet; return; }; "
                 "go test -timeout 60s ./internal/incident ./internal/pipeline >/tmp/out 2>&1 && echo PASS || echo \"FAIL $(grep -m1 -oE '^ *--- FAIL: [A-Za-z0-9_]+' /tmp/out)\"; }",
                 "cp -r /src /w && cd /w", "echo '== control'", "run"]
        for i, (mid, rel, old, new, _) in enumerate(MUTANTS):
            s = (SRC / rel).read_text(encoding="utf-8")
            if s.count(old) < 1:
                raise SystemExit(f"{mid}: 원문을 찾지 못함")
            (Path(d) / f"{i}.go").write_text(s.replace(old, new, 1), encoding="utf-8", newline="\n")
            lines += [f"cp /mut/{i}.go {rel}; echo '== {mid}'; run; cp /src/{rel} {rel}"]
        (Path(d) / "run.sh").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        out = subprocess.run(["docker", "run", "--rm", "-v", f"{SRC}:/src:ro", "-v", f"{d}:/mut:ro", "-v", "io-gomod:/go/pkg/mod",
                              "-v", "io-gobuild:/root/.cache/go-build", "-w", "/src", "golang:1.27.5", "sh", "/mut/run.sh"],
                             capture_output=True, text=True, encoding="utf-8").stdout
    res = {b.split("\n", 1)[0].strip(): b.split("\n", 1)[1].strip() for b in out.split("== ")[1:]}
    if res.get("control") != "PASS":
        print("대조군 실패:", out[-500:])
        return 1
    print("대조군(변경 없음): 통과")
    missed = []
    for mid, *_, why in MUTANTS:
        r = res.get(mid, "없음")
        ok = r.startswith("FAIL")
        print(mid, "검출" if ok else ("미검출(이중 방어)" if mid in KNOWN and r == "PASS" else "미검출"), why, r)
        if not ok and mid not in KNOWN:
            missed.append(mid)
    print(f"{len(MUTANTS)}개 중 문제:", missed or "없음")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
