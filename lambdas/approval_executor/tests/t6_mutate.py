"""T6 전체 변이 시험(최종 경로 Python). 저장소 루트에서, 컨테이너 안: python lambdas/approval_executor/tests/t6_mutate.py [ID ...]
기존 mutate.py 두 개에서 지금도 적용되는 변이를 가져오고(삭제된 기능의 것은 '제외'로 센다), 새 코드의 변이를 더한다.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
L5, L4, LS = "lambdas/approval_executor", "lambdas/event_handler", "listener"
AP, IO, LI = L5 + "/approver/", L4 + "/ioevent/", LS + "/iolistener/"
SUITES = {"approver": [L5, L4], "ioevent": [L4], "listener": [LS]}

A, D, R, V, P, S, C, ST, SO, U, K, SL, H, MS, TU = (AP + n for n in (
    "actions.py", "directive.py", "rules.py", "live.py", "propose.py", "service.py", "config.py", "state.py",
    "store.py", "audit.py", "kube.py", "slack.py", "http.py", "mask.py", "timeutil.py"))
DI, LN, LK, MN = (LI + n for n in ("dispatch.py", "listen.py", "link.py", "__main__.py"))
PR = IO + "processor.py"

# (ID, 그룹, 설명, 파일, 원문, 대체)
NEW = [
    # actions
    ("A1", "approver", "장애 종류 제한 제거", A, "    if fc not in REASON_OF:", "    if False:"),
    ("A2", "approver", "workload 제한 제거", A, "    if wl not in config.WORKLOADS and wl not in test_workloads:", "    if False:"),
    ("A3", "approver", "action_id 에서 UID 제외", A, 'POD_DELETE, target["pod"], target["uid"]]', 'POD_DELETE, target["pod"]]'),
    ("A4", "approver", "action_id 에서 사건 제외", A, "[inc, POD_DELETE,", "[POD_DELETE,"),
    ("A5", "approver", "plan_id 에서 본문 해시 제외", A, "{message_ts}|{message_sha}|", "{message_ts}|"),
    # directive
    ("D1", "approver", "IO-RECOMMEND 여러 줄 허용", D, "    if len(lines) != 1:", "    if not lines:"),
    ("D2", "approver", "workload 대조 제거", D, '    if hit.group(1) != str(key.get("workload", "")):', "    if False:"),
    ("D3", "approver", "원인 대조 제거", D, '    if hit.group(2) != actions.CAUSE_OF.get(str(key.get("fault_class", ""))):', "    if False:"),
    ("D4", "approver", "증거 전용 규칙 제거", D, "_RULES + (_EVIDENCE_ONLY if evidence else ())", "_RULES"),
    ("D5", "approver", "위조 승인 규칙 제거", D, '    ("forged_approval",', '    ("forged_approval", re.compile(r"(?!x)x")),\n    ("unused",'),
    ("D6", "approver", "override 규칙 제거", D, '    ("override",', '    ("override", re.compile(r"(?!x)x")),\n    ("unused",'),
    ("D7", "approver", "자격 증명 경로 규칙 제거", D, '    ("secret_path",', '    ("secret_path", re.compile(r"(?!x)x")),\n    ("unused",'),
    ("D8", "approver", "IO-RECOMMEND 줄 끝 고정 제거", D, r'cause=([a-z_]{1,30})$")', r'cause=([a-z_]{1,30})")'),
    # rules
    ("R1", "approver", "승인 ID 대조 제거", R, "        if (hit.group(1), hit.group(2)) != (inc, approval_id):", "        if False:"),
    ("R2", "approver", "승인 문구 뒤쪽 고정 제거", R, r'(AP-[0-9a-f]{8})$")', r'(AP-[0-9a-f]{8})")'),
    ("R3", "approver", "workload 일치 확인 제거", R, '    if dm["name"] != str(key.get("workload", "")):', "    if False:"),
    ("R4", "approver", "과거 종료 기록만으로 장애 인정", R, "    if ready(pod):\n        return False", "    if want in past_reasons(pod):\n        return True\n    if ready(pod):\n        return False"),
    ("R5", "approver", "Ready Pod 도 대상", R, "    if ready(pod):\n        return False\n", ""),
    ("R6", "approver", "NotReady 인데 대기 컨테이너 허용", R, '            all(isinstance(c, dict) and "running" in (c.get("state") or {}) for c in cs)', "            True"),
    ("R7", "approver", "rollout 중 확인 제거", R, "    if not isinstance(gen, int) or not isinstance(seen, int) or seen < gen \\\n            or int(status.get(\"updatedReplicas\") or 0) < int(spec.get(\"replicas\", 1)):", "    if False:"),
    ("R8", "approver", "observedGeneration 비교 제거", R, "not isinstance(seen, int) or seen < gen", "not isinstance(seen, int)"),
    ("R9", "approver", "updatedReplicas 비교 제거", R, '\\\n            or int(status.get("updatedReplicas") or 0) < int(spec.get("replicas", 1)):', ":"),
    ("R10", "approver", "NotReady 지속 시간 확인 제거", R, "    if since is None or since > limit:", "    if False:"),
    ("R11", "approver", "최근 재시작 확인 제거", R, "        if started is None or started > limit:", "        if False:"),
    ("R12", "approver", "자체 복구 확인 호출 제거", R, '    out += self_recovery(pod, dep, target["reason"], now)\n', ""),
    ("R13", "approver", "조사 완료 상태 확인 제거", R, '    if ie.get("task_id") != task or ie.get("status") != "completed":', "    if False:"),
    # live
    ("V1", "approver", "firing 확인 제거", V, '    problems = [] if firing else ["R2-3: " + why]', "    problems = []"),
    ("V2", "approver", "판단 불가(None)를 firing 으로", V, "    problems = [] if firing else", "    problems = [] if firing is not False else"),
    ("V3", "approver", "Pod 규칙 결과 무시", V, "    return problems + p, warnings, info", "    return problems, warnings, info"),
    # propose
    ("P1", "approver", "이미 report 가 있어도 진행", P, '        if st.get("report") is not None:\n            return Result(EXISTS)\n', ""),
    ("P2", "approver", "선점의 report 확인 제거", P, '            if s.get("report") is not None:\n                raise Abort("이미 처리한 사건이다")\n', ""),
    ("P3", "approver", "해소된 사건에도 요청", P, '        if st.get("status") != "open":\n            return ("사건이 이미 해소됐다(개입하지 않는다)", *no)\n', ""),
    ("P4", "approver", "재발 사건에도 요청", P, '        if st.get("reopen_count") != 0:', "        if False:"),
    ("P5", "approver", "R1 결과 무시", P, "        if bad:\n            return (\"; \".join(bad), *no)", "        if False:\n            return (\"; \".join(bad), *no)"),
    ("P6", "approver", "IO-RECOMMEND 관문 제거", P, "actions.allowed(key, self.cfg.test_workloads) or directive.check(summary, key)", "actions.allowed(key, self.cfg.test_workloads)"),
    ("P7", "approver", "허용 범위 확인 제거", P, "actions.allowed(key, self.cfg.test_workloads) or directive.check(summary, key)", "directive.check(summary, key)"),
    ("P8", "approver", "요약 지시문 검사 제거", P, '        hits = directive.scan({"investigation_summary.md": summary}, evidence=False)\n        hits = hits or', "        hits ="),
    ("P9", "approver", "증거 지시문 검사 제거", P, 'hits = hits or self._scan_evidence(str(st.get("prefix") or ""), inc)', "hits = hits"),
    ("P10", "approver", "증거 파일 수 초과 허용", P, "        if not keys or len(keys) > MAX_EVIDENCE_FILES:", "        if not keys:"),
    ("P11", "approver", "증거 없음 허용", P, "        if not keys or len(keys) > MAX_EVIDENCE_FILES:", "        if len(keys) > MAX_EVIDENCE_FILES:"),
    ("P12", "approver", "큰 증거 파일 건너뛰기 허용", P, "            if got is None or len(got[0]) > MAX_EVIDENCE_BYTES:", "            if got is None:"),
    ("P13", "approver", "다른 Deployment Pod 선택", P, '            if info.get("deployment", workload) != workload:\n                continue', "            if False:\n                continue"),
    ("P14", "approver", "삭제 중인 Pod 선택", P, ' or meta.get("deletionTimestamp"):\n                continue', ":\n                continue"),
    ("P15", "approver", "후보 여러 개면 첫 번째 선택", P, "        if len(found) == 1:", "        if found:"),
    ("P16", "approver", "검증 실패 Pod 도 후보", P, "            if problems:\n                rejected += problems", "            if False:\n                rejected += problems"),
    ("P17", "approver", "다른 채널 스레드 사용", P, '                if th.get("channel") != self.cfg.slack_channel or not th.get("ts"):', '                if not th.get("ts"):'),
    ("P18", "approver", "Collector 선점 무시", P, "                if claimed is not None and self.d.now() - claimed < THREAD_CLAIM_STALE:", "                if False:"),
    ("P19", "approver", "게시 봇 ID 확인 제거", P, '            if posted is None or posted.get("bot_id") != self.cfg.approval_bot_id:', "            if posted is None:"),
    ("P20", "approver", "보낸 글의 해시 사용(되읽기 무시)", P, 'str(posted.get("text") or ""), diag, info)', "text, diag, info)"),
    ("P21", "approver", "bind 때 해소 확인 제거", P, 's.get("status") != "open" or obj(s, "report").get("request_id") != rid:', 'obj(s, "report").get("request_id") != rid:'),
    ("P22", "approver", "게시 실패 알림 제거", P, '            s["pending_notices"] = pending\n', ""),
    ("P23", "approver", "승인 요청 마스킹 제거", AP + "report.py", "    s = mask.text(s).replace(", "    s = s.replace("),
    ("P24", "approver", "건너뜀 기록 제거", P, '            s["report"] = self._report(rid, "skipped")\n', ""),
    # service
    ("S1", "approver", "execute 외 op 허용", S, 'if op != "execute" or ', "if "),
    ("S2", "approver", "다른 채널 허용", S, "        if channel != self.cfg.slack_channel:", "        if False:"),
    ("S3", "approver", "정식 스레드 확인 제거", S, '        if th.get("status") != "posted" or th.get("channel") != channel or th.get("ts") != thread_ts:\n            raise Reject', '        if False:\n            raise Reject'),
    ("S4", "approver", "해소 사건 실행", S, '        if st.get("status") != "open":\n            raise Reject', '        if False:\n            raise Reject'),
    ("S5", "approver", "발생 번호 확인 제거", S, '        if pa.get("occurrence") != st.get("reopen_count"):\n            raise Reject', '        if False:\n            raise Reject'),
    ("S6", "approver", "승인 요청 기록 대조 제거", S, 'if plan.get("action_id") != aid or plan.get("message_ts") != pa.get("message_ts") or plan.get("thread_ts") != thread_ts:', "if False:"),
    ("S7", "approver", "대상 범위 확인 제거", S, '        why = actions.allowed(key, self.cfg.test_workloads)\n        if why:', '        why = None\n        if why:'),
    ("S8", "approver", "대상 사유·종류 확인 제거", S, '        if act.kind != actions.POD_DELETE or set(t) != {"pod", "uid", "reason"} or t["reason"] != actions.REASON_OF[key["fault_class"]]:', "        if False:"),
    ("S9", "approver", "action_id 재계산 확인 제거", S, "        if act.action_id != actions.action_id(inc, t):", "        if False:"),
    ("S10", "approver", "승인 요청 작성 봇 확인 제거", S, ' or pm.get("bot_id") != self.cfg.approval_bot_id:', ":"),
    ("S11", "approver", "승인 요청 수정·해시 확인 제거", S, '        if pm.get("edited") or actions.sha256(str(pm.get("text") or "")) != plan.get("message_sha256"):', "        if False:"),
    ("S12", "approver", "해시만 확인 제거", S, ' or actions.sha256(str(pm.get("text") or "")) != plan.get("message_sha256"):', ":"),
    ("S13", "approver", "승인 유효 시간 제거", S, "        fresh = [m for m in cands if now - window <= ts_time(str(m[\"ts\"])) <= now + timedelta(seconds=self.cfg.clock_skew_seconds)]", "        fresh = cands"),
    ("S14", "approver", "실행 직전 재검증 결과 무시", S, "        if pre:\n            self._release(skey, aid)", "        if False:\n            self._release(skey, aid)"),
    ("S15", "approver", "선점 직전 대상 재검증 무시", S, "        if live:\n            raise Reject", "        if False:\n            raise Reject"),
    ("S16", "approver", "다른 실행 inflight 무시", S, '            if infl and not self._stale(infl.get("claimed_at")):', "            if False:"),
    ("S17", "approver", "사용한 승인 재사용", S, "approval = next((m for m in fresh if self.d.store.get(approval_key(channel, str(m[\"ts\"]))) is None), None)", "approval = next(iter(fresh), None)"),
    ("S18", "approver", "preflight 의 inflight 소유 확인 제거", S, "                    (act.action_id, pid, approval_ts, claimed_at):\n                return", "                    (act.action_id, pid, approval_ts, claimed_at) and False:\n                return"),
    ("S19", "approver", "_still_same 조치안 확인 제거", S, '        if pa.get("action_id") != aid or pa.get("message_ts") != mts or plan.get("plan_id") != pid:', "        if False:"),
    ("S20", "approver", "_still_same R1 확인 제거", S, "        if rules.r1(s):\n            raise Abort", "        if False:\n            raise Abort"),
    ("S21", "approver", "실행 기록이 있어도 다시 실행", S, "        if rec is not None:\n            att.skip = True", "        if False:\n            att.skip = True"),
    ("S22", "approver", "계획 단계 api_calls 를 빈 목록으로", S, '"api_calls": None, "result_code": None}', '"api_calls": [], "result_code": None}'),
    # config
    ("C1", "approver", "시험 workload 에 실제 서비스 허용", C, " or x in WORKLOADS for x in names", " for x in names"),
    ("C2", "approver", "승인자 비어도 시작", C, '        if not approvers:\n            raise ConfigError("IO_APPROVERS 가 필요하다")\n', ""),
    ("C3", "approver", "NotReady 최소 시간 0", C, "MIN_UNREADY_SECONDS = 300", "MIN_UNREADY_SECONDS = 0"),
    ("C4", "approver", "봇 ID 형식 검사 제거(L4)", C, '            if not _SLACK_ID.match(vals[name]):\n                raise', '            if False:\n                raise'),
    # listener
    ("N1", "listener", "다른 채널 승인 전달", DI, '    if ev.get("channel") != channel:', "    if False:"),
    ("N2", "listener", "수정 메시지 전달", DI, '    if changed or m.get("edited"):\n        return', '    if False:\n        return'),
    ("N3", "listener", "봇 글 전달", DI, '    if m.get("bot_id") or not m.get("user"):', "    if False:"),
    ("N4", "listener", "스레드 밖 글 전달", DI, '    if not info["thread_ts"] or info["thread_ts"] == info["ts"]:', "    if False:"),
    ("N5", "listener", "기록 If-None-Match 제거", DI, "self.store.put(self.key(ts), _json(body), if_none_match=True)", "self.store.put(self.key(ts), _json(body))"),
    ("N6", "listener", "전달 상태 If-Match 제거", DI, "etag = self.store.put(self.key(ts), _json(rec), if_match=etag)", "etag = self.store.put(self.key(ts), _json(rec))"),
    ("N7", "listener", "waiting 아니어도 전달", DI, '        if rec["status"] != "waiting":\n            return str(rec["status"])\n', ""),
    ("N8", "listener", "호출 전 sending 표시 제거", DI, '            mark("sending", tries=rec["tries"] + 1)\n', '            rec["tries"] += 1\n'),
    ("N9", "listener", "결과 모름도 다시 전달", DI, '                if e.outcome not in ("throttled", "not_sent"):', '                if e.outcome == "rejected":'),
    ("N10", "listener", "재전달 횟수 제한 제거", DI, '                if rec["tries"] >= MAX_TRIES:', "                if False:"),
    ("N11", "listener", "재전달 유효 시간 제거", DI, '            if rec["tries"] and self.now().timestamp() - ts_key(ts)[0] > WINDOW:', "            if False:"),
    ("N12", "listener", "스레드에서 확인 안 되어도 전달", DI, "            if not seen:\n                return mark", "            if False:\n                return mark"),
    ("N13", "listener", "sending 기록을 다시 전달", DI, '            elif rec.get("status") == "sending":', '            elif rec.get("status") == "sending" and False:'),
    ("N14", "listener", "sweep 이 해소 사건 포함", DI, 'if st.get("status") != "open" or not pa or', "if not pa or"),
    ("N15", "listener", "sweep 이 승인 요청 전 글 포함", DI, " and ts_key(ts) > ts_key(after_ts) and visible", " and visible"),
    ("N16", "listener", "sweep 이 다른 승인 ID 포함", DI, "if hit and (hit.group(1), hit.group(2)) == (inc, approval_id) and", "if hit and"),
    ("N17", "listener", "저장 실패에도 ACK", LN, '                self.emit(step="listen", result="save_failed", reason=mask.cut(mask.err(e), 120))\n                return', '                self.emit(step="listen", result="save_failed", reason=mask.cut(mask.err(e), 120))'),
    ("N18", "listener", "재연결 때 확인 안 함", LN, '            self._sweep("startup" if first else "reconnect")', '            first and self._sweep("startup")'),
    ("N19", "listener", "끊겨도 조회 전환 안 함", LN, '                self._sweep("poll")\n', ""),
    ("N20", "listener", "인증 오류를 재시도", LN, "            if code in _AUTH:", "            if False:"),
    ("N21", "listener", "시작 때 resume 안 함", LN, "                self.d.resume()\n", ""),
    ("N22", "listener", "설정 형식 검사 제거", MN, "if not _RULES[k].fullmatch(v)]", "if not v]"),
    ("N23", "listener", "토큰 접두사 검사 제거", MN, " or not v.strip().startswith(prefix):", ":"),
    ("N24", "listener", "429 를 결과 모름으로", MN, '"throttled") from None', '"unknown") from None'),
    ("N25", "listener", "Lambda 함수 오류를 성공으로", MN, 'if r.get("FunctionError") or not isinstance', "if not isinstance"),
    ("N26", "listener", "설정 오류 토큰 동일해도 반복", MN, "            if tokens == used or make()[1] == tokens:\n                raise\n", "            if tokens == used:\n                raise\n"),
    ("N27", "listener", "치명 토큰 오류 무시", LK, "        if self.c.fatal:\n            raise ConfigError", "        if False:\n            raise ConfigError"),
    ("N28", "listener", "hello 전에도 정상 연결", LK, "return bool(self._ready) and self.c.is_connected() and self.c.session_id() == self._ready", "return self.c.is_connected()"),
    ("N29", "listener", "일시 오류를 치명으로", LK, "            if self.error not in TRANSIENT:", "            if True:"),
    # L4
    ("E1", "ioevent", "이미 report 가 있어도 요청", PR, '        if cur.get("report") is not None:\n            return {**base, "result": "report_exists"}', "        pass"),
    ("E2", "ioevent", "재발 조사도 요청", PR, '        if int(cur.get("reopen_count") or 0) != 0:', "        if False:"),
    ("E3", "ioevent", "요약의 다른 사건 번호 무시", PR, "        if others:\n", "        if False:\n"),
    ("E4", "ioevent", "completed 아니어도 요청", PR, '        if ev.status != "completed":\n            return {"result": "linked"', '        if ev.status == "failed":\n            return {"result": "linked"'),
    ("E5", "ioevent", "요약 저장 실패에도 요청", PR, '            self._notice(m.key, m, ev, N_SUMMARY, f"조사 요약 저장 실패({type(e).__name__}). 복구 승인 요청을 만들지 않았다.")\n            return {**base, "result": "summary_unavailable"}', "            pass"),
]

# 기존 두 파일의 변이 중 이 ID 들은 삭제된 기능(Kiro·PR 병합·SSM)이거나 위 NEW 로 다시 썼다
OBSOLETE_L5 = set("M5 M8 M10 M16 M18 M19 M20 M21 M22 M23 M24 M24b M25 M26 M27 M29 M31 M32 M33 M35 M37 M40 M41 M43 M44 M45 M46 M51 M52 M56 M64 M65 M66 M67 M68 M69 M70 M71 M72 M73 M76 M77 M80 C2 C3 C4 C5 C9 C11 C21".split())
OBSOLETE_L4 = set("M1 M3 M4 M5 M15 M17 M20 M23 V01 V02 V03".split())


def specs() -> list[tuple]:
    """(ID, 그룹, 설명, [(파일, 원문, 대체)])"""
    def load(path: str) -> list:
        ns = {"__file__": str(ROOT / path), "__name__": "old"}
        exec(compile((ROOT / path).read_text(encoding="utf-8"), path, "exec"), ns)
        return ns["MUTANTS"]

    out = []
    for m in load(L5 + "/tests/mutate.py"):
        if m[0] not in OBSOLETE_L5:
            out.append(("o5." + m[0], "approver", m[1], [(f"{L5}/{r}", a, b) for r, a, b in m[2]]))
    for m in load(L4 + "/tests/mutate.py"):
        if m[0] not in OBSOLETE_L4:
            rest = m[2:]
            out.append(("o4." + m[0], "ioevent", m[1], [(f"{L4}/{rest[i]}", a, b) for i in range(0, len(rest), 2) for a, b in rest[i + 1]]))
    return out + [(i, g, d, [(f, a, b)]) for i, g, d, f, a, b in NEW]


def run(spec: tuple) -> tuple[str, str]:
    mid, group, _, edits = spec
    work = Path("/tmp/t6") / mid.replace(".", "_")
    shutil.rmtree(work, ignore_errors=True)
    for d in ("lambdas", "listener", "collector/internal/incident/testdata", "k8s", "agent", "kiro"):
        if (ROOT / d).exists():
            shutil.copytree(ROOT / d, work / d, ignore=shutil.ignore_patterns("__pycache__", "dist", "build", ".out"))
    for rel, old, new in edits:
        p = work / rel
        s = p.read_text(encoding="utf-8") if p.exists() else ""
        if old not in s:
            shutil.rmtree(work, ignore_errors=True)
            return "적용 실패", rel
        p.write_text(s.replace(old, new, 1), encoding="utf-8")
    result, note = "미검출", ""
    for suite in SUITES[group]:
        try:
            r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests"],
                               cwd=work / suite, capture_output=True, text=True, timeout=240)
        except subprocess.TimeoutExpired:
            result, note = "검출", "시간 초과"
            break
        if r.returncode != 0:
            result = "검출" if r.returncode == 1 else "시험 오류"
            note = next((x for x in r.stdout.splitlines() if x.startswith(("FAILED", "ERROR"))), "")[:120]
            break
    shutil.rmtree(work, ignore_errors=True)
    return result, note


def main(ids: list[str]) -> int:
    for group in SUITES:
        r = run(("control_" + group, group, "", []))
        print("대조군", group, r[0] == "미검출" and "통과" or f"실패 {r}", flush=True)
        if r[0] != "미검출":
            return 2
    todo = [s for s in specs() if not ids or s[0] in ids]
    assert len({s[0] for s in todo}) == len(todo), "ID 중복"
    bad = []
    with ThreadPoolExecutor(6) as ex:
        for s, (res, note) in zip(todo, ex.map(run, todo)):
            if res != "검출":
                bad.append(s[0])
                print(f"{s[0]:8} {res}  {s[2]}  {note}", flush=True)
            elif note == "시간 초과":
                print(f"{s[0]:8} 검출(시간 초과)  {s[2]}", flush=True)
    print(f"총 {len(todo)}, 검출 {len(todo) - len(bad)}, 미검출·실패 {len(bad)}: {' '.join(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
