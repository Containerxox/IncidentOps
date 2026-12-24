"""음성 대조: 핵심 안전장치를 하나씩 제거한 사본에서 시험이 실패하는지 확인한다(원본은 바꾸지 않는다).

사용(컨테이너 안, /src/lambdas/event_handler 에서): python tests/mutate.py [M1 M2 ...]
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]  # lambdas/event_handler
ROOT = HERE.parents[1]  # IncidentOps
WORK = Path("/tmp/l4mut")

# (ID, 설명, 파일, 바꿀 문자열 목록[(원문, 대체)])
MUTANTS = [
    ("M1", "report 선점 조건 제거(이미 있어도 덮어씀)", "ioevent/processor.py",
     [('            if st.get("report") is not None:\n                return False\n', ""),
      ('        if cur.get("report") is not None:\n            return {**base, "result": "report_exists"}', "        pass")]),
    ("M2", "상태 갱신에서 If-Match 제거", "ioevent/state.py",
     [("store.put(key, encode(st), if_match=obj[1])", "store.put(key, encode(st))")]),
    ("M3", "SSM 클라이언트 total_max_attempts → max_attempts", "ioevent/kiro.py",
     [('retries={"total_max_attempts": 1, "mode": "standard"}', 'retries={"max_attempts": 1, "mode": "standard"}')]),
    ("M4", "응답 시간 초과를 재전송", "ioevent/kiro.py",
     [("            return Result(UNCERTAIN, attempt, code=type(e).__name__)\n        except (EndpointConnectionError",
       "            last = type(e).__name__\n        except (EndpointConnectionError")]),
    ("M5", "5xx 를 재시도 대상으로", "ioevent/kiro.py",
     [("if code in _THROTTLE or status == 429:", "if code in _THROTTLE or status == 429 or status >= 500:")]),
    ("M6", "갱신 직전 incident_id 재확인 제거", "ioevent/processor.py",
     [('        if st.get("incident_id") != m.incident_id:\n            raise st_mod.Abort("사건이 바뀌었다(새 INC)")',
       "        pass")]),
    ("M7", "후보 여러 개를 허용(첫 번째 선택)", "ioevent/matching.py",
     [("    if len(cands) > 1:", "    if len(cands) > 99:")]),
    ("M8", "다른 조사가 연결된 사건에 연결 허용", "ioevent/matching.py",
     [('        if s.get("task_id") not in (None, ""):\n            return Match(CONFLICT', '        if False:\n            return Match(CONFLICT')]),
    ("M8b", "M8 + 갱신 직전 task_id 재확인 제거", "ioevent/matching.py",
     [('        if s.get("task_id") not in (None, ""):\n            return Match(CONFLICT', '        if False:\n            return Match(CONFLICT')],
     "ioevent/processor.py", [("        elif tid != ev.task_id:\n", "        elif False:\n")]),
    ("M9", "끝난 조사 상태를 진행 중으로 되돌림 허용", "ioevent/state.py",
     [("        if cur_final and not ev.final:\n            return False", "        pass")]),
    ("M10", "미매칭 게시 선점(If-None-Match) 제거", "ioevent/processor.py",
     [("return self.d.store.put(key, st_mod.encode(rec), if_none_match=True)", "return self.d.store.put(key, st_mod.encode(rec))")]),
    ("M11", "조사 요약 마스킹 제거", "ioevent/processor.py",
     [("mask.cut(summary, self.cfg.summary_max_chars)", "summary")]),
    ("M12", "L4 알림 ID 기록(중복 방지) 제거", "ioevent/state.py",
     [("    if nid in added or any(", "    if any(")]),
    ("M13", "403 을 '없음'으로", "ioevent/store.py",
     [('or status == 404:\n                return None', 'or status in (403, 404):\n                return None')]),
    ("M14", "Agent Space 확인 제거", "ioevent/processor.py",
     [("        if ev.agent_space_id != self.cfg.agent_space_id:", "        if False:")]),
    ("M15", "재발(reopen_count) 확인 제거", "ioevent/processor.py",
     [('        if int(cur.get("reopen_count") or 0) != 0:', "        if False:"),
      ('            if int(st.get("reopen_count") or 0) != 0:', "            if False:")]),
    ("M16", "웹훅 응답 ID 가 task_id 와 같지 않아도 근거로 사용", "ioevent/matching.py",
     [('if s.get("webhook_response_id") == ev.task_id]', 'if s.get("webhook_response_id")]')],
     "ioevent/processor.py", [('st.get("webhook_response_id") != ev.task_id', 'not st.get("webhook_response_id")')]),
    ("M17", "요약 조회 실패에도 Kiro 진행", "ioevent/processor.py",
     [('        except journal.SummaryUnavailable as e:\n            self._notice(m.key, m, ev, N_SUMMARY, f"{e.reason}. Kiro',
       '        except journal.SummaryUnavailable as e:\n            summary = ""\n        if False:\n            self._notice(m.key, m, ev, N_SUMMARY, f"Kiro')]),
    ("M18", "요약의 다른 INC 무시", "ioevent/processor.py", [("        if others:", "        if False:")]),
    ("M19", "조사 생성 시각(사건 이전) 확인 제거", "ioevent/matching.py",
     [("    return bool(ev.created_at and opened and", "    return False and bool(ev.created_at and opened and")]),
    ("M20", "SSM 뒤 기록 실패를 예외로 던짐(Lambda 재시도 유발)", "ioevent/processor.py",
     [('        except Exception as e:  # noqa: BLE001 - 기록 실패는', '        except ZeroDivisionError as e:  # noqa: BLE001 - 기록 실패는')]),
    ("M21", "최종 이벤트 전 미매칭 보고", "ioevent/processor.py", [("        if not ev.final:\n            # 이후", "        if False:\n            # 이후")]),
    ("M22", "요약 페이지 첫 페이지만 확인", "ioevent/journal.py",
     [("            if n >= MAX_PAGES:", "            if n >= 1:")]),
    ("M23", "SSM 확실한 실패에도 report=requested 유지", "ioevent/processor.py",
     [('                    rep["status"] = "failed"', '                    pass')]),
    ('R01', 'ref 1: Agent Space 검사 제거', 'ioevent/matching.py',
     [('    if task.get("agent_space_id") != agent_space_id or ev.agent_space_id != agent_space_id:', '    if False:')]),
    ('R02', 'ref 1: 작업 ID 검사 제거', 'ioevent/matching.py',
     [('    if task.get("task_id") != ev.task_id:\n        out.append("1:', '    if False:\n        out.append("1:')]),
    ('R03', 'ref 1: 작업 유형 검사 제거', 'ioevent/matching.py',
     [('    if task.get("task_type") != "INVESTIGATION":', '    if False:')]),
    ('R04', 'ref 2: 연결된 작업 검사 제거', 'ioevent/matching.py',
     [('    if task.get("primary_task_id") not in (None, "") or task.get("has_linked_tasks") is True:', '    if False:')]),
    ('R05', 'ref 3: system 검사 제거', 'ioevent/matching.py',
     [('    if task.get("reference_system") != reference_system:', '    if False:')]),
    ('R06', 'ref 3: 전체 일치 → 부분 일치', 'ioevent/matching.py',
     [('not INC_FULL_RE.fullmatch(ref)', 'not INC_FULL_RE.match(ref)')]),
    ('R07', 'ref 4: 제목 검사 제거', 'ioevent/matching.py',
     [('    if not str(task.get("title") or "").startswith(f"[{ref}] "):', '    if False:')]),
    ('R08', 'ref 5: 사건 열림 검사 제거', 'ioevent/matching.py',
     [('    if st.get("status") != "open":\n        out.append("5:', '    if False:\n        out.append("5:')]),
    ('R09', 'ref 5: 같은 INC 여러 개 허용', 'ioevent/matching.py',
     [('    if len(same) > 1:\n        return Match(CONFLICT, reason="같은 INC', '    if False:\n        return Match(CONFLICT, reason="같은 INC')]),
    ('R10', 'ref 6: 이미 연결된 조사 검사 제거', 'ioevent/matching.py',
     [('    if st.get("task_id") not in (None, ""):\n        out.append("6:', '    if False:\n        out.append("6:')]),
    ('R11', 'ref 6: 응답 ID 충돌 검사 제거', 'ioevent/matching.py',
     [('    if wr not in (None, "") and wr != ev.task_id:', '    if False:')]),
    ('R12', 'ref 7: 전송 횟수 1회 검사 제거', 'ioevent/matching.py',
     [('    if inv.get("attempts") != 1:', '    if False:')]),
    ('R13', 'ref 7: sent 검사 제거', 'ioevent/matching.py',
     [('    if inv.get("status") != "sent":', '    if False:')]),
    ('R14', 'ref 8: Webhook 전 생성 허용', 'ioevent/matching.py',
     [('        if created < sent - timedelta(seconds=skew_seconds):', '        if False:')]),
    ('R15', 'ref 8: 늦은 생성 허용', 'ioevent/matching.py',
     [('        if created > sent + timedelta(seconds=max_delay_seconds):', '        if False:')]),
    ('R16', 'ref 8: 이벤트 생성 시각 대조 제거', 'ioevent/matching.py',
     [('        if ev.created_at is not None and abs((ev.created_at - created).total_seconds()) > skew_seconds:', '        if False:')]),
    ('R17', 'ref 9: 설명 키 검사 제거', 'ioevent/matching.py',
     [('    if not isinstance(key_path, str) or not key_path or f"Incident {ref} key={key_path}" not in str(task.get("description") or ""):', '    if False:')]),
    ('R18', 'ref: 조회 실패를 연결로 처리(fail open)', 'ioevent/processor.py',
     [('            return matching.Match(matching.NONE, reason=f"reference 조회 실패({e.reason})")', '            task = {}')]),
    ('R19', 'ref: 선점 직전 재확인 제거', 'ioevent/processor.py',
     [('                if probs:\n                    raise st_mod.Abort("reference 조건이', '                if False:\n                    raise st_mod.Abort("reference 조건이')]),
    ('R20', 'ref: webhook_id 보다 먼저 조회', 'ioevent/processor.py',
     [('        if m.kind == matching.NONE and m.reference_allowed:', '        if m.kind != matching.CONFLICT and not m.newly_linked:')]),
    ('R21', 'linked: 알 수 없는 방법도 신뢰', 'ioevent/matching.py',
     [('        if s.get("match_method") not in TRUSTED_METHODS:', '        if False:')]),
    ('V01', '버전: DocumentVersion 전달 제거($DEFAULT 로 돌아감)', 'ioevent/kiro.py',
     [("DocumentName=document, DocumentVersion=document_version, Parameters=parameters", "DocumentName=document, Parameters=parameters")]),
    ('V02', '버전: $DEFAULT 허용', 'ioevent/config.py',
     [('if not re.fullmatch(r"[1-9][0-9]{0,8}", raw):', 'if not re.fullmatch(r"[1-9][0-9]{0,8}|\\$DEFAULT|\\$LATEST", raw):')]),
    ('V03', '버전: 형식 검사 제거', 'ioevent/config.py',
     [('if not re.fullmatch(r"[1-9][0-9]{0,8}", raw):', 'if not raw:')]),
]


def apply(spec) -> None:
    rest = list(spec[2:])
    while rest:
        rel, subs = rest[0], rest[1]
        rest = rest[2:]
        p = WORK / "lambdas/event_handler" / rel
        s = p.read_text(encoding="utf-8")
        for old, new in subs:
            if old not in s:
                raise SystemExit(f"{spec[0]}: 원문을 찾지 못함 in {rel}: {old[:60]!r}")
            s = s.replace(old, new, 1)
        p.write_text(s, encoding="utf-8")


def main(ids: list[str]) -> int:
    missed = []
    for spec in MUTANTS:
        if ids and spec[0] not in ids:
            continue
        shutil.rmtree(WORK, ignore_errors=True)
        shutil.copytree(HERE, WORK / "lambdas/event_handler", ignore=shutil.ignore_patterns("__pycache__", "build"))
        shutil.copytree(ROOT / "collector/internal/incident/testdata", WORK / "collector/internal/incident/testdata")
        apply(spec)
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests"],
                           cwd=WORK / "lambdas/event_handler", capture_output=True, text=True, timeout=600)
        tail = [line for line in r.stdout.splitlines() if line.startswith("FAILED")][:1]
        ok = r.returncode != 0
        print(f"{spec[0]:4} {'검출' if ok else '미검출'}  {spec[1]}  {tail[0][:110] if tail else ''}", flush=True)
        if not ok:
            missed.append(spec[0])
    print("미검출:", missed or "없음")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
