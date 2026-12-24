"""음성 대조: 안전장치를 하나씩 제거한 사본에서 시험이 실패하는지 확인한다(원본은 바꾸지 않는다).

사용(컨테이너 안, /src/lambdas/approval_executor 에서): python tests/mutate.py [M1 M2 ...]
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]  # lambdas/approval_executor
ROOT = HERE.parents[1]  # IncidentOps
WORK = Path("/tmp/l5mut")  # 변이마다 하위 폴더를 따로 쓴다(병렬 실행)
WORKERS = 6
S, R, A, K, G, H = ("approver/service.py", "approver/rules.py", "approver/actions.py", "approver/kube.py",
                    "approver/github.py", "approver/http.py")
MF, U = "approver/manifests.py", "approver/audit.py"

# (ID, 설명, [(파일, 원문, 대체)])
MUTANTS = [
    ("M1", "R1 match_method 확인 제거", [(R, '    if st.get("match_method") not in TRUSTED_MATCH_METHODS:', "    if False:")]),
    ("M1b", "R1 허용 방법에 body 추가", [(R, 'TRUSTED_MATCH_METHODS = ("webhook_id", "reference_id")', 'TRUSTED_MATCH_METHODS = ("webhook_id", "reference_id", "body")')]),
    ("M2", "R1 보고서 발생 번호 확인 제거", [(R, '    elif rep.get("occurrence") != st.get("reopen_count"):', "    elif False:")]),
    ("M3", "승인자 목록 확인 제거", [(R, '        if m.get("user") not in approvers:', "        if False:")]),
    ("M4", "봇 승인 거부 제거", [(R, '        if m.get("bot_id"):\n            notes.add("bot")', '        if False:\n            notes.add("bot")')]),
    ("M5", "승인 문구 workload 확인 제거", [(R, "        if hit.group(1) != workload:", "        if False:")]),
    ("M6", "수정된 승인 거부 제거", [(R, '        if m.get("edited"):\n            notes.add("edited")', '        if False:\n            notes.add("edited")')]),
    ("M7", "조치안·확인 메시지보다 앞선 승인 허용", [(R, '        if ts_key(str(m.get("ts", ""))) <= ts_key(after_ts):', "        if False:")]),
    ("M8", "승인 뒤 새 조치안 확인 제거", [(S, '        if rules.newer_plans(msgs, str(pa["message_ts"]), self.cfg.kiro_bot_id):', "        if False:")]),
    ("M9", "승인 유효 시간 확인 제거", [(S, '        fresh = [m for m in cands if now - window <= ts_time(str(m["ts"])) <= now + timedelta(seconds=self.cfg.clock_skew_seconds)]',
                                   "        fresh = list(cands)")]),
    ("M10", "등록 뒤 조치안 수정 확인 제거", [(S, '        if pm.get("edited") or actions.sha256(ptext) != plan.get("message_sha256"):', "        if False:")]),
    ("M11", "승인 소비 기록(If-None-Match·사전 확인) 제거", [
        (S, '        approval = next((m for m in fresh if self.d.store.get(approval_key(channel, str(m["ts"]))) is None), None)',
         "        approval = fresh[0] if fresh else None"),
        (S, '_json({**base_rec, "consumed_at": claimed_at}),\n                             if_none_match=True)',
         '_json({**base_rec, "consumed_at": claimed_at}),\n                             if_none_match=False)')]),
    ("M12", "실행 기록 1회 생성(If-None-Match·사전 확인) 제거", [
        (S, "        rec = self.d.store.get(action_key(inc, aid))\n        if rec is not None:", "        rec = None\n        if rec is not None:"),
        (S, '_json({**base_rec, "status": "executing"}), if_none_match=True)', '_json({**base_rec, "status": "executing"}), if_none_match=False)')]),
    ("M13", "선점 직전 조치안 버전 재확인 제거", [(S, '            self._still_same(s, inc, channel, thread_ts, aid, pid, str(pa["message_ts"]))', "            pass")]),
    ("M14", "실행 중 선점 확인 제거", [(S, '            if infl and not self._stale(infl.get("claimed_at")):\n                raise Abort("다른 실행이 진행 중이다")', "            pass")]),
    ("M15", "R4-2 Pod UID 확인 제거", [(R, '    if meta.get("name") != target["pod"] or meta.get("uid") != target["uid"]:', "    if False:")]),
    ("M16", "R4-3 Deployment 와 사건 workload 일치 확인 제거", [(R, '    if dm["name"] not in actions.deployments(key):', "    if False:")]),
    ("M16b", "R4-3 ReplicaSet 이름·UID 대조 제거", [(R, '    if rm.get("name") != ref["name"] or rm.get("uid") != ref["uid"] or rm.get("namespace") != config.TARGET_NAMESPACE:', "    if False:")]),
    ("M17", "R4-5 현재 장애 상태 확인 제거", [(R, '    if not current_fault(pod, target["reason"]):', "    if False:")]),
    ("M18", "firing 확인 제거", [(S, '        problems = [] if firing else ["R2-3: " + why]', "        problems = []")]),
    ("M19", "R3-2 head SHA 확인 제거", [(R, '    if head.get("sha") != target["head_sha"]:', "    if False:")]),
    ("M20", "R3-3 diff 해시 확인 제거", [(R, '    if files and actions.diff_hash(files) != target["diff_hash"]:', "    if False:")]),
    ("M21", "R3-4 허용 경로 확인 제거", [(R, "        if app is None:\n            out.append", "        if False:\n            out.append")]),
    ("M22", "R3-4 삭제·이름 변경 거부 제거", [(R, '        if f.get("status") not in ("added", "modified"):', "        if False:")]),
    ("M23", "R3-4 파일 모드 확인 제거", [(R, '        if mode != ("100644", "blob"):', "        if False:")]),
    ("M24", "R3-6 check-render 출처(App) 확인 제거", [(R, '    mine = [r for r in runs if (r.get("app") or {}).get("slug") == config.CHECK_RENDER_APP', "    mine = [r for r in runs if True")]),
    ("M24b", "R3-6 check-render 성공 확인 제거", [(R, '    elif any(r.get("status") != "completed" or r.get("conclusion") != "success" for r in mine):', "    elif False:")]),
    ("M25", "R3-5 PR 작성자 확인 제거", [(R, '    if user.get("login") != cfg.kiro_github_login or user.get("type") != "Bot":', "    if False:")]),
    ("M26", "R3-1 base main 확인 제거", [(R, '    if base.get("ref") != config.BASE_BRANCH or', '    if False and base.get("ref") != config.BASE_BRANCH or')]),
    ("M27", "R3-7 mergeable_state 확인 제거", [(R, '    if pr.get("mergeable_state") not in ("clean", "blocked"):', "    if False:")]),
    ("M28", "Pod 삭제 UID 조건 제거", [(K, ', "preconditions": {"uid": uid}}', "}")]),
    ("M29", "병합 sha 조건 제거", [(G, 'body = {"sha": sha, "merge_method"', 'body = {"merge_method"')]),
    ("M30", "결과 모름 뒤 삭제 재전송", [(S, '        except http.Uncertain as e:\n            return self._confirm_pod(act, f"삭제 응답 없음({e})")',
                                    '        except http.Uncertain as e:\n            try:\n                self.d.kube.delete_pod(name, uid, trace)\n            except http.TransportError:\n                pass\n            return self._confirm_pod(act, f"삭제 응답 없음({e})")')]),
    ("M31", "병합 실패 뒤 승인 상태 회수 제거", [(S, '        try:\n            r = self.d.github.set_status(act.target["head_sha"], "failure"',
                                         '        return out\n        try:\n            r = self.d.github.set_status(act.target["head_sha"], "failure"')]),
    ("M32", "조치 블록 둘 이상 거부 제거", [(A, "    if text.count(MARK) > 1:", "    if False:")]),
    ("M33", "본문·조치 블록 일치 확인 제거", [(S, '        out = actions.text_problems(text, act, str(key.get("workload", "")))', "        out = []")]),
    ("M34", "실행 요청 스레드 = 정식 스레드 확인 제거", [(S, '        if th.get("status") != "posted" or th.get("channel") != channel or th.get("ts") != thread_ts:', "        if False:")]),
    ("M35", "중복 보고서 등록 허용", [(S, '        raise Reject(f"이 보고는 무효다. {why}. 정식 스레드: {slack.link(channel, official)}", post_to=thread_ts)', '        return "reply", official')]),
    ("M36", "executed_at 을 끝난 시각으로", [(S, '"executed_at": rec.get("started_at") or rec.get("claimed_at")', '"executed_at": rec.get("finished_at")')]),
    ("M37", "확인 메시지 존재 확인 제거", [(S, '        if cm is None or cm.get("subtype") not in (None, "", "bot_message") or not cm.get("bot_id") or cm.get("edited"):', "        if False:")]),
    ("M38", "중단 판정(stale) 항상 참", [(S, "        return t is None or self.d.now() - t > timedelta(seconds=self.cfg.stale_seconds)", "        return True")]),
    ("M39", "스레드 색인 충돌 확인 제거", [(S, '        if cur.get("incident_id") != inc or cur.get("state_key") != skey:', "        if False:")]),
    ("M40", "Slack 표시 문자열 이스케이프 제거", [(S, '    return mask.cut(s, n).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")', "    return mask.cut(s, n)")]),
    ("M41", "보고서 등록 R1 확인 제거", [(S, '        bad = rules.r1(st)\n        if bad:\n            raise Reject("; ".join(bad), post_to=thread_ts)\n        rep = obj(st, "report")', '        rep = obj(st, "report")')]),
    ("M43", "보고서 작성자(Kiro 봇) 확인 제거", [(S, '        if msg.get("bot_id") != self.cfg.kiro_bot_id or msg.get("subtype")', '        if False and msg.get("bot_id") != self.cfg.kiro_bot_id or msg.get("subtype")')]),
    ("M44", "수정된 보고서 거부 제거", [(S, '        if msg.get("edited"):\n            raise Reject("보고서가', '        if False:\n            raise Reject("보고서가')]),
    ("M45", "보고 요청 ID 확인 제거", [(S, '        if rep.get("request_id") != req:', "        if False:")]),
    ("M46", "보고서 게시 시각 확인 제거", [(S, "        if opened is None or t < opened - skew or (requested is not None and t < requested - skew):", "        if False:")]),
    ("M47", "리디렉션 따라가기", [(H, "    handlers: list[Any] = [_NoRedirect()]", "    handlers: list[Any] = []")]),
    ("M48", "시간 초과를 '보내지 못함'으로 분류", [(H, '        raise Uncertain(f"응답 없음({type(reason).__name__})") from None', '        raise NotSent(f"응답 없음({type(reason).__name__})") from None'),
                                            (H, '        raise Uncertain(f"응답 없음({type(e).__name__})") from None', '        raise NotSent(f"응답 없음({type(e).__name__})") from None')]),
    ("M49", "unprocessed 알림을 firing 으로", [(R, '    active = [a for a in matched if str((a.get("status") or {}).get("state", "")) in ("active", "suppressed")]', "    active = list(matched)")]),
    ("M50", "알림 environment·cluster 대조 제거", [(R, '        if any(lb.get(k) not in (None, key.get(k)) for k in ("environment", "cluster")):', "        if False:")]),
    ("M51", "보고서 사건 번호 하나 확인 제거", [(S, "        if len(incs) != 1:", "        if not incs:")]),
    ("M52", "PR fork 확인 제거", [(R, '    if (head.get("repo") or {}).get("full_name") != cfg.github_repo:', "    if False:")]),
    # ---- 2026-12-20 보완: 소유 관계·현재 장애·startsAt·실행 직전 재검증·PR 관계·병합 직전 재확인·결과 분류 ----
    ("M53", "ReplicaSet 의 소유자가 Deployment 인지 확인 제거", [(R, '    if dref is None or dref.get("kind") != "Deployment" or dref.get("apiVersion") != "apps/v1" \\', '    if dref is None or False or dref.get("apiVersion") != "apps/v1" \\')]),
    ("M54", "Deployment 이름·UID 대조 제거", [(R, '    if dm.get("name") != dref["name"] or dm.get("uid") != dref["uid"] or dm.get("namespace") != config.TARGET_NAMESPACE:', "    if False:")]),
    ("M55", "Deployment selector 대조 제거", [(R, "    elif any(labels.get(k) != v for k, v in sel.items()):", "    elif False:")]),
    ("M56", "과거 종료 사유만으로 장애 인정", [(R, '        if _reason(cs.get("lastState"), "terminated") == want and w == "CrashLoopBackOff":', '        if _reason(cs.get("lastState"), "terminated") == want:')]),
    ("M57", "Ready Pod 도 장애로 인정", [(R, "    if ready(pod):\n        return False\n    if want", "    if False:\n        return False\n    if want")]),
    ("M58", "startsAt·fingerprint 대조 제거", [(R, '        if isinstance(rec, dict) and rec.get("status") == "firing" and _same_time(a.get("startsAt"), rec.get("starts_at")):', "        if True:")]),
    ("M59", "실행 직전 재검증 결과 무시", [(S, "        if pre:\n            self._release(skey, aid)", "        if False:\n            self._release(skey, aid)")]),
    ("M60", "실행 직전 S3 상태 재확인 제거", [(S, "                self._still_same(s, inc, channel, thread_ts, act.action_id, pid, mts)", "                pass")]),
    ("M61", "실행 직전 선점 소유 확인 제거", [(S, '            if (infl.get("action_id"), infl.get("plan_id")', '            if False and (infl.get("action_id"), infl.get("plan_id")')]),
    ("M62", "실행 직전 사용한 승인 유효성 확인 제거", [(S, '            if approval_ts not in {str(m.get("ts")) for m in fresh}:', "            if False:")]),
    ("M63", "실행 직전 실제 대상 재검증 제거", [(S, "            return self._verify_live(s, act)", '            return [], [], {"main_sha": self.d.github.branch_sha(config.BASE_BRANCH)}')]),
    ("M64", "PR-workload 관계 확인 결과 무시", [(S, "        return problems + p + rel, [], info", "        return problems + p, [], info")]),
    ("M65", "공유 이미지 변경 허용", [(MF, "                elif users != (wl,):", "                elif False:")]),
    ("M66", "patch 대상 확인 제거", [(MF, "            why = _target_problem(p, allowed, namespace)", "            why = None")]),
    ("M67", "다른 kustomization 항목 변경 허용", [(MF, '        if other:\n            out.append("R3-8: 자동 병합에서', '        if False:\n            out.append("R3-8: 자동 병합에서')]),
    ("M68", "허용 파일 하나 규칙 제거", [(MF, '    if names != [path] or files[0].get("status") != "modified":', "    if False:")]),
    ("M69", "workload 이미지 소유 확인 제거", [(MF, "                elif wl not in users:", "                elif False:")]),
    ("M70", "base 최신 포함 확인 제거", [(R, '    if cmp.get("behind_by") != 0 or cmp.get("status") != "ahead" or (cmp.get("merge_base_commit") or {}).get("sha") != main_sha:', "    if False:")]),
    ("M71", "병합 직전 재확인 제거", [(S, "        why = self._premerge(act, main_sha)", '        why = ""')]),
    ("M72", "병합 직전 main 변경 확인 제거", [(S, "            if not main_sha or gh.branch_sha(config.BASE_BRANCH) != main_sha:", "            if False:")]),
    ("M73", "승인 상태 작성자 확인 제거", [(S, '            if cur is None or cur.get("state") != "success" or (cur.get("creator") or {}).get("login") != login \\', '            if cur is None or cur.get("state") != "success" or False \\')]),
    ("M74", "결과 모름 + 그대로 -> 실패로 확정", [(S, '        return Outcome("uncertain", f"{why}. 조회 결과 Pod 가 아직 그대로다.', '        return Outcome("failed", f"{why}. 조회 결과 Pod 가 아직 그대로다.')]),
    ("M75", "결과 모름 + 사라짐 -> 실행 완료로 확정", [(S, '            return Outcome("uncertain", f"{why}. 조회 결과 Pod 가 삭제(교체)됐지만', '            return Outcome("executed", f"{why}. 조회 결과 Pod 가 삭제(교체)됐지만')]),
    ("M76", "병합 결과 모름 + 미병합 -> 실패로 확정", [(S, '        return self._revoked(act, Outcome("uncertain", f"{why}. 아직 병합되지 않았다.', '        return self._revoked(act, Outcome("failed", f"{why}. 아직 병합되지 않았다.')]),
    ("M77", "병합 주체(merged_by) 확인 제거", [(S, "            if by == login and", "            if True and")]),
    ("M78", "외부 변경(409)을 실패로 분류", [(S, '            return Outcome("external", "UID 가 달라', '            return Outcome("failed", "UID 가 달라')]),
    ("M79", "상태에 남은 결과로 기록 복구 제거", [(S, "            known = self._recorded_result(skey, aid)", "            known = None")]),
    ("M80", "병합 직전 재확인 실패 시 승인 상태 회수 제거", [(S, '            return self._revoked(act, Outcome("failed", f"병합 직전 재확인 실패: {why}. 병합하지 않았다", "precheck_failed"), trace)', '            return Outcome("failed", f"병합 직전 재확인 실패: {why}. 병합하지 않았다", "precheck_failed")')]),
    # ---- 2026-12-21 C3: 감사 기록 ----
    ("C1", "삭제 전 토큰 실패를 보내지 못함으로 바꾸지 않음", [(K, "                raise http.NotSent(str(e)) from None", "                raise")]),
    ("C2", "GitHub 변경 전 토큰 실패를 보내지 못함으로 바꾸지 않음", [(G, "                raise http.NotSent(str(e)) from None", "                raise")]),
    ("C3", "App 비밀 조회 오류를 감싸지 않음", [(G, "        except Exception as e:  # noqa: BLE001\n            raise GitHubError(f", "        except ZeroDivisionError as e:\n            raise GitHubError(f")]),
    ("C4", "승인 상태 5xx 뒤 회수 제거", [(S, "            if r.status >= 500:  # 서버 오류", "            if False:  # 서버 오류")]),
    ("C5", "회수 실패를 기록하지 않음", [(S, '        self._log("approval_revoke_failed", action=act.action_id[:12])\n', "")]),
    ("C6", "결과 기록 재시도 제거", [(U, "    for i in range(2):\n        if i:\n            sleep(random.uniform(0.05", "    for i in range(1):\n        if i:\n            sleep(random.uniform(0.05")]),
    ("C7", "저장됐는데 응답만 잃은 경우 확인 제거", [(U, "        if got[0] == data:", "        if False:")]),
    ("C8", "다른 실행이 바꾼 기록을 덮음", [(U, "        if got[1] != etag:\n            return False", "        if got[1] != etag:\n            store.put(key, data)\n            return False")]),
    ("C9", "상태에 api_calls 를 남기지 않음", [(S, '("result_code", "finished_at", "started_at", "api_calls", "approval_status") if k in rec}}', '("result_code",) if k in rec}}')]),
    ("C10", "중단된 실행의 api_calls 를 계획으로 채움", [(S, '"api_calls": (known or {}).get("api_calls"),', '"api_calls": (known or {}).get("api_calls") or rec.get("planned_calls"),')]),
    ("C11", "처음부터 api_calls 를 빈 목록으로 기록", [(S, '"planned_calls": planned, "api_calls": None', '"planned_calls": planned, "api_calls": []')]),
    ("C12", "반복 횟수 갱신의 If-Match 제거", [(U, "store.put(key, _json(cur), if_match=got[1])", "store.put(key, _json(cur))")]),
    ("C13", "첫 거부 기록의 If-None-Match 제거", [(U, "store.put(key, _json(body), if_none_match=True)", "store.put(key, _json(body))")]),
    ("C14", "같은 요청의 중복 집계 방지 제거", [(U, '            if ex.request_id and cur.get("last_request_id") == ex.request_id:', "            if False:")]),
    ("C15", "거부 기록 실패가 밖으로 나감", [(U, "    except (Unavailable, ValueError, KeyError, TypeError, AttributeError):", "    except ZeroDivisionError:")]),
    ("C16", "승인 소비 여부를 추측", [(S, '        att.stage, att.approval_consumed = "consume", None', '        att.stage, att.approval_consumed = "consume", False')]),
    ("C17", "실행 기록이 있는데 실행 안 함으로 남김", [(S, "        if att.skip or not att.incident_id:", "        if not att.incident_id:"), (S, "            if not e.retry:\n", "            if True:\n")]),
    ("C18", "보내지 못함을 응답으로 기록", [(U, '            rec["outcome"] = "not_sent"', '            rec["outcome"] = "response"')]),
    ("C19", "응답 식별자 형식 확인 제거", [(U, '    return v if isinstance(v, str) and pattern.match(v) else ""', '    return v if isinstance(v, str) else ""')]),
    ("C20", "실행 성공 문구에서 복구 확인 전 안내 제거", [(S, '        if rec["status"] == "executed":\n            notes.append(', '        if False:\n            notes.append('),
                                               ("approver/report.py", '"복구는 아직 확인 전입니다"', '""')]),
    ("C21", "병합 제목의 사건·조치 ID 제거", [(S, 'f"IncidentOps 승인 병합: {inc} PR #{n} (조치 {act.action_id[:12]})"', 'f"IncidentOps 승인 병합: PR #{n}"')]),
    ("C22", "User-Agent 의 요청 ID 제거", [(K, '(f"/{trace.executor.request_id}" if trace.executor.request_id else "")', '""')]),
    ("C23", "거부 사유 마스킹 제거", [(U, "timeutil.iso(now), mask.cut(reason, 500)", "timeutil.iso(now), reason[:500]")]),
    ("C24", "예상 못한 오류를 결과 모름으로 바꾸지 않음", [(U, '            raise http.Uncertain(f"예상 못한 오류({type(e).__name__})") from None', "            raise")]),
]


def apply(spec: tuple, work: Path) -> None:
    for rel, old, new in spec[2]:
        p = work / "lambdas/approval_executor" / rel
        s = p.read_text(encoding="utf-8")
        if old not in s:
            raise SystemExit(f"{spec[0]}: 원문을 찾지 못함 in {rel}: {old[:60]!r}")
        p.write_text(s.replace(old, new, 1), encoding="utf-8")


def run(spec: tuple) -> tuple[bool, str]:
    work = WORK / spec[0]
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(HERE, work / "lambdas/approval_executor", ignore=shutil.ignore_patterns("__pycache__", "build", ".out"))
    shutil.copytree(ROOT / "lambdas/event_handler/ioevent", work / "lambdas/event_handler/ioevent")
    shutil.copytree(ROOT / "collector/internal/incident/testdata", work / "collector/internal/incident/testdata")
    apply(spec, work)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests"],
                       cwd=work / "lambdas/approval_executor", capture_output=True, text=True, timeout=900)
    shutil.rmtree(work, ignore_errors=True)
    tail = [line for line in r.stdout.splitlines() if line.startswith("FAILED")][:1]
    return r.returncode == 0, tail[0][:110] if tail else (r.stdout[-200:] if r.returncode not in (0, 1) else "")


def main(ids: list[str]) -> int:
    ok, why = run(("control", "변경 없음", []))
    print("대조군(변경 없음):", "통과" if ok else "실패 " + why, flush=True)
    if not ok:
        return 1
    specs = [m for m in MUTANTS if not ids or m[0] in ids]
    missed = []
    with ThreadPoolExecutor(WORKERS) as ex:
        for spec, (passed, tail) in zip(specs, ex.map(run, specs)):
            print(f"{spec[0]:5} {'미검출' if passed else '검출'}  {spec[1]}  {tail}", flush=True)
            if passed:
                missed.append(spec[0])
    print(f"{len(specs)}개 중 미검출:", missed or "없음")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
