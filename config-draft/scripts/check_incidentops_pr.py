"""PR 필수 검사(pr-check). main 에 있는 이 파일을 실행한다(PR 브랜치의 파일은 쓰지 않는다).

IncidentOps 복구 PR(head 가 incidentops/ 이거나 작성자가 IncidentOps App)은 다음을 모두 만족해야 통과한다.
  1. 바뀐 파일은 허용 목록의 1개, 바뀐 줄은 1줄, 바뀐 값은 대상 컨테이너의 resources.limits.memory 하나
  2. 최신 main 의 현재 값이 커밋 트레일러 IncidentOps-From 과 같다(그 사이 바뀌었으면 실패)
  3. 새 값은 IncidentOps-To 와 같고, main 의 Git 이력에서 현재 값 직전에 쓰던 값이다(복원만 허용)
  4. 현재 값 < 새 값 <= 상한, 새 값 >= requests.memory
  5. PR 의 커밋은 Bot 커밋이거나 main 을 합친 merge 커밋뿐이다
그 밖의 PR 은 검사 대상이 아니라고 알리고 통과한다.
INCIDENTOPS_APP_LOGIN(워크플로 env, 예: "<slug>[bot]")이 비어 있으면 모든 Bot PR 을 검사한다(닫힌 쪽으로 동작).
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import sys

import yaml

UNITS = {"Ki": 1024, "Mi": 1024**2, "Gi": 1024**3}
ALLOW = "pr-allow.json"


class Fail(Exception):
    pass


def git(repo: str, *args: str) -> str:
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if p.returncode:
        raise Fail(f"git {args[0]} 실패")
    return p.stdout.decode("utf-8", "replace")


def quantity(v: object) -> int:
    m = re.fullmatch(r"([1-9][0-9]*)(Ki|Mi|Gi)", str(v))
    if not m:
        raise Fail(f"메모리 값 형식이 아니다: {v}")
    return int(m[1]) * UNITS[m[2]]


def docs(text: str) -> list:
    try:
        return [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError:
        raise Fail("YAML 형식 오류") from None


def resources(items: list, deployment: str, container: str) -> dict:
    found = [c for d in items if isinstance(d, dict) and d.get("kind") == "Deployment" and (d.get("metadata") or {}).get("name") == deployment
             for c in d["spec"]["template"]["spec"]["containers"] if c.get("name") == container]
    if len(found) != 1:
        raise Fail("대상 Deployment·컨테이너가 하나가 아니다")
    return found[0].get("resources") or {}


def limit(items: list, deployment: str, container: str) -> str:
    v = (resources(items, deployment, container).get("limits") or {}).get("memory")
    if v is None:
        raise Fail("limits.memory 가 없다")
    return str(v)


def previous_value(repo: str, base: str, path: str, deployment: str, container: str, current: str) -> str:
    """main 이력에서 현재 값으로 바뀌기 직전에 쓰던 값."""
    for sha in git(repo, "log", "--format=%H", base, "--", path).split():
        try:
            v = limit(docs(git(repo, "show", f"{sha}:{path}")), deployment, container)
        except Fail:
            break
        if v != current:
            return v
    raise Fail("Git 이력에 직전 값이 없다")


def check(repo: str, base: str, head: str, head_ref: str, author_type: str, author_login: str = "", app_login: str = "") -> str:
    ours = author_type == "Bot" and (not app_login or author_login == app_login)
    if not head_ref.startswith("incidentops/") and not ours:
        return "검사 대상 아님(IncidentOps 가 아닌 일반 PR)"
    allow = json.loads(git(repo, "show", f"{base}:{ALLOW}"))
    names = git(repo, "diff", "--name-only", "--no-renames", f"{base}...{head}").split("\n")
    names = [n for n in names if n]
    if len(names) != 1 or names[0] not in allow:
        raise Fail(f"허용한 파일 1개만 바꿀 수 있다: {names}")
    path, rule = names[0], allow[names[0]]
    stat = git(repo, "diff", "--numstat", f"{base}...{head}").split()
    if stat[:2] != ["1", "1"]:
        raise Fail("정확히 한 줄만 바꿀 수 있다")

    trailers: dict[str, str] = {}
    for sha in git(repo, "rev-list", "--reverse", f"{base}..{head}").split():
        parents = git(repo, "show", "-s", "--format=%P", sha).split()
        if len(parents) == 2:
            if subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", parents[1], base]).returncode:
                raise Fail("main 이 아닌 곳을 합친 커밋이 있다")
            continue
        if "[bot]" not in git(repo, "show", "-s", "--format=%an", sha):
            raise Fail("사람이 추가한 커밋이 있다")
        for k, v in re.findall(r"^IncidentOps-(From|To): (\S+)$", git(repo, "show", "-s", "--format=%B", sha), re.M):
            if trailers.setdefault(k, v) != v:
                raise Fail("트레일러가 서로 다르다")
    if set(trailers) != {"From", "To"}:
        raise Fail("IncidentOps-From/To 트레일러가 없다")

    merge_base = git(repo, "merge-base", base, head).strip()
    dep, con = rule["deployment"], rule["container"]
    old, new = docs(git(repo, "show", f"{merge_base}:{path}")), docs(git(repo, "show", f"{head}:{path}"))
    current = limit(docs(git(repo, "show", f"{base}:{path}")), dep, con)
    proposed = limit(new, dep, con)
    if current != trailers["From"]:
        raise Fail(f"main 의 현재 값({current})이 PR 을 만들 때의 값({trailers['From']})과 다르다")
    if proposed != trailers["To"]:
        raise Fail("새 값이 IncidentOps-To 와 다르다")
    same = copy.deepcopy(new)
    resources(same, dep, con)["limits"]["memory"] = limit(old, dep, con)
    if same != old:
        raise Fail("limits.memory 밖의 내용이 바뀌었다")
    if proposed != previous_value(repo, base, path, dep, con, current):
        raise Fail("직전 값으로의 복원이 아니다")
    req = (resources(new, dep, con).get("requests") or {}).get("memory", "1Ki")
    if not (quantity(current) < quantity(proposed) <= quantity(rule["max"])) or quantity(proposed) < quantity(req):
        raise Fail("값의 범위를 벗어났다")
    return f"통과: {path} {dep}/{con} limits.memory {current} -> {proposed}"


def main() -> int:
    a = argparse.ArgumentParser()
    for n in ("repo", "base", "head", "head-ref", "author-type"):
        a.add_argument(f"--{n}", required=n != "repo", default=".")
    a.add_argument("--author-login", default="")
    a.add_argument("--app-login", default="")
    o = a.parse_args()
    try:
        print(check(o.repo, o.base, o.head, o.head_ref, o.author_type, o.author_login, o.app_login))
    except (Fail, KeyError, TypeError, ValueError) as e:
        print("실패:", e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
