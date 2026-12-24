"""L6 시험용: 조건부 쓰기 메모리 저장소, 가짜 GitHub(HTTP 계층), 메트릭 이력. 모두 합성 값이다."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import urllib.parse
from datetime import datetime, timedelta, timezone

from approver import http
from approver.store import Precondition

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
REPO = "example/config"
PATH = "apps/io-lab/deployment.yaml"
WL = "io-lab-oom"
INC = "INC-007"
TASK = "11111111-2222-4333-8444-555555555555"
SKEY = f"state/open/dev/pg-dev/parking-guardian/{WL}/oom.json"
PREFIX = f"incidents/2026/12/{INC}/"
BOT = "incidentops-lab[bot]"
TARGETS = json.dumps({WL: {"path": PATH, "deployment": WL, "container": "app", "argo_app": "io-lab", "max": "1Gi"}})
SUMMARY = ("## Root cause\nIO-REPORT-CAUSE: [추정] 최근 설정 변경으로 메모리 limit이 낮아졌습니다.\n"
           f"IO-CONFIG: cause=memory_limit_lowered workload={WL} container=app\n")
MI = 1024**2


def manifest(limit: str, request: str = "16Mi", extra: str = "") -> str:
    return f"""# 주석은 그대로 남아야 한다
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {WL}
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: app
          image: example.invalid/app:1   # 이미지
          resources:
            requests:
              memory: {request}
            limits:
              memory: {limit}
{extra}"""


class MemStore:
    def __init__(self) -> None:
        self.objs: dict[str, tuple[bytes, str]] = {}
        self._n = 0

    def get(self, key):
        return self.objs.get(key)

    def put(self, key, data, *, if_match=None, if_none_match=False, content_type="application/json"):
        cur = self.objs.get(key)
        if (if_none_match and cur) or (if_match and (not cur or cur[1] != if_match)):
            raise Precondition(key)
        self._n += 1
        self.objs[key] = (data, f'"{self._n}"')
        return self.objs[key][1]

    def list(self, prefix):
        return sorted(k for k in self.objs if k.startswith(prefix))

    def seed(self, key, value):
        data = value if isinstance(value, bytes) else (value.encode() if isinstance(value, str) else json.dumps(value).encode())
        self._n += 1
        self.objs[key] = (data, f'"{self._n}"')

    def json(self, key):
        return json.loads(self.objs[key][0])

    def events(self, inc=INC):
        return [self.json(k) for k in self.list(f"actions/pr/{inc}/events/")]

    def kinds(self, inc=INC):
        return sorted(e["kind"] for e in self.events(inc))


def sha(*parts: object) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()


class FakeGitHub:
    """main 의 커밋 목록(오래된 것부터)과 branch, PR, 검사를 가진다. __call__ 은 http.call 자리다."""

    def __init__(self) -> None:
        self.n = 0
        self.main: list[dict] = []
        self.branches: dict[str, dict] = {}
        self.pulls: dict[int, dict] = {}
        self.checks: dict[str, str] = {}
        self.log: list[tuple[str, str]] = []
        self.fail: dict[str, str] = {}  # "METHOD 경로 일부" -> uncertain | uncertain_after | not_sent | 500 | 422
        self.hook = None
        self.push({PATH: manifest("128Mi")}, "feat: 앱 추가", NOW - timedelta(days=3))
        self.push({PATH: manifest("32Mi")}, "chore: limit 낮춤", NOW - timedelta(hours=2))

    # ---- 시나리오 조작 ----
    def push(self, files, message, at=None) -> str:
        self.n += 1
        base = dict(self.main[-1]["files"]) if self.main else {}
        base.update(files)
        c = {"sha": sha("main", self.n), "files": base, "message": message, "at": (at or NOW).isoformat().replace("+00:00", "Z"),
             "touched": set(files)}
        self.main.append(c)
        return c["sha"]

    def commit_on(self, branch, author, path=PATH, text=None, parents=1) -> str:
        self.n += 1
        b = self.branches[branch]
        s = sha(branch, self.n)
        if text is not None:
            b["files"] = {**b["files"], path: text}
        b["commits"].append({"sha": s, "author": author, "parents": parents})
        b["head"] = s
        for p in self.pulls.values():
            if p["branch"] == branch:
                p["head"] = s
        return s

    def merge(self, number, by="operator") -> str:
        p = self.pulls[number]
        b = self.branches[p["branch"]]
        merged = self.push({PATH: b["files"][PATH]}, f"Merge #{number}")
        p.update(state="closed", merged=True, merged_by=by, merge_sha=merged)
        return merged

    def snapshot(self, ref):
        if ref in self.branches:
            return self.branches[ref]["files"]
        for c in self.main:
            if c["sha"] == ref:
                return c["files"]
        for b in self.branches.values():
            if b["head"] == ref:
                return b["files"]
        raise KeyError(ref)

    # ---- HTTP ----
    def __call__(self, method, url, *, headers, body=None, timeout=0):
        parts = urllib.parse.urlsplit(url)
        path = urllib.parse.unquote(parts.path)
        q = dict(urllib.parse.parse_qsl(parts.query))
        self.log.append((method, path))
        if self.hook:
            self.hook(method, path)
        mode = next((m for k, m in self.fail.items() if k.split(" ")[0] == method and k.split(" ")[1] in path), None)
        if mode == "uncertain":
            raise http.Uncertain("시간 초과")
        if mode == "not_sent":
            raise http.NotSent("연결 실패")
        if mode in ("500", "422"):
            return http.Response(int(mode), b"{}")
        status, data = self.route(method, path, q, body)
        if mode == "uncertain_after":  # 서버는 처리했지만 응답을 받지 못함
            raise http.Uncertain("응답 없음")
        return http.Response(status, json.dumps(data).encode(), {"X-GitHub-Request-Id": f"req-{len(self.log)}"})

    def route(self, method, path, q, body):
        if path.endswith("/access_tokens"):
            return 201, {"token": "ghs_" + "x" * 36, "expires_at": "2099-01-01T00:00:00Z"}
        p = path[len(f"/repos/{REPO}"):]
        if method == "GET":
            if p.startswith("/git/ref/heads/"):
                name = p[len("/git/ref/heads/"):]
                return 200, {"object": {"sha": self.main[-1]["sha"] if name == "main" else self.branches[name]["head"]}}
            if p.startswith("/contents/"):
                text = self.snapshot(q["ref"]).get(p[len("/contents/"):])
                if text is None:
                    return 404, {}
                return 200, {"type": "file", "encoding": "base64", "sha": sha(text), "content": base64.b64encode(text.encode()).decode()}
            if p == "/commits":
                upto = next(i for i, c in enumerate(self.main) if c["sha"] == q["sha"])
                return 200, [{"sha": c["sha"], "commit": {"message": c["message"], "committer": {"date": c["at"]}}}
                             for c in reversed(self.main[: upto + 1]) if q["path"] in c["touched"]]
            if p.endswith("/check-runs"):
                c = self.checks.get(p.split("/")[2])
                return 200, {"check_runs": [] if c is None else [{"status": "completed", "conclusion": c}]}
            if p == "/pulls":
                branch = q["head"].split(":", 1)[1]
                return 200, [self.pull_json(x) for x in self.pulls.values() if x["branch"] == branch]
            if p.endswith("/commits"):
                b = self.branches[self.pulls[int(p.split("/")[2])]["branch"]]
                return 200, [{"sha": c["sha"], "author": {"login": c["author"]}, "parents": [{}] * c["parents"]} for c in b["commits"]]
            if p.startswith("/pulls/"):
                return 200, self.pull_json(self.pulls[int(p.split("/")[2])])
        if method == "POST" and p == "/git/refs":
            name = body["ref"][len("refs/heads/"):]
            self.branches[name] = {"head": body["sha"], "files": dict(self.snapshot(body["sha"])), "commits": []}
            return 201, {}
        if method == "PUT" and p.startswith("/contents/"):
            b = body["branch"]
            s = self.commit_on(b, BOT, p[len("/contents/"):], base64.b64decode(body["content"]).decode())
            self.branches[b]["message"] = body["message"]
            return 200, {"commit": {"sha": s}}
        if method == "POST" and p == "/pulls":
            num = len(self.pulls) + 1
            self.pulls[num] = {"number": num, "branch": body["head"], "head": self.branches[body["head"]]["head"], "state": "open",
                               "merged": False, "draft": body["draft"], "title": body["title"], "body": body["body"], "comments": []}
            return 201, self.pull_json(self.pulls[num])
        if p.startswith("/issues/"):
            self.pulls[int(p.split("/")[2])]["comments"].append(body["body"])
            return 201, {}
        if method == "PATCH" and p.startswith("/pulls/"):
            self.pulls[int(p.split("/")[2])]["state"] = body["state"]
            return 200, {}
        return 404, {}

    def pull_json(self, x):
        return {"number": x["number"], "html_url": f"https://github.com/{REPO}/pull/{x['number']}", "state": x["state"],
                "merged": x["merged"], "draft": x["draft"], "title": x["title"], "head": {"sha": x["head"]}, "user": {"login": BOT},
                "created_at": NOW.isoformat(), "closed_at": NOW.isoformat() if x["state"] == "closed" else None,
                "merged_at": NOW.isoformat() if x["merged"] else None, "merged_by": {"login": x.get("merged_by")},
                "merge_commit_sha": x.get("merge_sha")}


def history(*, good_minutes=600, good_peak=71 * MI, good_limit=128 * MI, bad_limit=32 * MI, leak=False, good_oom=False,
            bad_oom=True, pressure=0, complete=True, cause=None):
    """limit 을 낮추기 전 Pod(good)과 낮춘 뒤 Pod(bad)의 24시간 이력."""
    step = 300
    end = NOW.timestamp()
    cause = cause or end - 7200
    good_t = [cause - step * i for i in range(good_minutes // 5, 0, -1)]
    bad_t = [cause + step * i for i in range(1, int((end - cause) // step) + 1)]

    def series(pod, points):
        return {"metric": {"pod": pod, "container": "app"}, "points": len(points), "values": [[t, str(v)] for t, v in points]}

    def used(i):
        return int(30 * MI + (good_peak - 30 * MI) * i / max(len(good_t) - 1, 1)) if leak else good_peak - (i % 3) * MI

    return {"complete": complete, "step_seconds": step, "window": "24h",
            "series": {
                "limit": [series("good", [(t, good_limit) for t in good_t]), series("bad", [(t, bad_limit) for t in bad_t])],
                "working_set": [series("good", [(t, used(i)) for i, t in enumerate(good_t)]),
                                series("bad", [(t, bad_limit - MI) for t in bad_t])],
                "oom": ([series("bad", [(t, 1) for t in bad_t])] if bad_oom else [])
                       + ([series("good", [(good_t[-1], 1)])] if good_oom else []),
                "node_memory_pressure": [{"metric": {}, "points": len(good_t), "values": [[t, str(pressure)] for t in good_t]}],
            }}


def state(**over):
    st = {"schema": 1, "incident_id": INC, "status": "open", "reopen_count": 0, "task_id": TASK, "prefix": PREFIX, "severity": "warning",
          "key": {"environment": "dev", "cluster": "pg-dev", "namespace": "parking-guardian", "workload": WL, "fault_class": "oom"},
          "thread": {"status": "posted", "ts": "1.000001", "channel": "C0INCIDENT"}, "notices": {}, "pending_notices": []}
    st.update(copy.deepcopy(over))
    return st


class Clock:
    def __init__(self) -> None:
        self.t = NOW

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += timedelta(**kw)
