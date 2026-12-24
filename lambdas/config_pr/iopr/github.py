"""IncidentOps GitHub App 으로 Config 저장소의 branch·commit·Draft PR 을 만들고 조회한다.

할 수 없게 만든 것: 병합, main(또는 incidentops/ 밖의 branch) 쓰기, ref 삭제. 함수가 없거나 호출 전에 막는다.
(권한 차원의 방어는 Ruleset 이다. 여기의 제한은 코드 실수를 막는 2차 장치다.)
변경 요청은 다시 보내지 않는다. 결과를 모르면 http.Uncertain 을 그대로 올린다(5xx 도 결과를 모르는 것으로 본다).
모든 요청은 trace 에 method·경로·상태·GitHub 요청 ID 를 남긴다. 헤더와 토큰은 남기지 않는다.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.parse
from typing import Any, Callable

from approver import http, timeutil

API = "https://api.github.com"
BRANCH_PREFIX = "incidentops/"
PERMISSIONS = {"contents": "write", "pull_requests": "write", "checks": "read", "metadata": "read"}


class GitHubError(Exception):
    """요청이 거절됐거나 응답을 해석할 수 없다(변경은 일어나지 않았다)."""


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def app_jwt(app_id: str, private_key_pem: str, now: float) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    signing = ".".join(_b64url(json.dumps(x, separators=(",", ":")).encode()) for x in (
        {"alg": "RS256", "typ": "JWT"}, {"iat": int(now) - 60, "exp": int(now) + 540, "iss": app_id}))
    key = serialization.load_pem_private_key(private_key_pem.encode("ascii"), password=None)
    return signing + "." + _b64url(key.sign(signing.encode("ascii"), padding.PKCS1v15(), hashes.SHA256()))  # type: ignore[union-attr,call-arg]


def app_secret(client: Any, secret_id: str) -> dict[str, str]:
    """Secrets Manager JSON: {"app_id"(또는 "client_id"), "installation_id", "private_key"}."""
    try:
        raw = json.loads(client.get_secret_value(SecretId=secret_id).get("SecretString") or "")
        app_id = str(raw.get("client_id") or raw.get("app_id") or "").strip()
        inst, key = str(raw.get("installation_id") or "").strip(), str(raw.get("private_key") or "")
    except Exception as e:  # noqa: BLE001 - 원인 문자열에 비밀이 섞이지 않게 종류만
        raise GitHubError(f"GitHub App 비밀을 읽을 수 없다({type(e).__name__})") from None
    if not app_id or not inst.isdigit() or "PRIVATE KEY" not in key:
        raise GitHubError("GitHub App 비밀에 필요한 값이 없다")
    return {"app_id": app_id, "installation_id": inst, "private_key": key}


class Client:
    def __init__(self, repo: str, secret: Callable[[], dict[str, str]], *, call: Callable[..., http.Response] = http.call,
                 clock: Callable[[], float] = time.time, timeout: float = 15.0) -> None:
        self.repo = repo
        self.owner = repo.split("/", 1)[0]
        self._secret_fn, self._call, self._clock, self._timeout = secret, call, clock, timeout
        self._token: str | None = None
        self._until = 0.0
        self.trace: list[dict[str, Any]] = []

    # ---- 인증·요청 ----
    def _jwt(self) -> tuple[str, str]:
        try:
            s = self._secret_fn()
            return app_jwt(s["app_id"], s["private_key"], self._clock()), s["installation_id"]
        except GitHubError:
            raise
        except Exception as e:  # noqa: BLE001
            raise GitHubError(f"GitHub App 인증 준비 실패({type(e).__name__})") from None

    def _send(self, method: str, path: str, token: str, body: Any = None) -> http.Response:
        rec: dict[str, Any] = {"at": timeutil.iso(timeutil.now()), "method": method, "path": path.split("?")[0]}
        self.trace.append(rec)
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "incidentops-config-pr", "Authorization": "Bearer " + token}
        try:
            r = self._call(method, API + path, headers=headers, body=body, timeout=self._timeout)
        except http.TransportError as e:
            rec["outcome"] = "not_sent" if isinstance(e, http.NotSent) else "uncertain"
            raise
        rec["status"] = r.status
        rid = {k.lower(): v for k, v in (r.headers or {}).items()}.get("x-github-request-id")
        if rid:
            rec["github_request_id"] = rid
        return r

    def _auth(self) -> str:
        if self._token is None or self._clock() > self._until:
            jwt, inst = self._jwt()
            try:
                r = self._send("POST", f"/app/installations/{inst}/access_tokens", jwt,
                               {"repositories": [self.repo.split("/", 1)[1]], "permissions": PERMISSIONS})
            except http.TransportError as e:
                raise http.NotSent(f"토큰 발급 실패({type(e).__name__})") from None
            data = r.json()
            if r.status != 201 or not isinstance(data, dict) or not data.get("token"):
                raise GitHubError(f"토큰 발급 실패: HTTP {r.status}")
            self._token = str(data["token"])
            exp = timeutil.parse(str(data.get("expires_at") or ""))
            self._until = (exp.timestamp() if exp else self._clock() + 3600) - 300
        return self._token

    def _get(self, path: str, *, missing_ok: bool = False) -> Any:
        try:
            r = self._send("GET", path, self._auth())
        except http.TransportError as e:
            raise GitHubError(f"GET 실패: {type(e).__name__}") from None
        if missing_ok and r.status == 404:
            return None
        if r.status != 200:
            raise GitHubError(f"GET {path.split('?')[0]}: HTTP {r.status}")
        return r.json()

    def _change(self, method: str, path: str, body: Any, expect: tuple[int, ...]) -> Any:
        r = self._send(method, path, self._auth(), body)
        if r.status >= 500:
            raise http.Uncertain(f"HTTP {r.status}")
        if r.status not in expect:
            raise GitHubError(f"{method} {path}: HTTP {r.status}")
        return r.json()

    # ---- 조회 ----
    def branch_sha(self, branch: str) -> str:
        d = self._get(f"/repos/{self.repo}/git/ref/heads/{urllib.parse.quote(branch, safe='/')}")
        sha = ((d or {}).get("object") or {}).get("sha") if isinstance(d, dict) else None
        if not isinstance(sha, str) or len(sha) != 40:
            raise GitHubError("branch 응답 형식 오류")
        return sha

    def content(self, path: str, ref: str) -> tuple[str, str] | None:
        """(본문, blob SHA). 없으면 None."""
        d = self._get(f"/repos/{self.repo}/contents/{urllib.parse.quote(path, safe='/')}?ref={ref}", missing_ok=True)
        if d is None:
            return None
        try:
            if d["type"] != "file" or d["encoding"] != "base64":
                raise ValueError
            return base64.b64decode(d["content"]).decode("utf-8"), str(d["sha"])
        except (KeyError, TypeError, ValueError):
            raise GitHubError("contents 응답 형식 오류") from None

    def commits(self, path: str, sha: str, per_page: int = 30) -> list[dict[str, Any]]:
        q = urllib.parse.urlencode({"path": path, "sha": sha, "per_page": per_page})
        d = self._get(f"/repos/{self.repo}/commits?{q}")
        if not isinstance(d, list):
            raise GitHubError("commits 응답 형식 오류")
        return d

    def pull(self, number: int) -> dict[str, Any]:
        d = self._get(f"/repos/{self.repo}/pulls/{number}")
        if not isinstance(d, dict):
            raise GitHubError("PR 응답 형식 오류")
        return d

    def find_pulls(self, branch: str) -> list[dict[str, Any]]:
        q = urllib.parse.urlencode({"head": f"{self.owner}:{branch}", "state": "all"})
        d = self._get(f"/repos/{self.repo}/pulls?{q}")
        if not isinstance(d, list):
            raise GitHubError("PR 목록 응답 형식 오류")
        return d

    def pull_commits(self, number: int) -> list[dict[str, Any]]:
        d = self._get(f"/repos/{self.repo}/pulls/{number}/commits?per_page=100")
        if not isinstance(d, list):
            raise GitHubError("PR commit 응답 형식 오류")
        return d

    def check_conclusion(self, sha: str, name: str) -> str:
        """success | failure | ... | pending | missing"""
        q = urllib.parse.urlencode({"check_name": name, "filter": "latest"})
        d = self._get(f"/repos/{self.repo}/commits/{sha}/check-runs?{q}")
        runs = d.get("check_runs") if isinstance(d, dict) else None
        if not isinstance(runs, list):
            raise GitHubError("check-runs 응답 형식 오류")
        if not runs:
            return "missing"
        if any(x.get("status") != "completed" for x in runs):
            return "pending"
        bad = [str(x.get("conclusion")) for x in runs if x.get("conclusion") != "success"]
        return bad[0] if bad else "success"

    # ---- 변경(incidentops/ branch 와 PR 만) ----
    @staticmethod
    def _own(branch: str) -> None:
        if not branch.startswith(BRANCH_PREFIX) or ".." in branch:
            raise GitHubError("incidentops/ 밖의 branch 는 바꾸지 않는다")

    def create_branch(self, branch: str, sha: str) -> None:
        self._own(branch)
        self._change("POST", f"/repos/{self.repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha}, (201,))

    def commit_file(self, branch: str, path: str, text: str, blob: str, message: str) -> str:
        self._own(branch)
        d = self._change("PUT", f"/repos/{self.repo}/contents/{urllib.parse.quote(path, safe='/')}",
                         {"branch": branch, "message": message, "sha": blob,
                          "content": base64.b64encode(text.encode("utf-8")).decode("ascii")}, (200, 201))
        sha = ((d or {}).get("commit") or {}).get("sha")
        if not isinstance(sha, str):
            raise http.Uncertain("commit 응답 형식 오류")
        return sha

    def create_draft_pull(self, branch: str, base: str, title: str, body: str) -> dict[str, Any]:
        self._own(branch)
        d = self._change("POST", f"/repos/{self.repo}/pulls",
                         {"head": branch, "base": base, "title": title, "body": body, "draft": True}, (201,))
        if not isinstance(d, dict) or not isinstance(d.get("number"), int):
            raise http.Uncertain("PR 응답 형식 오류")
        return d

    def comment(self, number: int, body: str) -> None:
        self._change("POST", f"/repos/{self.repo}/issues/{number}/comments", {"body": body}, (201,))

    def close_pull(self, number: int) -> None:
        self._change("PATCH", f"/repos/{self.repo}/pulls/{number}", {"state": "closed"}, (200,))
