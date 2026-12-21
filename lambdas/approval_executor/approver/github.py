"""Approver GitHub App 으로 Config 저장소 PR 을 조회·승인 상태 기록·병합한다.

인증 [확인: GitHub 문서]
  - App JWT: RS256, iat = 지금-60초, exp = 지금+9분(최대 10분), iss = App ID 또는 Client ID.
  - Installation token: POST /app/installations/{id}/access_tokens. 1시간 유효. 이 저장소 하나와 필요한 권한만 요청해 범위를 줄인다
    (App 에 없는 권한은 받을 수 없다).
변경 요청(상태 기록, 병합)은 자동으로 다시 보내지 않는다. 결과를 모르면 http.Uncertain 을 그대로 돌려준다.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.parse
from typing import Any, Callable

from . import http, timeutil
from .audit import Trace

API = "https://api.github.com"
FILES_PER_PAGE = 100
MAX_FILE_PAGES = 30  # files API 는 최대 3,000개 [확인]
TOKEN_PERMISSIONS = {"contents": "write", "pull_requests": "write", "statuses": "write", "checks": "read", "metadata": "read"}


class GitHubError(Exception):
    pass


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def app_jwt(app_id: str, private_key_pem: str, now: float) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    header = {"alg": "RS256", "typ": "JWT"}
    payload = {"iat": int(now) - 60, "exp": int(now) + 540, "iss": app_id}
    signing = _b64(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        _b64(json.dumps(payload, separators=(",", ":")).encode())
    key = serialization.load_pem_private_key(private_key_pem.encode("ascii"), password=None)
    sig = key.sign(signing.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())  # type: ignore[union-attr,call-arg]
    return signing + "." + _b64(sig)


def app_secret(client: Any, secret_id: str) -> dict[str, str]:
    """Secrets Manager JSON: {"app_id"(또는 "client_id"), "installation_id", "private_key"}."""
    try:
        raw = json.loads(client.get_secret_value(SecretId=secret_id).get("SecretString") or "")
    except ValueError:
        raise GitHubError("GitHub App 비밀 형식 오류") from None
    app_id = str(raw.get("client_id") or raw.get("app_id") or "").strip()
    inst = str(raw.get("installation_id") or "").strip()
    key = str(raw.get("private_key") or "")
    if not app_id or not inst.isdigit() or "PRIVATE KEY" not in key:
        raise GitHubError("GitHub App 비밀에 필요한 값이 없다")
    return {"app_id": app_id, "installation_id": inst, "private_key": key}


def status_call(repo: str, sha: str, state: str) -> dict[str, Any]:
    """승인 상태 기록(success)·회수(failure) 요청의 기록 항목. 실제 요청도 이 path 를 그대로 쓴다."""
    return {"system": "github", "operation": "approval_status" if state == "success" else "approval_revoke", "method": "POST",
            "path": f"/repos/{repo}/statuses/{sha}", "condition": {"state": state}}


def merge_call(repo: str, number: int, sha: str) -> dict[str, Any]:
    """병합 요청의 기록 항목. condition.sha 는 요청에 넣은 승인된 head SHA 다."""
    return {"system": "github", "operation": "pr_merge", "method": "PUT", "path": f"/repos/{repo}/pulls/{number}/merge",
            "condition": {"sha": sha}}


class Client:
    def __init__(self, repo: str, secret: Callable[[], dict[str, str]], timeout: float = 15.0,
                 clock: Callable[[], float] = time.time, api: str = API) -> None:
        self.repo = repo
        self._secret_fn = secret
        self._timeout = timeout
        self._clock = clock
        self._api = api
        self._token: str | None = None
        self._token_until = 0.0
        self._login: str | None = None

    # ---- 인증 ----
    def _app(self) -> tuple[str, str]:
        """(App JWT, installation ID). 비밀 조회·키 해석 실패는 GitHubError 로 바꾼다(원인 문자열은 남기지 않는다)."""
        try:
            s = self._secret_fn()
            return app_jwt(s["app_id"], s["private_key"], self._clock()), s["installation_id"]
        except GitHubError:
            raise
        except Exception as e:  # noqa: BLE001
            raise GitHubError(f"GitHub App 인증 준비 실패({type(e).__name__})") from None

    def _auth(self) -> dict[str, str]:
        if self._token is None or self._clock() > self._token_until:
            jwt, inst = self._app()
            body = {"repositories": [self.repo.split("/", 1)[1]], "permissions": TOKEN_PERMISSIONS}
            try:
                r = http.call("POST", f"{self._api}/app/installations/{inst}/access_tokens",
                              headers=self._base({"Authorization": "Bearer " + jwt}), body=body, timeout=self._timeout)
            except http.TransportError as e:
                raise GitHubError(f"installation token: {e}") from None
            data = r.json()
            if r.status != 201 or not isinstance(data, dict) or not data.get("token"):
                raise GitHubError(f"installation token: HTTP {r.status}")
            self._token = str(data["token"])
            exp = timeutil.parse(str(data.get("expires_at") or ""))
            self._token_until = (exp.timestamp() if exp else self._clock() + 3600) - 300
        return self._base({"Authorization": "Bearer " + self._token})

    @staticmethod
    def _base(extra: dict[str, str]) -> dict[str, str]:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
             "User-Agent": "incidentops-approver"}
        h.update(extra)
        return h

    def _get(self, path: str, *, missing_ok: bool = False) -> Any:
        try:
            r = http.call("GET", self._api + path, headers=self._auth(), timeout=self._timeout)
        except http.TransportError as e:
            raise GitHubError(f"GET {path.split('?')[0]}: {e}") from None
        if missing_ok and r.status == 404:
            return None
        if r.status != 200:
            raise GitHubError(f"GET {path.split('?')[0]}: HTTP {r.status}")
        return r.json()

    def app_login(self) -> str:
        """이 App 이 만든 상태·병합의 작성자 login("<slug>[bot]"). GET /app(App JWT)으로 한 번만 읽는다."""
        if self._login is None:
            jwt, _ = self._app()
            try:
                r = http.call("GET", f"{self._api}/app", headers=self._base({"Authorization": "Bearer " + jwt}), timeout=self._timeout)
            except http.TransportError as e:
                raise GitHubError(f"GET /app: {e}") from None
            data = r.json()
            if r.status != 200 or not isinstance(data, dict) or not isinstance(data.get("slug"), str) or not data["slug"]:
                raise GitHubError(f"GET /app: HTTP {r.status}")
            self._login = data["slug"] + "[bot]"
        return self._login

    # ---- 조회 ----
    def pull(self, number: int) -> dict[str, Any]:
        data = self._get(f"/repos/{self.repo}/pulls/{number}")
        if not isinstance(data, dict):
            raise GitHubError("PR 응답 형식 오류")
        return data

    def files(self, number: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for page in range(1, MAX_FILE_PAGES + 1):
            data = self._get(f"/repos/{self.repo}/pulls/{number}/files?per_page={FILES_PER_PAGE}&page={page}")
            if not isinstance(data, list):
                raise GitHubError("files 응답 형식 오류")
            out.extend(f for f in data if isinstance(f, dict))
            if len(data) < FILES_PER_PAGE:
                return out
        raise GitHubError("변경 파일이 너무 많다")

    def tree(self, sha: str) -> dict[str, Any]:
        data = self._get(f"/repos/{self.repo}/git/trees/{sha}?recursive=1")
        if not isinstance(data, dict):
            raise GitHubError("tree 응답 형식 오류")
        return data

    def check_runs(self, sha: str, name: str) -> list[dict[str, Any]]:
        q = urllib.parse.urlencode({"check_name": name, "filter": "latest", "per_page": "100"})
        data = self._get(f"/repos/{self.repo}/commits/{sha}/check-runs?{q}")
        runs = data.get("check_runs") if isinstance(data, dict) else None
        if not isinstance(runs, list):
            raise GitHubError("check-runs 응답 형식 오류")
        return [r for r in runs if isinstance(r, dict)]

    def branch_sha(self, branch: str) -> str:
        data = self._get(f"/repos/{self.repo}/git/ref/heads/{urllib.parse.quote(branch, safe='')}")
        sha = ((data or {}).get("object") or {}).get("sha") if isinstance(data, dict) else None
        if not isinstance(sha, str) or len(sha) != 40:
            raise GitHubError("브랜치 응답 형식 오류")
        return sha

    def compare(self, base: str, head: str) -> dict[str, Any]:
        data = self._get(f"/repos/{self.repo}/compare/{base}...{head}?per_page=1")
        if not isinstance(data, dict):
            raise GitHubError("compare 응답 형식 오류")
        return {k: data.get(k) for k in ("status", "ahead_by", "behind_by", "merge_base_commit")}

    def content(self, path: str, ref: str) -> str | None:
        """ref 시점의 파일 내용(UTF-8). 없으면 None."""
        q = urllib.parse.quote(path, safe="/")
        data = self._get(f"/repos/{self.repo}/contents/{q}?ref={ref}", missing_ok=True)
        if data is None:
            return None
        if not isinstance(data, dict) or data.get("type") != "file" or data.get("encoding") != "base64":
            raise GitHubError("contents 응답 형식 오류(일반 파일이 아니다)")
        try:
            return base64.b64decode(str(data.get("content") or "")).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            raise GitHubError("contents 내용을 해석할 수 없다") from None

    def statuses(self, sha: str) -> list[dict[str, Any]]:
        """커밋 상태 목록(최신 순) [확인: 같은 context 는 최신 것이 유효]."""
        data = self._get(f"/repos/{self.repo}/commits/{sha}/statuses?per_page=100")
        if not isinstance(data, list):
            raise GitHubError("statuses 응답 형식 오류")
        return [x for x in data if isinstance(x, dict)]

    # ---- 변경(자동 재시도 없음. TransportError 를 호출자에게 그대로 넘긴다) ----
    def _change(self, call: dict[str, Any], body: dict[str, Any], trace: Trace) -> http.Response:
        def send() -> http.Response:
            try:
                headers = self._auth()
            except GitHubError as e:
                raise http.NotSent(str(e)) from None  # 인증 준비 실패: 변경 요청은 나가지 않았다
            return http.call(call["method"], self._api + call["path"], headers=headers, body=body, timeout=self._timeout)

        return trace.send(call, send)

    def set_status(self, sha: str, state: str, context: str, description: str, target_url: str | None,
                   trace: Trace) -> http.Response:
        body: dict[str, Any] = {"state": state, "context": context, "description": description[:140]}
        if target_url:
            body["target_url"] = target_url
        return self._change(status_call(self.repo, sha, state), body, trace)

    def merge(self, number: int, sha: str, title: str, trace: Trace) -> http.Response:
        # sha: head 가 이 값과 다르면 GitHub 가 409 로 거부한다 [확인]
        body = {"sha": sha, "merge_method": "merge", "commit_title": title[:200]}
        return self._change(merge_call(self.repo, number, sha), body, trace)
