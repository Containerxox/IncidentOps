"""외부 연결: S3·EKS·Slack·GitHub·L5. L5 의 HTTP·조회 코드를 그대로 쓰고, Kiro 권한에 맞게 범위만 줄인다.

비밀값은 쓸 때 Secrets Manager 에서 메모리로만 읽는다. 파일·로그·예외에 남기지 않는다.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any, Callable

from approver import github, http, kube, slack, timeutil

from .settings import ConfigError, Settings

_SECRET_CONFIG = {"AccessDeniedException", "ResourceNotFoundException", "InvalidRequestException", "InvalidParameterException", "DecryptionFailure"}


class CallError(Exception):
    """변경 호출의 결과가 성공이 아니다. outcome: rejected(서버가 거부) | not_sent | unknown."""

    def __init__(self, text: str, outcome: str) -> None:
        super().__init__(text)
        self.outcome = outcome


def _change(name: str, fn: Callable[[], http.Response], ok: tuple[int, ...]) -> dict[str, Any]:
    try:
        r = fn()
    except http.NotSent as e:
        raise CallError(f"{name}: {e}", "not_sent") from None
    except http.TransportError as e:
        raise CallError(f"{name}: {e}", "unknown") from None
    data = r.json()
    if r.status not in ok or not isinstance(data, dict):
        raise CallError(f"{name}: HTTP {r.status}", "unknown" if r.status >= 500 or r.status in ok else "rejected")
    return data


def slack_tokens(sm: Any, secret_id: str) -> tuple[str, str]:
    """Kiro Slack 비밀에서 (봇 토큰, App-level 토큰)을 읽는다. 형식: {"token":"xoxb-…","app_token":"xapp-…"}. 오류에 값을 넣지 않는다."""
    from botocore.exceptions import ClientError

    try:
        raw = sm.get_secret_value(SecretId=secret_id).get("SecretString") or ""
    except ClientError as e:
        code = str((e.response.get("Error") or {}).get("Code") or "")
        if code in _SECRET_CONFIG:
            raise ConfigError(f"Kiro Slack 비밀을 읽을 수 없다({code})") from None
        raise
    try:
        d = json.loads(raw)
    except ValueError:
        d = None
    if not isinstance(d, dict):
        raise ConfigError("Kiro Slack 비밀이 JSON 형식이 아니다")
    out = []
    for k, prefix in (("token", "xoxb-"), ("app_token", "xapp-")):
        v = d.get(k)
        if not isinstance(v, str) or not v.strip().startswith(prefix):
            raise ConfigError(f"Kiro Slack 비밀에 {k} 가 없거나 형식이 다르다")
        out.append(v.strip())
    return out[0], out[1]


class Slack(slack.Client):
    """Kiro 봇. 스레드 읽기(channels:history)와 보고서 게시(chat:write)만 쓴다."""

    def report(self, channel: str, text: str, thread_ts: str | None) -> str:
        body: dict[str, Any] = {"channel": channel, "text": text, "unfurl_links": False, "unfurl_media": False}
        if thread_ts:
            body["thread_ts"] = thread_ts
        try:
            headers = self._headers()
        except Exception as e:  # noqa: BLE001 - 토큰을 읽지 못했다: 게시 요청은 나가지 않았다
            raise CallError(f"Slack 토큰 준비 실패({type(e).__name__})", "not_sent") from None
        data = _change("chat.postMessage", lambda: http.call("POST", slack.API + "chat.postMessage", headers=headers, body=body, timeout=15), (200,))
        if data.get("ok") is not True or not data.get("ts"):
            raise CallError(f"chat.postMessage: {str(data.get('error', 'unknown'))[:60]}", "rejected" if data.get("ok") is False else "unknown")
        return str(data["ts"])


class GitHub(github.Client):
    """Kiro GitHub App. 토큰을 받을 때도 contents·pull_requests 쓰기로 범위를 줄인다. 병합·상태 기록은 하지 않는다."""

    PERMISSIONS = {"contents": "write", "pull_requests": "write", "metadata": "read"}
    BRANCH = "incidentops/"

    @staticmethod
    def _base(extra: dict[str, str]) -> dict[str, str]:
        return {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "incidentops-kiro", **extra}

    def _auth(self) -> dict[str, str]:
        if self._token is None or self._clock() > self._token_until:
            jwt, inst = self._app()
            body = {"repositories": [self.repo.split("/", 1)[1]], "permissions": self.PERMISSIONS}
            try:
                r = http.call("POST", f"{self._api}/app/installations/{inst}/access_tokens",
                              headers=self._base({"Authorization": "Bearer " + jwt}), body=body, timeout=self._timeout)
            except http.TransportError as e:
                raise github.GitHubError(f"installation token: {e}") from None
            data = r.json()
            if r.status != 201 or not isinstance(data, dict) or not data.get("token"):
                raise github.GitHubError(f"installation token: HTTP {r.status}")
            self._token = str(data["token"])
            exp = timeutil.parse(str(data.get("expires_at") or ""))
            self._token_until = (exp.timestamp() if exp else self._clock() + 3600) - 300
        return self._base({"Authorization": "Bearer " + self._token})

    def set_status(self, *a: Any, **kw: Any) -> Any:
        raise NotImplementedError("Kiro 는 승인 상태를 기록하지 않는다")

    def merge(self, *a: Any, **kw: Any) -> Any:
        raise NotImplementedError("Kiro 는 병합하지 않는다")

    def file(self, path: str, ref: str) -> tuple[str, str]:
        """(내용, blob sha)."""
        text = self.content(path, ref)
        data = self._get(f"/repos/{self.repo}/contents/{urllib.parse.quote(path, safe='/')}?ref={ref}")
        sha = data.get("sha") if isinstance(data, dict) else None
        if text is None or not isinstance(sha, str) or len(sha) != 40:
            raise github.GitHubError("Config 파일을 읽을 수 없다")
        return text, sha

    def branch_exists(self, branch: str) -> bool:
        return self._get(f"/repos/{self.repo}/git/ref/heads/{urllib.parse.quote(branch, safe='/')}", missing_ok=True) is not None

    def _write(self, method: str, path: str, body: dict[str, Any], ok: int) -> dict[str, Any]:
        def send() -> http.Response:
            try:
                headers = self._auth()
            except github.GitHubError as e:
                raise http.NotSent(str(e)) from None
            return http.call(method, self._api + path, headers=headers, body=body, timeout=self._timeout)

        return _change(f"{method} {path}", send, (ok,))

    def create_branch(self, branch: str, sha: str) -> dict[str, Any]:
        self._own(branch)
        return self._write("POST", f"/repos/{self.repo}/git/refs", {"ref": "refs/heads/" + branch, "sha": sha}, 201)

    def commit_file(self, branch: str, path: str, text: str, blob: str, message: str) -> str:
        import base64

        self._own(branch)
        d = self._write("PUT", f"/repos/{self.repo}/contents/{urllib.parse.quote(path, safe='/')}",
                        {"message": message, "content": base64.b64encode(text.encode("utf-8")).decode("ascii"), "sha": blob, "branch": branch}, 200)
        sha = (d.get("commit") or {}).get("sha")
        if not isinstance(sha, str) or len(sha) != 40:
            raise CallError("커밋 응답 형식 오류", "unknown")
        return sha

    def create_pr(self, branch: str, base: str, title: str, body: str) -> dict[str, Any]:
        self._own(branch)
        return self._write("POST", f"/repos/{self.repo}/pulls", {"title": title, "head": branch, "base": base, "body": body}, 201)

    def _own(self, branch: str) -> None:
        if not branch.startswith(self.BRANCH):
            raise CallError("Kiro 가 만든 브랜치에만 쓴다", "not_sent")


class Approver:
    """승인 실행 Lambda(L5) 호출. 이 클래스는 다시 보내지 않는다. 다시 보낼지는 호출하는 쪽이 outcome 으로 정한다."""

    def __init__(self, client: Any, function: str) -> None:
        self._c = client
        self._fn = function

    def invoke(self, payload: dict[str, str]) -> dict[str, Any]:
        from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError, NoCredentialsError

        try:
            r = self._c.invoke(FunctionName=self._fn, InvocationType="RequestResponse", Payload=json.dumps(payload).encode("utf-8"))
        except (EndpointConnectionError, ConnectTimeoutError, NoCredentialsError) as e:
            raise CallError(f"L5 연결 실패({type(e).__name__})", "not_sent") from None
        except ClientError as e:
            code = str((e.response.get("Error") or {}).get("Code") or "")
            status = int((e.response.get("ResponseMetadata") or {}).get("HTTPStatusCode") or 0)
            if status == 429 or code == "TooManyRequestsException":
                raise CallError("L5 가 다른 요청을 처리하는 중이다(429)", "throttled") from None
            raise CallError(f"L5 호출 오류({code or status})", "rejected" if 400 <= status < 500 else "unknown") from None
        except Exception as e:  # noqa: BLE001 - 시간 초과 등: 실행됐을 수 있다
            raise CallError(f"L5 응답 없음({type(e).__name__})", "unknown") from None
        try:
            data = json.loads(r["Payload"].read().decode("utf-8"))
        except Exception:  # noqa: BLE001
            data = None
        if r.get("FunctionError") or not isinstance(data, dict) or not isinstance(data.get("result"), str):
            raise CallError("L5 가 정상 응답을 주지 않았다", "unknown")
        return data


class Clients:
    """네트워크 연결은 처음 쓸 때 만든다."""

    def __init__(self, s: Settings) -> None:
        import boto3
        from botocore.config import Config

        from approver.store import S3Store

        sess = boto3.session.Session(region_name=s.region)
        read = Config(connect_timeout=5, read_timeout=20, retries={"total_max_attempts": 3, "mode": "standard"})
        once = Config(connect_timeout=5, read_timeout=150, retries={"total_max_attempts": 1})  # L5 제한 시간 120초보다 길게(V58)
        sm = sess.client("secretsmanager", config=read)
        self.store: Any = S3Store(sess.client("s3", config=read), s.bucket)
        self.slack: Any = Slack(lambda: slack.token_from_secret(sm, s.slack_token_secret))
        self.slack_tokens = lambda: slack_tokens(sm, s.slack_token_secret)
        self.github: Any = GitHub(s.github_repo, lambda: github.app_secret(sm, s.github_app_secret))
        try:
            self.kube: Any = kube.Client(s.eks_endpoint, s.ca_pem, lambda: kube.eks_token(sess.get_credentials(), s.eks_cluster, s.region))
        except (OSError, ValueError) as e:  # ssl.SSLError 는 OSError 다: CA 값이 인증서가 아니다
            raise ConfigError(f"설정 eks_ca_data 가 올바른 인증서가 아니다({type(e).__name__})") from None
        self.approver: Any = Approver(sess.client("lambda", config=once), s.approver_function)
