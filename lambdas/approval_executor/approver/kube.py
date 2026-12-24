"""EKS API 호출: Pod·ReplicaSet·Deployment 조회, Pod UID 조건 삭제, Alertmanager 알림 조회(API 서버 서비스 프록시, 읽기 전용).

권한(EKS access entry -> RBAC, L6 에서 만든다)
  - parking-guardian 네임스페이스: pods get, list, delete / replicasets get / deployments get(apps)
  - monitoring 네임스페이스: services/proxy get, resourceNames = [ALERTMANAGER_SERVICE]
  Pod 의 소유 관계(Pod -> ReplicaSet -> Deployment)는 이름 규칙으로 추정하지 않고, 실제 객체를 조회해 이름·UID 를 대조한다.

인증: STS GetCallerIdentity 서명 URL(헤더 x-k8s-aws-id = 클러스터 이름 포함, 60초 서명)을 base64url(패딩 없음)로 감싸
"k8s-aws-v1." 을 붙인 토큰 [확인: aws-iam-authenticator]. 토큰은 15분 유효하므로 10분마다 새로 만든다. STS 에 직접 연결하지 않는다.
"""

from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.parse
from typing import Any, Callable

from . import config, http
from .audit import Trace

TOKEN_TTL = 600.0


class KubeError(Exception):
    pass


def eks_token(credentials: Any, cluster: str, region: str) -> str:
    from botocore.auth import SigV4QueryAuth
    from botocore.awsrequest import AWSRequest

    url = f"https://sts.{region}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
    req = AWSRequest(method="GET", url=url, headers={"x-k8s-aws-id": cluster})
    SigV4QueryAuth(credentials.get_frozen_credentials(), "sts", region, expires=60).add_auth(req)
    signed = req.prepare().url
    return "k8s-aws-v1." + base64.urlsafe_b64encode(signed.encode("utf-8")).decode("ascii").rstrip("=")


def delete_call(name: str, uid: str) -> dict[str, Any]:
    """Pod 삭제 요청의 기록 항목. 실제 요청도 이 path 를 그대로 쓴다."""
    return {"system": "kubernetes", "operation": "pod_delete", "method": "DELETE",
            "path": f"/api/v1/namespaces/{config.TARGET_NAMESPACE}/pods/{urllib.parse.quote(name, safe='')}", "condition": {"uid": uid}}


class Client:
    def __init__(self, endpoint: str, ca_pem: str, token: Callable[[], str], timeout: float = 10.0,
                 clock: Callable[[], float] = time.monotonic, context: ssl.SSLContext | None = None) -> None:
        self._endpoint = endpoint.rstrip("/")
        self._ctx = context or ssl.create_default_context(cadata=ca_pem)
        self._token_fn = token
        self._token: str | None = None
        self._token_at = 0.0
        self._timeout = timeout
        self._clock = clock

    def _headers(self) -> dict[str, str]:
        if self._token is None or self._clock() - self._token_at > TOKEN_TTL:
            try:
                self._token, self._token_at = self._token_fn(), self._clock()
            except Exception as e:  # noqa: BLE001 - 자격 증명 오류. 원인 문자열은 남기지 않는다
                raise KubeError(f"EKS 토큰 생성 실패({type(e).__name__})") from None
        return {"Authorization": "Bearer " + self._token, "Accept": "application/json"}

    def _call(self, method: str, path: str, body: Any = None) -> http.Response:
        return http.call(method, self._endpoint + path, headers=self._headers(), body=body, timeout=self._timeout,
                         context=self._ctx)

    def _read(self, path: str) -> Any:
        try:
            r = self._call("GET", path)
        except http.TransportError as e:
            raise KubeError(f"GET {path.split('?')[0]}: {e}") from None
        if r.status == 404:
            return None
        if r.status != 200:
            raise KubeError(f"GET {path.split('?')[0]}: HTTP {r.status}")
        data = r.json()
        if data is None:
            raise KubeError(f"GET {path.split('?')[0]}: 응답 형식 오류")
        return data

    def get_pod(self, name: str) -> dict[str, Any] | None:
        return self._read(f"/api/v1/namespaces/{config.TARGET_NAMESPACE}/pods/{urllib.parse.quote(name, safe='')}")

    def get_replicaset(self, name: str) -> dict[str, Any] | None:
        return self._read(f"/apis/apps/v1/namespaces/{config.TARGET_NAMESPACE}/replicasets/{urllib.parse.quote(name, safe='')}")

    def get_deployment(self, name: str) -> dict[str, Any] | None:
        return self._read(f"/apis/apps/v1/namespaces/{config.TARGET_NAMESPACE}/deployments/{urllib.parse.quote(name, safe='')}")

    def list_pods(self) -> list[dict[str, Any]]:
        data = self._read(f"/api/v1/namespaces/{config.TARGET_NAMESPACE}/pods?limit=500")
        if not isinstance(data, dict) or not isinstance(data.get("items"), list):
            raise KubeError("Pod 목록 응답 형식 오류")
        if (data.get("metadata") or {}).get("continue"):
            raise KubeError("Pod 가 너무 많다(목록이 잘렸다)")
        return [p for p in data["items"] if isinstance(p, dict)]

    def whoami(self) -> str:
        """API 서버가 보는 이 요청의 주체(SelfSubjectReview). 감사 표시용이며 실패하면 빈 문자열이다."""
        r = http.call("POST", self._endpoint + "/apis/authentication.k8s.io/v1/selfsubjectreviews", headers=self._headers(),
                      body={"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"}, timeout=self._timeout,
                      context=self._ctx)
        if r.status not in (200, 201):
            return ""
        data = r.json()
        user = ((data or {}).get("status") or {}).get("userInfo") or {}
        return str(user.get("username") or "")

    def delete_pod(self, name: str, uid: str, trace: Trace) -> http.Response:
        """UID 가 다르면 API 서버가 409 Conflict 로 거부한다 [확인: DeleteOptions.preconditions]. 자동 재시도 없음.

        User-Agent 에 Lambda 요청 ID 를 넣는다: 응답을 받지 못해도 EKS Audit Log 에서 이 요청을 찾을 수 있게 한다.
        """
        body = {"kind": "DeleteOptions", "apiVersion": "v1", "preconditions": {"uid": uid}}
        call = delete_call(name, uid)

        def send() -> http.Response:
            try:
                headers = self._headers()
            except KubeError as e:
                raise http.NotSent(str(e)) from None  # 인증 준비 실패: 삭제 요청은 나가지 않았다
            headers["User-Agent"] = "incidentops-approver" + (f"/{trace.executor.request_id}" if trace.executor.request_id else "")
            return http.call(call["method"], self._endpoint + call["path"], headers=headers, body=body, timeout=self._timeout,
                             context=self._ctx)

        return trace.send(call, send)

    def alerts(self, matchers: dict[str, str]) -> list[dict[str, Any]]:
        """Alertmanager GET /api/v2/alerts. 요청 대상(네임스페이스·서비스·경로)은 고정값만 쓴다."""
        q = [("active", "true"), ("silenced", "true"), ("inhibited", "true"), ("unprocessed", "true")]
        q += [("filter", f'{k}={json.dumps(v)}') for k, v in sorted(matchers.items())]
        path = (f"/api/v1/namespaces/{config.ALERTMANAGER_NAMESPACE}/services/{config.ALERTMANAGER_SERVICE}/proxy/"
                f"{config.ALERTMANAGER_ALERTS_PATH}?" + urllib.parse.urlencode(q))
        data = self._read(path)
        if not isinstance(data, list):
            raise KubeError("Alertmanager 응답 형식 오류")
        return [a for a in data if isinstance(a, dict)]
