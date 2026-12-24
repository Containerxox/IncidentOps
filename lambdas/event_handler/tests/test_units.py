"""마스킹(Go 와 같은 사례), 이벤트 해석, S3 오류 해석, 설정."""

from __future__ import annotations

import io

import pytest
from botocore.stub import Stubber
import boto3

from fakes import event
from ioevent import events, mask
from ioevent.config import Config, ConfigError
from ioevent.store import Precondition, S3Store, Unavailable

FAKE_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_ACCT = "1234" + "5678" + "9012"


# ---- 마스킹: collector/internal/mask/mask_test.go 와 같은 사례 ----
@pytest.mark.parametrize("raw,leaked", [
    ("X-Device-Key: 9f8e7d6c5b4a", "9f8e7d6c5b4a"),
    ('{"password": "hunter2!"}', "hunter2!"),
    ("token=abc.def.ghi&x=1", "abc.def.ghi"),
    ("Authorization: Bearer eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl", "c2lnbmF0dXJl"),
    ("key " + FAKE_KEY + " used", FAKE_KEY),
    ("postgresql://pguser:S3cret@db.internal:5432/pg", "S3cret"),
    ("https://hooks." + "slack.com/services/T000/B000/abcdef123", "abcdef123"),
    ("xox" + "b-1111-2222-abcd", "1111-2222-abcd"),
    ("gh" + "p_abcdefghijklmnopqrstuvwxyz0123", "abcdefghijklmnopqrstuvwxyz0123"),
    ("arn:aws:iam::" + FAKE_ACCT + ":role/x", FAKE_ACCT),
    ("queue https://sqs.ap-northeast-2.amazonaws.com/" + FAKE_ACCT + "/pg-dev-jobs.fifo", "pg-dev-jobs.fifo"),
    ("admin=admin.user@example.com", "admin.user@example.com"),
    ("-----BEGIN RSA " + "PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
])
def test_mask_removes_secrets(raw, leaked):
    assert leaked not in mask.text(raw)


def test_mask_keeps_diagnostics():
    s = "Back-off restarting failed container inference-worker; OOMKilled exitCode=137 restartCount=5 at 2026-12-19T03:00:00Z"
    assert mask.text(s) == s


@pytest.mark.parametrize("raw,want", [
    (FAKE_ACCT, "<acct>"), (FAKE_ACCT + "3", FAKE_ACCT + "3"), ("12345678901", "12345678901"),
    ("a" + FAKE_ACCT + "b", "a<acct>b"), (FAKE_ACCT + " " + FAKE_ACCT, "<acct> <acct>"),
    ("ecr " + FAKE_ACCT + ".dkr.ecr", "ecr <acct>.dkr.ecr"),
])
def test_mask_account_boundaries(raw, want):
    assert mask.text(raw) == want


def test_mask_value_recursive_and_copy():
    src = {"logs": ["password=abc"], "n": 3, "nested": {"m": "X-Device-Key=zz"}}
    out = mask.value(src)
    assert out == {"logs": ["password=<redacted>"], "n": 3, "nested": {"m": "X-Device-Key=<redacted>"}}
    assert src["logs"][0] == "password=abc"


def test_mask_cut_masks_before_cutting():
    s = "x" * 10 + " token=" + "s" * 30
    assert "sss" not in mask.cut(s, 25)


# ---- 이벤트 해석 ----
def test_parse_completed_event():
    ev = events.parse(event("COMPLETED"))
    assert ev and ev.status == "completed" and ev.final and ev.summary_record_id == "rec-1"
    assert ev.execution_id == "exec-1" and ev.created_at and ev.updated_at


def test_parse_optional_fields_absent():
    raw = event("FAILED", execution_id=None)
    ev = events.parse(raw)
    assert ev and ev.execution_id is None and ev.summary_record_id is None and ev.status == "failed"


@pytest.mark.parametrize("mutate", [
    lambda e: e.update(source="aws.other"),
    lambda e: e.update(detail=None),
    lambda e: e["detail"].update(version="2.0.0"),
    lambda e: e["detail"]["metadata"].pop("task_id"),
    lambda e: e["detail"]["metadata"].update(task_id="a/b"),
    lambda e: e["detail"]["metadata"].update(execution_id="x y"),
    lambda e: e["detail"]["data"].update(status="WEIRD"),
    lambda e: (e["detail"]["data"].pop("updated_at"), e.pop("time")),
])
def test_parse_rejects(mutate):
    raw = event("COMPLETED")
    mutate(raw)
    with pytest.raises(events.InvalidEvent):
        events.parse(raw)


def test_parse_ignores_mitigation():
    assert events.parse(event("COMPLETED", detail_type="Mitigation Completed")) is None


def test_parse_canceled_spelling():
    raw = event("CANCELLED")
    raw["detail"]["data"]["status"] = "CANCELED"
    assert events.parse(raw).status == "cancelled"


# ---- S3 오류 해석(Stubber: 실제 boto3 오류 형태) ----
def stub_store():
    c = boto3.client("s3", region_name="ap-northeast-2", aws_access_key_id="x", aws_secret_access_key="y")
    return S3Store(c, "bucket"), Stubber(c)


def test_s3_get_404_is_none_403_is_error():
    s, st = stub_store()
    st.add_client_error("get_object", "NoSuchKey", http_status_code=404)
    st.add_client_error("get_object", "AccessDenied", http_status_code=403)
    with st:
        assert s.get("k") is None
        with pytest.raises(Unavailable):
            s.get("k")


def test_s3_put_sends_conditions_and_maps_conflicts():
    s, st = stub_store()
    st.add_response("put_object", {"ETag": '"e2"'},
                    {"Bucket": "bucket", "Key": "k", "Body": b"{}", "ContentType": "application/json", "IfMatch": '"e1"'})
    st.add_response("put_object", {"ETag": '"e3"'},
                    {"Bucket": "bucket", "Key": "k", "Body": b"{}", "ContentType": "application/json", "IfNoneMatch": "*"})
    st.add_client_error("put_object", "PreconditionFailed", http_status_code=412)
    st.add_client_error("put_object", "ConditionalRequestConflict", http_status_code=409)
    st.add_client_error("put_object", "AccessDenied", http_status_code=403)
    st.add_client_error("put_object", "InternalError", http_status_code=500)
    with st:
        assert s.put("k", b"{}", if_match='"e1"') == '"e2"'
        assert s.put("k", b"{}", if_none_match=True) == '"e3"'
        for exc in (Precondition, Precondition, Unavailable, Unavailable):
            with pytest.raises(exc):
                s.put("k", b"{}", if_match='"e1"')
        st.assert_no_pending_responses()


def test_s3_get_reads_body_and_etag():
    s, st = stub_store()
    from botocore.response import StreamingBody
    st.add_response("get_object", {"Body": StreamingBody(io.BytesIO(b"{}"), 2), "ETag": '"e1"'},
                    {"Bucket": "bucket", "Key": "k"})
    with st:
        assert s.get("k") == (b"{}", '"e1"')


# ---- 설정 ----


# ---- 매칭 단위(갱신 직전 재확인과 별도로 각 겹을 시험한다) ----
def test_find_rejects_candidate_with_other_task():
    from fakes import incident_state
    from ioevent import matching
    ev = events.parse(event("COMPLETED"))
    st = incident_state(task_id="first-task", match_method="webhook_id")
    m = matching.find(ev, [("k", st)], 120)
    assert m.kind == matching.CONFLICT and m.key == ""


def test_find_strong_only_on_exact_webhook_id():
    from fakes import incident_state
    from ioevent import matching
    ev = events.parse(event("COMPLETED"))
    assert matching.find(ev, [("k", incident_state())], 120).kind == matching.STRONG
    assert matching.find(ev, [("k", incident_state(webhook_response_id="A1B2C3D4-TASK"))], 120).kind == matching.NONE
    assert matching.find(ev, [("k", incident_state(webhook_response_id=None, task_id="a1b2c3d4-task",
                                                   match_method="body"))], 120).kind == matching.NONE


def test_config_requires_values_and_limits():
    import base64

    ca = base64.b64encode(b"-----BEGIN CERTIFICATE-----\nx\n").decode()
    env = {"IO_BUCKET": "b", "IO_AGENT_SPACE_ID": "a", "IO_SLACK_CHANNEL": "C1", "IO_SLACK_TOKEN_SECRET": "incidentops/dev/slack-bot",
           "IO_EKS_CLUSTER": "pg-dev", "IO_EKS_ENDPOINT": "https://x.eks.amazonaws.com", "IO_EKS_CA_DATA": ca, "AWS_REGION": "ap-northeast-2"}
    assert Config.from_env(env).eks_cluster == "pg-dev"
    for k in env:
        with pytest.raises(ConfigError):
            Config.from_env({x: v for x, v in env.items() if x != k})
    with pytest.raises(ConfigError):
        Config.from_env({**env, "IO_EKS_ENDPOINT": "http://x"})
    with pytest.raises(ConfigError):
        Config.from_env({**env, "IO_SUMMARY_MAX_CHARS": "1"})
