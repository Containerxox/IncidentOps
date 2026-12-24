"""L9 전체 흐름 시험. python e2e.py <임시 폴더> [시나리오...]. 외부로 나갈 수 없는(internal) Docker 네트워크에서만 돈다."""
import json, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE, W = Path(__file__).resolve().parent, Path(sys.argv[1]).resolve()
IMG = (W / "image").read_text().strip()
PY = "python:3.14-slim"
TOKEN, ACCT = "fake-alert-token", "1234" * 3
SECRETS = ["env-plain-secret", "init-command-secret", "loki-secret-value", "pod-secret-value", "fake-hmac-secret", "fake-image-test", "fake-sa-token", TOKEN, ACCT]
HARD = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
URI = "s3://incidentops-evidence-yh/incidents/"


def sh(*a, ok=True):
    p = subprocess.run(a, capture_output=True, text=True, encoding="utf-8")
    if ok and p.returncode:
        raise RuntimeError(f"{a[:6]}: {p.stderr[-400:]}")
    return p.stdout + p.stderr if a[1] == "logs" else p.stdout.strip()


class Env:
    def __init__(self, name, owner="65532", **env):
        self.n, self.err, self.info = "io-l9-" + name, [], {}
        n = self.n
        self.clean()
        sh("docker", "network", "create", "--internal", n)
        sh("docker", "volume", "create", n)
        sh("docker", "run", "--rm", "-v", f"{n}:/v", "-v", f"{W}/pki:/pki:ro", PY, "sh", "-c",
           f"mkdir -p /v/io /v/sa && printf {TOKEN} >/v/io/collector-token && printf fake-sa-token >/v/sa/token && printf parking-guardian >/v/sa/namespace && cp /pki/ca.crt /v/sa/ca.crt"
           f" && chown -R 65532 /v/sa && chown -R {owner} /v/io && chmod 0400 /v/io/* /v/sa/* && chmod 0500 /v/io /v/sa")
        sh("docker", "run", "-d", "--name", n + "-f", "--network", n, "--network-alias", "fake", "--network-alias", "slack.com", "--network-alias", "webhook.fake",
           "--network-alias", "incidentops-evidence-yh.fake", "-v", f"{W}/pki:/pki:ro", "-v", f"{HERE}:/t:ro", PY, "python", "/t/fake.py")
        for _ in range(50):
            if "ready" in sh("docker", "logs", n + "-f"):
                break
            time.sleep(0.2)
        self.env = {"IO_BUCKET": "incidentops-evidence-yh", "IO_LOG_GROUP": "/g", "IO_SLACK_CHANNEL": "C0", "IO_WATCH_INTERVAL": "1s", "IO_PROMETHEUS_URL": "http://fake:9000",
                    "IO_LOKI_URL": "http://fake:9000", "AWS_ENDPOINT_URL": "http://fake:9000", "AWS_ACCESS_KEY_ID": "fake", "AWS_SECRET_ACCESS_KEY": "fake",
                    "AWS_EC2_METADATA_DISABLED": "true", "KUBERNETES_SERVICE_HOST": "fake", "KUBERNETES_SERVICE_PORT": "6443", **env}
        self.runs, self.log = 0, ""

    def start(self):
        self.runs += 1
        self.c = f"{self.n}-c{self.runs}"
        e = [x for k, v in self.env.items() for x in ("-e", f"{k}={v}")]
        sh("docker", "run", "-d", "--name", self.c, "--network", self.n, "--network-alias", "collector", *HARD, *e, "-v", f"{self.n}:/v:ro",
           "--mount", f"type=volume,src={self.n},dst=/etc/incidentops,volume-subpath=io,readonly",
           "--mount", f"type=volume,src={self.n},dst=/var/run/secrets/kubernetes.io/serviceaccount,volume-subpath=sa,readonly",
           "-v", f"{W}/pki/bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro", IMG)
        self.wait(lambda: self.http("GET", "http://collector:8080/healthz")[0] == 200, "healthz 200")

    def http(self, method, url, body=None, token=None):
        code = ("import sys,json,urllib.request as r,urllib.error as e\nm,u,b,t=json.loads(sys.argv[1])\n"
                "q=r.Request(u,method=m,data=b.encode() if b is not None else None,headers={'Authorization':'Bearer '+t} if t else {})\n"
                "try:\n p=r.urlopen(q,timeout=12);print(p.status);sys.stdout.write(p.read().decode())\n"
                "except e.HTTPError as x:print(x.code);sys.stdout.write(x.read().decode())\nexcept Exception as x:print(0);print(x)")
        out = sh("docker", "exec", self.n + "-f", "python", "-c", code, json.dumps([method, url, body, token]))
        s, _, b = out.partition("\n")
        return int(s or 0), b

    def ctl(self, **kw):
        self.http("POST", "http://localhost:9000/_ctl", json.dumps(kw))

    def state(self):
        return json.loads(self.http("GET", "http://localhost:9000/_state")[1])

    def alert(self, wl="inference-worker", fc="oom", token=TOKEN):
        a = {"status": "firing", "fingerprint": f"fp-{wl}-{fc}", "startsAt": "2026-12-21T00:10:00Z", "endsAt": "0001-01-01T00:00:00Z",
             "labels": {"alertname": "IO-" + fc, "severity": "critical", "incidentops": "true", "environment": "dev", "cluster": "pg-dev", "namespace": "parking-guardian", "workload": wl, "fault_class": fc}}
        return self.http("POST", "http://collector:8080/v1/alerts", json.dumps({"version": "4", "alerts": [a]}), token)[0]

    def wait(self, fn, what, t=40):
        end = time.time() + t
        while time.time() < end:
            if fn():
                return True
            time.sleep(0.3)
        self.err.append("시간 초과: " + what)
        return False

    def check(self, cond, what):
        if not cond:
            self.err.append(what)

    def inv(self):
        s = self.state()["s3"]
        k = [x for x in s if x.endswith("investigation.json")]
        return json.loads(s[k[0]]) if k else {}

    def steps(self):
        s = self.state()["s3"]
        return [json.loads(v).get("steps", {}) for k, v in s.items() if k.startswith("state/open/")]

    def stop(self, sig="TERM"):
        t = time.time()
        if sig == "KILL":
            sh("docker", "kill", self.c)
        else:
            sh("docker", "stop", "-t", "45", self.c)
        self.log += sh("docker", "logs", self.c)
        return time.time() - t, int(sh("docker", "inspect", self.c, "--format", "{{.State.ExitCode}}"))

    def clean(self):
        ids = sh("docker", "ps", "-aq", "--filter", f"name=^{self.n}-").split()
        if ids:
            sh("docker", "rm", "-f", *ids)
        sh("docker", "network", "rm", self.n, ok=False)
        sh("docker", "volume", "rm", self.n, ok=False)

    def leak(self):
        s = self.state()
        blob = json.dumps([s["s3"], s["hooks"], s["slack"], s["logs"]], ensure_ascii=False) + self.log
        for x in SECRETS:
            self.check(x not in blob, f"누출: {x[:6]}…")


def done(e):
    return lambda: any(x.get("investigation") in ("done", "failed") for x in e.steps()) and all("pending" not in x.values() for x in e.steps())


def normal():
    """T3 T5 T6 T7: 전체 흐름, 중복 알림, 완료 뒤 재시작."""
    e = Env("normal")
    e.start()
    e.check(e.alert(token="wrong") == 401, "틀린 토큰 401")
    e.check(e.alert(token=None) == 401, "토큰 없음 401")
    e.info["대기 메모리"] = mem(e.c)
    e.check(e.alert() == 200, "알림 200")
    e.wait(done(e), "단계 완료")
    s = e.state()
    ev = [k for k in s["s3"] if "/evidence/" in k]
    e.check(len(ev) >= 8 and any(k.endswith("manifest.json") for k in s["s3"]), f"증거 {ev}")
    e.check(len(s["hooks"]) == 1 and len(s["logs"]) == 1 and not s["slack"], "조사 1·요약 1·Slack 0")
    h = s["hooks"][0]
    m = re.search(r"s3://incidentops-evidence-yh/(incidents/\d{4}/\d\d/INC-001/)", h["description"])
    e.check(m and m[1] + "manifest.json" in s["s3"], "본문 경로가 실제 manifest 를 가리킨다")
    e.check(h["description"].index("INC-001") < h["description"].index("s3://") < h["description"].index("Highlights"), "본문 순서")
    e.check(e.inv().get("status") == "sent", "조사 기록 sent")
    for k in ("metrics_range", "pods", "logs"):
        body = next(v for x, v in s["s3"].items() if x.endswith(f"/evidence/{k}.json"))
        e.check({"metrics_range": '"throughput"', "pods": "initContainers", "logs": "(init)"}[k] in body, f"C4 증거 {k}")
    base = {k: s["count"].get(k) for k in ("prom", "prom_range", "loki", "kube_log")}
    puts = {k: v for k, v in s["puts"].items() if "/evidence/" in k or k.endswith("manifest.json")}

    def same(what):
        x = e.state()
        e.check({k: x["count"].get(k) for k in base} == base, what + ": 증거를 다시 수집했다")
        e.check({k: x["puts"][k] for k in puts} == puts and set(puts.values()) == {1}, what + ": 증거를 다시 썼다")
        e.check(len(x["hooks"]) == 1 and sum("investigation.json" in k for k in x["s3"]) == 1, what + ": 조사 요청 중복")
    for _ in range(3):
        e.check(e.alert() == 200, "중복 알림 200")
    time.sleep(3)
    same("중복 알림")
    t, rc = e.stop()
    e.check(rc == 0 and t < 10, f"종료 {t:.1f}s rc={rc}")
    e.info["대기 중 종료"] = f"{t:.1f}s"
    e.start()
    e.check(e.alert() == 200, "재시작 뒤 알림 200")
    time.sleep(3)
    same("재시작 뒤")
    e.stop()
    e.leak()
    return e


def term_evidence():
    """T8: 증거 수집 중 SIGTERM. 다음 실행이 이어서 하고 조사 요청은 1회."""
    e = Env("term", IO_SHUTDOWN_TIMEOUT="2s")
    e.ctl(loki_hold=6)
    e.start()
    e.alert()
    e.wait(lambda: e.state()["count"].get("loki"), "수집 시작")
    t, rc = e.stop()
    e.info["수집 중 종료"] = f"{t:.1f}s"
    e.check(t < 45 and rc == 0, f"종료 {t:.1f}s rc={rc}")
    s = e.state()
    e.check(not s["hooks"] and not any(k.endswith("manifest.json") for k in s["s3"]) and e.steps()[0].get("evidence") == "pending", "중단 시점: 요청 0, evidence pending")
    e.ctl(loki_hold=0)
    e.start()
    e.wait(done(e), "이어서 완료")
    s = e.state()
    e.check(len(s["hooks"]) == 1 and e.inv().get("status") == "sent", "이어서 조사 1회")
    e.check(all(v == 1 for k, v in s["puts"].items() if k.endswith("manifest.json")), "manifest 1회")
    e.stop()
    e.leak()
    return e


def term_webhook():
    """T8: 웹훅 응답을 기다리는 중 SIGTERM. 응답을 기록하고 끝나며 다시 보내지 않는다."""
    e = Env("termhook")
    e.ctl(webhook_hold=4)
    e.start()
    e.alert()
    e.wait(lambda: e.state()["hooks"], "웹훅 도착")
    t, rc = e.stop()
    e.check(rc == 0 and 1 < t < 45 and e.inv().get("status") == "sent", f"응답까지 기다림 {t:.1f}s {e.inv().get('status')}")
    e.start()
    e.alert()
    time.sleep(4)
    e.check(len(e.state()["hooks"]) == 1, "재전송 없음")
    e.stop()
    e.leak()
    return e


def kill_webhook():
    """요청을 보낸 뒤 결과를 모르고 강제 종료. 다시 보내지 않고 ambiguous 로 보고한다."""
    e = Env("kill", IO_CLAIM_STALE_AFTER="4s")
    e.ctl(webhook_hold=30)
    e.start()
    e.alert()
    e.wait(lambda: e.state()["hooks"], "웹훅 도착")
    e.stop("KILL")
    e.check(e.inv().get("status") == "claimed", "선점만 남음")
    e.ctl(webhook_hold=0)
    e.start()
    e.alert()
    e.wait(lambda: e.inv().get("status") == "ambiguous", "ambiguous 기록")
    e.wait(lambda: e.state()["slack"], "예외 보고")
    time.sleep(3)
    s = e.state()
    e.check(len(s["hooks"]) == 1 and len(s["slack"]) == 1 and URI in s["slack"][0]["text"], f"요청 {len(s['hooks'])} Slack {len(s['slack'])}")
    e.stop()
    e.leak()
    return e


def ambiguous():
    """웹훅 503: 처리됐을 수 있으므로 다시 보내지 않는다(중복 알림·재시작 뒤에도)."""
    e = Env("ambig")
    e.ctl(webhook_status=503)
    e.start()
    e.alert()
    e.wait(lambda: e.state()["slack"], "예외 보고")
    e.alert()
    e.stop()
    e.start()
    e.alert()
    time.sleep(4)
    s = e.state()
    e.check(e.inv().get("status") == "ambiguous" and len(s["hooks"]) == 1 and len(s["slack"]) == 1, f"{e.inv().get('status')} 요청 {len(s['hooks'])}")
    e.stop()
    e.leak()
    return e


def tls():
    """T9: 신뢰하지 않는 인증서에는 요청 본문을 보내지 않는다. (정상 인증서는 다른 시나리오에서 확인)"""
    e = Env("tls")
    e.ctl(webhook_url="https://webhook.fake:8443/hook")
    e.start()
    e.alert()
    e.wait(lambda: e.inv().get("status") not in (None, "claimed"), "결과 기록")
    s = e.state()
    e.check(not s["hooks"] and e.inv().get("status") != "sent", f"{e.inv().get('status')}")
    e.info["거부 결과"] = f"{e.inv().get('status')}, 시도 {e.inv().get('attempts')}"
    e.stop()
    e.leak()
    return e


def token_owner():
    """T5: 토큰 파일을 읽을 수 없으면(다른 사용자 소유 0400) 맞는 토큰도 거부한다. 읽지 못한다고 열리지 않는다."""
    e = Env("owner", owner="0")
    e.start()
    e.check(e.alert() == 401, "읽을 수 없으면 맞는 토큰도 401")
    e.check(not e.state()["s3"], "상태를 쓰지 않는다")
    e.stop()
    return e


def mem(c):
    """컨테이너 cgroup 의 anon(실제 사용)·peak(페이지 캐시 포함 최고)."""
    i = sh("docker", "inspect", c, "--format", "{{.Id}}")
    o = sh("docker", "run", "--rm", "-v", "/sys/fs/cgroup:/cg:ro", PY, "sh", "-c", f"d=$(find /cg -type d -name '*{i}*' | head -1); cat $d/memory.peak; grep '^anon ' $d/memory.stat")
    p, a = o.split("\n")[:2]
    return f"anon {int(a.split()[1]) / 2**20:.1f}MiB / peak {int(p) / 2**20:.1f}MiB"


def memory():
    """T13: 큰 로그(본 64KiB x2)를 가진 사건 10개를 한꺼번에."""
    e = Env("memory")
    e.ctl(big_logs=True)
    e.start()
    n = 0
    for fc in ("oom", "crash", "not-ready", "image-pull", "rollout-stalled"):
        for wl in ("inference-worker", "backend"):
            n += e.alert(wl, fc) == 200
    e.wait(lambda: len(e.state()["hooks"]) >= n and all("pending" not in x.values() for x in e.steps()), "사건 모두 완료", 90)
    e.check(n == 10 and len(e.state()["hooks"]) == 10, f"조사 {len(e.state()['hooks'])}/{n}")
    e.info["사건 10개 처리 뒤 메모리"] = mem(e.c)
    e.stop()
    e.leak()
    return e


def config():
    """T4: 필수 설정·Kubernetes 설정이 없으면 이유를 남기고 1로 끝난다."""
    class R:
        err, info = [], {}

        def clean(self):
            pass
    base = ["docker", "run", "--rm", "--network", "none", *HARD, "-e", "AWS_SECRET_ACCESS_KEY=conf-secret"]
    for name, env, want in (("필수 설정 없음", [], "IO_BUCKET"), ("Kubernetes 설정 없음", ["-e", "IO_BUCKET=b", "-e", "IO_LOG_GROUP=g", "-e", "IO_SLACK_CHANNEL=C0"], "no configuration"),
                            ("비밀 이름 자리에 토큰", ["-e", "IO_SECRET_SLACK_BOT=xoxb-conf-secret"], "비밀 이름")):
        p = subprocess.run([*base, *env, IMG], capture_output=True, text=True, encoding="utf-8")
        o = p.stdout + p.stderr
        if p.returncode != 1 or want not in o or "conf-secret" in o:
            R.err.append(f"{name}: rc={p.returncode} {o[-200:]}")
    return R()


ALL = [normal, term_evidence, term_webhook, kill_webhook, ambiguous, tls, token_owner, memory, config]


def one(f):
    try:
        e = f()
    except Exception as x:
        return f, [f"{type(x).__name__}: {x}"], {}, ""
    log = getattr(e, "log", "")
    e.clean()
    return f, e.err, e.info, log


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    fs = [f for f in ALL if not sys.argv[2:] or f.__name__ in sys.argv[2:]]
    bad = 0
    with ThreadPoolExecutor(3) as ex:
        for f, err, info, log in ex.map(one, fs):
            print("통과" if not err else "실패", f.__name__, "-", f.__doc__.split("\n")[0], info or "")
            for x in err:
                print("   -", x)
            if err:
                print("   " + "\n   ".join(log.splitlines()[-6:])[:1500])
            bad += bool(err)
    print(f"{len(fs) - bad}/{len(fs)}")
    sys.exit(bool(bad))
