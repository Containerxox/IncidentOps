#!/bin/bash
# IncidentOps Kiro 호스트(EC2, Amazon Linux 2023) 설치. root 로 실행한다. 다시 실행해도 된다(업데이트 겸용).
#   커밋 SHA 를 지정해 받은 저장소에서: sudo bash kiro/install.sh
# 비밀값은 다루지 않는다. Kiro 로그인과 /etc/incidentops/kiro.json 작성은 사람이 한다(마지막 안내 참고).
set -euo pipefail

KIRO_CLI_VERSION=2.37.1
CREW_VERSION=0.16.1
SRC="$(cd "$(dirname "$0")" && pwd)"
L5="$SRC/../lambdas/approval_executor/approver"
APP=/opt/incidentops
DATA=/var/lib/iokiro
ONLY_BASE="${1:-}" # --base: Crew 설치와 서비스 시작을 뺀다(로컬 시험용)

[ "$(id -u)" = 0 ] || { echo "root 로 실행한다" >&2; exit 1; }
[ -d "$L5" ] || { echo "승인 실행 Lambda 코드(approver)가 없다: 저장소 전체를 받는다" >&2; exit 1; }

dnf -q -y install python3.14 iptables-nft util-linux shadow-utils findutils openssl tar gzip unzip >/dev/null

# 1. 사용자: kiro = AI 실행, iokiro = AWS·Slack·GitHub 접근. sudo 권한은 둘 다 없다
id kiro >/dev/null 2>&1 || useradd --create-home --shell /bin/bash kiro
id iokiro >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /sbin/nologin iokiro
chmod 700 /home/kiro

# 2. 코드: root 소유. 두 사용자 모두 고칠 수 없다. approver 는 L5 의 검사 코드를 그대로 쓴다
install -d -m 755 "$APP" "$APP/bin" "$APP/agent"
rm -rf "$APP/iokiro" "$APP/approver"
cp -r "$SRC/iokiro" "$L5" "$APP/"
find "$APP/iokiro" "$APP/approver" -name __pycache__ -prune -exec rm -rf {} +
install -m 755 "$SRC"/bin/io-* "$APP/bin/"
[ -x "$APP/venv/bin/python" ] || python3.14 -m venv "$APP/venv"
"$APP/venv/bin/pip" -q --disable-pip-version-check install --no-cache-dir --only-binary=:all: -r "$SRC/requirements.txt"
"$APP/bin/io-agent" "$SRC/crew/agent.json" "$SRC/prompts/reporter.md" > "$APP/agent/incidentops-reporter.json"
chown -R root:root "$APP"
chmod -R go-w,a+rX "$APP"

# 3. 자료 폴더. current 는 kiro 가 읽기만, hook 은 kiro 가 쓰고 iokiro 가 읽는다. 나머지는 iokiro 만
install -d -o root -g root -m 755 "$DATA"
install -d -o iokiro -g kiro -m 2750 "$DATA/current"
install -d -o kiro -g iokiro -m 2750 "$DATA/hook"
install -d -o iokiro -g iokiro -m 700 "$DATA/done" "$DATA/audit" "$DATA/state"
install -d -o root -g iokiro -m 750 /etc/incidentops

# 4. Agent 설정(권한 + 지침): 실행 전에 설치본과 다시 비교한다(launch.py)
install -d -o kiro -g kiro -m 700 /home/kiro/.kiro /home/kiro/.kiro/agents /home/kiro/.kiro/settings
install -o root -g root -m 644 "$APP/agent/incidentops-reporter.json" /home/kiro/.kiro/agents/

# 5. 서비스. AI 사용자의 인스턴스 역할 접근 차단을 Crew 설치보다 먼저 켠다
# 예전 1분 타이머가 남아 있으면 지운다(Socket Mode 서비스로 대체됨)
OLD=incidentops-approvals.timer
systemctl stop "$OLD" 2>/dev/null || true
systemctl disable "$OLD" 2>/dev/null || true
rm -f "/etc/systemd/system/$OLD" "/etc/systemd/system/timers.target.wants/$OLD"
install -m 644 "$SRC"/systemd/incidentops-*.service /etc/systemd/system/
if [ "$ONLY_BASE" = --base ]; then echo "기본 설치 완료(--base)"; exit 0; fi
systemctl daemon-reload
systemctl enable --now incidentops-firewall.service
systemctl try-restart incidentops-approvals.service # 업데이트일 때만 새 코드로 다시 시작한다

# 6. Kiro CLI 와 Kiro Crew: 버전 고정. 두 설치 프로그램이 받은 파일의 체크섬(Crew 는 서명도)을 확인한다
as_kiro() { runuser -u kiro -- env -i HOME=/home/kiro USER=kiro LANG=C.UTF-8 PATH=/home/kiro/.local/bin:/usr/local/bin:/usr/bin:/bin KIROCREW_SKIP_MODEL_DOWNLOAD=1 "$@"; }
cd /
as_kiro bash -c "set -euo pipefail; curl -fsSL https://cli.kiro.dev/install | bash -s -- --version $KIRO_CLI_VERSION --force --no-modify-path"
as_kiro bash -c "set -euo pipefail; curl -fsSL https://download.crew.kiro.dev/cli.sh | sh -s -- --version $CREW_VERSION --no-kas"
printf '{ "app.disableAutoupdates": true }\n' | install -o kiro -g kiro -m 600 /dev/stdin /home/kiro/.kiro/settings/cli.json
"$APP/venv/bin/python" -I -c 'import json,sys
for k, v in json.load(open(sys.argv[1])).items(): print(k, v if isinstance(v, str) else json.dumps(v))' "$SRC/crew/settings.json" |
  while read -r key value; do as_kiro kirocrew config set "$key" "$value" </dev/null; done

cat <<'M'
설치 완료. 남은 작업(사람이 직접):
  1) sudo -iu kiro kiro-cli login --use-device-flow      # 브라우저에서 승인
  2) sudo systemctl enable --now incidentops-crew
  3) /etc/incidentops/kiro.json 작성(kiro/kiro.example.json 참고) 후
     sudo chown root:iokiro /etc/incidentops/kiro.json && sudo chmod 640 /etc/incidentops/kiro.json
  4) Kiro Slack 비밀을 {"token":"<봇 토큰>","app_token":"<App-level 토큰>"} 형식으로 저장
  5) sudo systemctl enable --now incidentops-approvals     # 상태: systemctl status incidentops-approvals
M
