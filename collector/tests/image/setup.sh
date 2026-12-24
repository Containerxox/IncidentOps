#!/usr/bin/env bash
# 임시 저장소를 만들어 현재 작업 코드를 커밋하고(실제 저장소에는 커밋하지 않는다) build.sh 로 이미지를 만든다. 사용법: setup.sh <임시 폴더>
set -euo pipefail
export MSYS_NO_PATHCONV=1
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"; W="$1"
rm -rf "$W/repo" "$W/pki"; mkdir -p "$W/repo" "$W/pki"
cd "$ROOT"
{ git ls-files -z -- collector .gitignore; printf 'collector/Dockerfile\0collector/build.sh\0'; } | sort -zu | tar --null -T - -c | tar -x -C "$W/repo"
cd "$W/repo"; git init -q; git config user.name t; git config user.email t@example.invalid; git config core.autocrlf true
git add -A 2>/dev/null; git commit -qm 시험
bash collector/build.sh | tee "$W/build.txt"
grep '^이미지' "$W/build.txt" | awk '{print $2}' > "$W/image"
# 가짜 CA 와 서버 인증서, 신뢰하지 않는 인증서
cd "$W/pki"
printf 'subjectAltName=DNS:slack.com,DNS:webhook.fake,DNS:fake\n' > san
for ca in ca other; do openssl req -x509 -newkey rsa:2048 -nodes -days 3 -keyout $ca.key -out $ca.crt -subj "/CN=io-test-$ca" 2>/dev/null; done
for p in srv:ca bad:other; do n=${p%:*}; c=${p#*:}
  openssl req -newkey rsa:2048 -nodes -keyout $n.key -out $n.csr -subj "/CN=$n" 2>/dev/null
  openssl x509 -req -in $n.csr -CA $c.crt -CAkey $c.key -CAcreateserial -days 3 -extfile san -out $n.crt 2>/dev/null
done
cid=$(docker create "$(cat "$W/image")"); docker cp "$cid:/etc/ssl/certs/ca-certificates.crt" - | tar -xO > image-ca.crt; docker rm "$cid" >/dev/null
cat image-ca.crt ca.crt > bundle.crt
