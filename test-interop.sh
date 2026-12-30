#!/usr/bin/env bash
set -euo pipefail
umask 077

engine_image=crowdsecurity/crowdsec@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42
bouncer_release=v0.0.38
cloud_image=${CLOUD_IMAGE:-crowdsec-cloud-cloud:latest}
bouncer_image="${cloud_image%:*}-interop-iptables:local"
work=$(mktemp -d "${TMPDIR:-/tmp}/crowdsec-interop.XXXXXXXX")
prefix="cc-interop-${work##*.}"
cloud="$prefix-cloud"
engine="$prefix-engine"
bouncer="$prefix-bouncer"

cleanup() {
    local status=$?
    if ((status)); then
        for container in "$cloud" "$engine" "$bouncer"; do
            docker logs --tail 40 "$container" 2>&1 | sed -E 's/([?&]key=)[^ &"]+/\1[redacted]/g' >&2 || true
        done
    fi
    docker rm -f "$bouncer" "$engine" "$cloud" >/dev/null 2>&1 || true
    docker network rm "$prefix" >/dev/null 2>&1 || true
    rm -rf -- "$work"
}
trap cleanup EXIT

retry() {
    local attempts=$1
    shift
    for ((i=0; i<attempts; i++)); do
        if "$@"; then
            return 0
        fi
        sleep 2
    done
    echo "Timed out: $1" >&2
    return 1
}

openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=interop-ca -days 1 \
    -addext basicConstraints=critical,CA:TRUE -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN=capi.test \
    -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:capi.test\nextendedKeyUsage=serverAuth\n' > "$work/server.ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
    -CAcreateserial -days 1 -extfile "$work/server.ext" -out "$work/server.crt" 2>/dev/null

cloud_cli() {
    docker run --rm --network none --user "$(id -u):$(id -g)" --volume "$work:/fixture" "$cloud_image" "$@"
}

printf 'FROM %s\nUSER 0\nRUN apt-get update && apt-get install -y --no-install-recommends ipset iptables && rm -rf /var/lib/apt/lists/*\n' "$cloud_image" \
    | docker build -q -t "$bouncer_image" - >/dev/null

docker run --rm --network none --user "$(id -u):$(id -g)" --volume "$work:/fixture" \
    -e CROWDSEC_CLOUD_PAPI=true "$cloud_image" provision --db /fixture/cloud.db \
    --machine stock-engine --public-url https://capi.test:8443/ > "$work/online.yaml"
cloud_cli policy --db /fixture/cloud.db --action ban --value 192.0.2.12 --reason interop
python3 - "$work/cloud.db" <<'PY'
import sqlite3
import sys
import time
with sqlite3.connect(sys.argv[1]) as db:
    db.execute("INSERT INTO engine_tags VALUES (?, ?)", ("stock-engine", "interop"))
    db.execute("INSERT INTO targeted_bans VALUES (?, ?, ?, ?)",
               ("tag:interop", "192.0.2.13", int(time.time()) + 3600, "interop"))
    db.execute("INSERT INTO targeted_bans VALUES (?, ?, ?, ?)",
               ("tag:other", "192.0.2.14", int(time.time()) + 3600, "interop"))
    db.execute("INSERT INTO feed_entries VALUES (?, ?, ?)",
               ("interop", "198.51.100.0/24", int(time.time()) + 3600))
    db.execute("INSERT INTO scoped_feeds VALUES (?), (?)", ("interop", "other"))
    db.execute("INSERT INTO feed_targets VALUES (?, ?), (?, ?)",
               ("interop", "engine:stock-engine", "other", "tag:other"))
    db.execute("INSERT INTO feed_entries VALUES (?, ?, ?)",
               ("other", "203.0.113.0/24", int(time.time()) + 3600))
PY

curl -fsSL "https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download/$bouncer_release/crowdsec-firewall-bouncer-linux-amd64.tgz" \
    | tar -xz -C "$work" --wildcards '*/crowdsec-firewall-bouncer'
bouncer_bin="$work/crowdsec-firewall-bouncer-$bouncer_release/crowdsec-firewall-bouncer"
docker network create --internal "$prefix" >/dev/null
CROWDSEC_CLOUD_CONSOLE_PASSWORD=$(openssl rand -hex 24)
export CROWDSEC_CLOUD_CONSOLE_PASSWORD
docker run -d --name "$cloud" --network "$prefix" --network-alias capi.test --user "$(id -u):$(id -g)" \
    -e CROWDSEC_CLOUD_PAPI=true -e CROWDSEC_CLOUD_CONSOLE_PASSWORD \
    --volume "$work:/fixture" "$cloud_image" serve --db /fixture/cloud.db --listen :8443 \
    --public-url https://capi.test:8443/ --tls-cert /fixture/server.crt --tls-key /fixture/server.key --console >/dev/null

docker run -d --name "$engine" --network "$prefix" --entrypoint sh \
    --volume "$work/online.yaml:/interop/online.yaml:ro" --volume "$work/ca.crt:/interop/ca.crt:ro" \
    "$engine_image" -ec '
    cp -a /staging/etc/crowdsec/. /etc/crowdsec/
    cp -a /staging/var/lib/crowdsec/. /var/lib/crowdsec/
    cat /interop/ca.crt >> /etc/ssl/certs/ca-certificates.crt
    install -m 0600 /interop/online.yaml /etc/crowdsec/online_api_credentials.yaml
    yq -i ".api.server.online_client.credentials_path = \"/etc/crowdsec/online_api_credentials.yaml\" | .api.server.online_client.sharing = true | .api.server.online_client.pull.community = true | .api.server.online_client.pull.blocklists = true" /etc/crowdsec/config.yaml
    yq -i ".share_manual_decisions = true" /etc/crowdsec/console.yaml
    cscli machines add local-agent --auto --force -u http://127.0.0.1:8080/
    exec crowdsec
' >/dev/null

lapi_has_both() {
    local decisions
    if [[ "$(docker inspect --format '{{.State.Running}}' "$engine")" != true ]]; then
        echo 'Stock CrowdSec stopped before pulling decisions.' >&2
        exit 1
    fi
    decisions=$(docker exec "$engine" cscli decisions list --all -o json 2>/dev/null) || return 1
    [[ "$decisions" == *192.0.2.12* && "$decisions" == *192.0.2.13* &&
       "$decisions" == *198.51.100.0/24* && "$decisions" != *192.0.2.14* &&
       "$decisions" != *203.0.113.0/24* ]]
}
inject_signal() {
    docker exec "$engine" sh -ec '
        wget -q -O /dev/null http://127.0.0.1:8080/health
        cscli decisions add --ip 203.0.113.44 --reason interop-signal
    ' >/dev/null 2>&1
}
retry 30 inject_signal
retry 40 lapi_has_both
echo 'Stock CrowdSec fetched the stream ban and linked blocklist through the private CA.'
echo 'Stock CrowdSec received matching engine/tag rules and excluded rules for another tag.'
docker exec "$engine" cscli bouncers add interop -o raw > "$work/bouncer.key" 2>/dev/null
{
    printf 'mode: iptables\nupdate_frequency: 2s\nlog_mode: stdout\nlog_level: info\n'
    printf 'api_url: http://127.0.0.1:8080/\napi_key: "%s"\n' "$(<"$work/bouncer.key")"
    printf 'disable_ipv6: true\nsupported_decisions_types: [ban]\nblacklists_ipv4: interop\nipset_type: hash:net\niptables_chains: [INPUT]\niptables_add_rule_comments: false\n'
} > "$work/bouncer.yaml"

docker run -d --name "$bouncer" --network "container:$engine" --cap-add NET_ADMIN --user 0 \
    --entrypoint /interop-bouncer --volume "$bouncer_bin:/interop-bouncer:ro" \
    --volume "$work/bouncer.yaml:/bouncer.yaml:ro" "$bouncer_image" -c /bouncer.yaml >/dev/null

bouncer_has_both() {
    docker exec "$bouncer" sh -ec '
        has_drop() {
            for set in $(ipset list -n); do
                if ipset test "$set" "$1" && iptables -C CROWDSEC_CHAIN -m set --match-set "$set" src -j DROP; then
                    return 0
                fi
            done
            return 1
        }
        iptables -C INPUT -j CROWDSEC_CHAIN
        has_drop 192.0.2.12
        has_drop 198.51.100.123
    ' >/dev/null 2>&1
}

bouncer_has_console_ban() {
    docker exec "$bouncer" sh -ec '
        for set in $(ipset list -n); do
            if ipset test "$set" 192.0.2.99 &&
                iptables -C CROWDSEC_CHAIN -m set --match-set "$set" src -j DROP; then
                exit 0
            fi
        done
        exit 1
    ' >/dev/null 2>&1
}

console_policy() {
    local cloud_ip
    cloud_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$cloud")
    python3 - "$cloud_ip" "$work/ca.crt" "$@" <<'PY'
import http.client
import http.cookies
import json
import os
import socket
import ssl
import sys

ip, ca, page, operation = sys.argv[1:]
origin = "https://capi.test:8443"
conn = http.client.HTTPSConnection("capi.test", 8443, timeout=5,
                                  context=ssl.create_default_context(cafile=ca))
conn._create_connection = lambda address, *args: socket.create_connection((ip, address[1]), *args)

def request(method, path, expected, body=None, headers=None):
    conn.request(method, path, body, headers or {})
    response = conn.getresponse()
    content = response.read()
    if response.status != expected:
        sys.exit(f"{method} {path}: HTTP {response.status}, expected {expected}")
    return response, content

def cookie(response, name):
    cookies = http.cookies.SimpleCookie()
    for key, value in response.getheaders():
        if key.lower() == "set-cookie":
            cookies.load(value)
    return cookies[name].OutputString(attrs=[])

response, body = request("GET", "/api/console/login", 200)
headers = {"Cookie": cookie(response, "__Host-cc_login"),
           "Origin": origin, "Content-Type": "application/json",
           "X-CSRF-Token": json.loads(body)["csrf"]}
response, _ = request("POST", "/api/console/login", 204, json.dumps({
    "username": "admin", "password": os.environ["CROWDSEC_CLOUD_CONSOLE_PASSWORD"],
}), headers)
headers["Cookie"] = cookie(response, "__Host-cc_session")
_, body = request("GET", "/api/console/session", 200, headers=headers)
headers["X-CSRF-Token"] = json.loads(body)["csrf"]
request("POST", "/api/console/" + page, 204, json.dumps({
    "operation": operation, "value": "192.0.2.99", "duration": "1h", "reason": "PAPI interop",
}), headers)
PY
}

wait_for_bouncer_policy() {
    local expected=$1 started=$2 elapsed
    while true; do
        if bouncer_has_console_ban; then
            [[ "$expected" != present ]] || break
        elif [[ "$expected" == absent ]]; then
            break
        fi
        elapsed=$(( $(date +%s%3N) - started ))
        if ((elapsed >= 10000)); then
            echo "PAPI: firewall decision did not become $expected within 10 seconds" >&2
            return 1
        fi
        sleep .25
    done
    elapsed=$(( $(date +%s%3N) - started ))
    ((elapsed < 10000))
    echo "PAPI: firewall decision $expected in ${elapsed} ms."
}

signal_received() {
    python3 - "$work/cloud.db" <<'PY'
import sqlite3
import sys
with sqlite3.connect(sys.argv[1]) as db:
    found = db.execute("SELECT 1 FROM signals WHERE machine = ? AND value = ?",
                       ("stock-engine", "203.0.113.44")).fetchone()
sys.exit(not found)
PY
}

retry 20 bouncer_has_both
echo 'The firewall bouncer installed drop rules for the streamed IP and the downloaded CIDR.'
test "$(docker inspect --format '{{.State.Running}}' "$bouncer")" = true
! bouncer_has_console_ban
started=$(date +%s%3N)
console_policy decisions save
wait_for_bouncer_policy present "$started"
started=$(date +%s%3N)
console_policy allowlists save
wait_for_bouncer_policy absent "$started"
started=$(date +%s%3N)
console_policy allowlists remove
wait_for_bouncer_policy present "$started"
started=$(date +%s%3N)
console_policy decisions remove
wait_for_bouncer_policy absent "$started"
unset CROWDSEC_CLOUD_CONSOLE_PASSWORD
retry 165 signal_received
echo 'The stock CrowdSec alert reached the private CAPI.'
