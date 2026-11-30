#!/usr/bin/env bash
# REQ: FLT-018 (ADR-216, GitHub issue #135): T34.1 acceptance on real processes, a group by the
# node that receives the query. One cluster of a primary (p, site north) and two replicas (r and
# s, both in site south) shares one configuration, written on the primary only:
#   east  nodes = ["p"]            west  nodes = ["r"]            south  nodes = ["site:south"]
# Every group has a list of its own that blocks the names under one domain, `default` included,
# so a blocked name says which group a query was answered for. The "devices" are loopback source addresses.
#   1. one client address (127.0.0.1) asks every node: each node blocks its own group's name
#      and no other group's: p as east, r as west (its name wins over its site), s as south
#      (by its site);
#   2. each node's query log records its own group for the row, and the primary's read of the
#      cluster's logs shows the one name asked by the one address under three groups;
#   3. Explain on each node names the node rule and the entry that matched, as does
#      `telltale explain` on the primary; the devices API says `node` for a device without
#      groups of its own; the groups API returns `nodes` on every node;
#   4. precedence: an address in a group's `networks` and a `[[client]]` entry with `groups`
#      keep their group on every node; a `[[client]]` entry without `groups` takes the node's;
#   5. an entry that another group already has is refused through the API, naming both groups,
#      and nothing changes;
#   6. a node ID, added through the API, wins over the node's site: s moves to that group, the
#      other nodes stay;
#   7. s, restarted, answers as that group again;
#   8. control: with `nodes` removed through the API, every node answers 127.0.0.1 as
#      `default`, and the network's and the device's groups stay.
# Every wait is bounded. Nothing leaves this machine: the upstream is a stub on loopback.
# Needs Linux (the devices are 127.0.0.1 to 127.0.0.4), python3, curl.
# Usage: deploy/cluster/node-groups-e2e.sh [path/to/telltale]   (default: target/debug/telltale)
set -euo pipefail
B=${1:-target/debug/telltale}
B=$(cd "$(dirname "$B")" && pwd)/$(basename "$B")
E=$(mktemp -d)
P_PID= R_PID= S_PID= U_PID=
cleanup() {
  # Wait for the nodes to exit: their listeners use SO_REUSEPORT, so one still draining would
  # share its ports with the next run's.
  for p in $P_PID $R_PID $S_PID $U_PID; do kill "$p" 2>/dev/null && wait "$p" 2>/dev/null || true; done
  [ "${KEEP:-}" = 1 ] || rm -rf "$E"
}
trap cleanup EXIT

# The nodes: DNS on 2522N, the API on 2822N, metrics on 2922N, the cluster port on 2826N.
NODES="p r s"
num() { case $1 in p) echo 1 ;; r) echo 2 ;; s) echo 3 ;; esac; }
dns() { echo "2522$(num "$1")"; }
api() { echo "http://127.0.0.1:2822$(num "$1")"; }
# The groups, each with the list <group>-block that blocks the names under <group>.ng-e2e.test.
GROUPS_ALL="default east west south attic lan kids"

fail() {
  set +e
  echo "FAIL: $*"
  # Annotations are readable without a token (job logs aren't).
  [ -n "${GITHUB_ACTIONS:-}" ] && echo "::error title=$(basename "$0")::FAIL: $*"
  for n in $NODES; do
    [ -f "$E/$n.log" ] || continue
    echo "--- $n log"; tail -20 "$E/$n.log"
    echo "--- $n: the node's group, as its log says at each configuration load"
    grep "take this node's group" "$E/$n.log" | tail -3
    echo "--- $n: cluster identity"; "$B" cluster status -c "$E/$n.toml" 2>&1 | head -8
    [ -f "$E/$n.jar" ] || continue
    echo "--- $n: groups and their nodes"
    curl -s --max-time 5 -b "$E/$n.jar" "$(api "$n")/api/v1/groups" \
      | python3 -c 'import sys, json; print([(g["name"], g["nodes"], g["networks"]) for g in json.load(sys.stdin)["items"]])' 2>/dev/null
    echo "--- $n: explain for 127.0.0.1"
    curl -s --max-time 5 -b "$E/$n.jar" "$(api "$n")/api/v1/explain?name=fail.default.ng-e2e.test&client=127.0.0.1" | head -c 700; echo
  done
  if [ "${KEEP:-}" = 1 ]; then echo "logs kept in $E"; fi
  exit 1
}

node_config() { # name
  cat <<EOF
[node]
name = "$1"
data_dir = "$E/$1"
[[listen]]
proto = "udp"
addr = "127.0.0.1:$(dns "$1")"
[api]
listen = "127.0.0.1:2822$(num "$1")"
[telemetry.metrics]
listen = "127.0.0.1:2922$(num "$1")"
[telemetry.qlog]
enabled = true
flush_interval_secs = 1
[cluster]
listen = "127.0.0.1:2826$(num "$1")"
# The stub below: a name that isn't blocked gets 10.9.9.9.
[[upstream]]
name = "stub"
url = "udp://127.0.0.1:25229"
[[upstream_group]]
name = "default"
members = ["stub"]
EOF
}
for n in $NODES; do mkdir -p "$E/$n"; node_config "$n" > "$E/$n.toml"; done
# The shared part, on the primary only: the replicas take it from there.
for g in $GROUPS_ALL; do
  cat >> "$E/p.toml" <<EOF
[[list]]
name = "$g-block"
rules = ["||$g.ng-e2e.test^"]
EOF
done
cat >> "$E/p.toml" <<EOF
[[group]]
name = "default"
lists = ["default-block"]
[[group]]
name = "east"
lists = ["east-block"]
nodes = ["p"]
[[group]]
name = "west"
lists = ["west-block"]
nodes = ["r"]
[[group]]
name = "south"
lists = ["south-block"]
nodes = ["site:south"]
# No nodes yet: step 6 gives it the node ID of s.
[[group]]
name = "attic"
lists = ["attic-block"]
[[group]]
name = "lan"
lists = ["lan-block"]
networks = ["127.0.0.2/32"]
[[group]]
name = "kids"
lists = ["kids-block"]
[[client]]
name = "tablet"
match = ["127.0.0.3"]
groups = ["kids"]
[[client]]
name = "printer"
match = ["127.0.0.4"]
EOF

# `one <port> <source> <name>`: one A query over UDP from the source address; prints the answer
# address, nothing when there is none, SERVFAIL, or TIMEOUT when nobody answered within a second.
# `stub <port>`: an upstream that answers every A query with 10.9.9.9.
cat > "$E/q.py" <<'PY'
import random, socket, struct, sys
if sys.argv[1] == 'one':
    port, src, name = int(sys.argv[2]), sys.argv[3], sys.argv[4]
    q = struct.pack('>HHHHHH', random.randrange(65536), 0x0100, 1, 0, 0, 0)
    q += b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    try:
        s.bind((src, 0))
        s.sendto(q, ('127.0.0.1', port))
        r, _ = s.recvfrom(4096)
    except OSError:
        print('TIMEOUT')
        sys.exit(0)
    if r[3] & 0x0f == 2:
        print('SERVFAIL')
    else:
        print('' if struct.unpack('>H', r[6:8])[0] == 0 else '.'.join(str(b) for b in r[-4:]))
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', int(sys.argv[2])))
    while True:
        q, addr = s.recvfrom(4096)
        i = 12
        while q[i]:
            i += 1 + q[i]
        qd = q[12:i + 5]
        if qd[-4:] == b'\x00\x01\x00\x01':
            r = q[:2] + b'\x81\x80' + struct.pack('>HHHH', 1, 1, 0, 0) + qd
            r += b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 30, 4) + bytes([10, 9, 9, 9])
        else:
            r = q[:2] + b'\x81\x80' + struct.pack('>HHHH', 1, 0, 0, 0) + qd
        s.sendto(r, addr)
PY
python3 "$E/q.py" stub 25229 & U_PID=$!
for _ in $(seq 50); do [ "$(python3 "$E/q.py" one 25229 127.0.0.1 up.stub.test)" = 10.9.9.9 ] && break; sleep 0.1; done
# ask <node> <source> <name>: the node's answer. A query nobody answered is asked again (up to
# 10 s): a timeout is not an answer.
ask() {
  local a=TIMEOUT
  for _ in $(seq 10); do
    a=$(python3 "$E/q.py" one "$(dns "$1")" "$2" "$3")
    [ "$a" != TIMEOUT ] && break
  done
  echo "$a"
}
# wait_answer <node> <source> <name> <want> <seconds>: until the node answers <want>. One
# query per try, so a node that answers nothing is given up on after about <seconds>.
wait_answer() {
  local until=$((SECONDS + $5))
  while [ "$SECONDS" -lt "$until" ]; do
    [ "$(python3 "$E/q.py" one "$(dns "$1")" "$2" "$3")" = "$4" ] && return 0
    sleep 0.25
  done
  return 1
}
# only <node> <source> <group> <tag>: the node answers the source as <group> and as no other
# group: <group>'s name is blocked, every other group's name is resolved by the upstream.
only() {
  local g want got
  for g in $GROUPS_ALL; do
    want=10.9.9.9; [ "$g" = "$3" ] && want=0.0.0.0
    got=$(ask "$1" "$2" "$4.$g.ng-e2e.test")
    [ "$got" = "$want" ] || fail "node $1 answered $2 asking $4.$g.ng-e2e.test with '$got', not '$want': $2 should be in group $3 there, and in no other"
  done
}
field() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
get() { curl -sf --max-time 10 -b "$E/$1.jar" "$(api "$1")$2"; } # node path
# logged <node> <source> <name> [scope]: "group blocked|answered list" of the rows the node has
# for the query, in its own log unless a scope is given (waits up to 30 s for a row). Rows that
# say the same are one: a query asked again after a timeout is logged twice.
logged() {
  local out=""
  for _ in $(seq 60); do
    out=$(get "$1" "/api/v1/queries?name=$3&match=exact&client=$2&scope=${4:-node:local}" \
      | field '"; ".join(sorted({"%s %s %s" % (r.get("group"), "blocked" if r["status"] == "blocked" else "answered",
        r.get("list", "-")) for r in d["items"]}))') || out=""
    [ -n "$out" ] && break
    sleep 0.5
  done
  echo "$out"
}
# explained <node> <source> <name>: "groups nodeEntry outcome note", where note says whether a
# note names the node rule.
explained() {
  get "$1" "/api/v1/explain?name=$3&client=$2" | field '" ".join([",".join(d["client"]["groups"]),
    d["client"].get("nodeEntry", "-"), d["outcome"],
    "note" if any("names this node" in n for n in d["notes"]) else "no-note"])'
}
# device <node> <name>: "effectiveGroups groupsFrom" of a configured device.
device() {
  get "$1" /api/v1/clients \
    | field "next((','.join(c['effectiveGroups']) + ' ' + c['groupsFrom'] for c in d['items'] if c['name'] == '$2'), '')"
}
# group_nodes <node>: every group with `nodes`, as "name=entry,entry" words.
group_nodes() {
  get "$1" /api/v1/groups | field '" ".join(sorted(g["name"] + "=" + ",".join(g["nodes"]) for g in d["items"] if g["nodes"]))'
}
# expect <what> <want> <got>
expect() { [ "$3" = "$2" ] || fail "$1: '$3', not '$2'"; }

"$B" cluster init --name ng --site north --advertise https://127.0.0.1:28261 -c "$E/p.toml" >/dev/null
T=$("$B" cluster token create --ttl 10m -c "$E/p.toml" 2>/dev/null)
"$B" run -c "$E/p.toml" > "$E/p.log" 2>&1 & P_PID=$!
wait_answer p 127.0.0.1 up.none.ng-e2e.test 10.9.9.9 20 || fail "the primary doesn't answer through the stub upstream"
join() { # retries until the primary's cluster port is up (a loaded machine can take longer)
  for _ in $(seq 40); do "$B" cluster join "$T" "$@" >/dev/null 2>"$E/join.err" && return 0; sleep 0.5; done
  fail "couldn't join ($*): $(cat "$E/join.err")"
}
# Both replicas are in site south: the name of r is in `west`, s is named by nothing but its site.
join --site south --advertise https://127.0.0.1:28262 -c "$E/r.toml"
join --site south --advertise https://127.0.0.1:28263 -c "$E/s.toml"
"$B" run -c "$E/r.toml" > "$E/r.log" 2>&1 & R_PID=$!
"$B" run -c "$E/s.toml" > "$E/s.log" 2>&1 & S_PID=$!
S_ID=$("$B" cluster status -c "$E/s.toml" | awk '$1 == "node" {print $2; exit}')
[ -n "$S_ID" ] || fail "couldn't read the node ID of s"

# group_of <node>: the group 127.0.0.1 is in on that node; entry_of <node>: the entry that says so.
group_of() { case $1 in p) echo east ;; r) echo west ;; s) echo south ;; esac; }
entry_of() { case $1 in p) echo p ;; r) echo r ;; s) echo site:south ;; esac; }

echo "== 1. one client address, three nodes: each answers it as its own group"
for n in $NODES; do
  g=$(group_of "$n")
  # Until the node has the shared configuration and its lists: the names asked while waiting
  # are not asked again, so the rows of the steps below were all answered after it.
  wait_answer "$n" 127.0.0.1 "wait1.$g.ng-e2e.test" 0.0.0.0 60 \
    || fail "node $n doesn't block wait1.$g.ng-e2e.test for 127.0.0.1 within 60 s: it should answer as group $g (\`$(entry_of "$n")\` in the group's nodes)"
  wait_answer "$n" 127.0.0.2 wait1.lan.ng-e2e.test 0.0.0.0 60 || fail "node $n doesn't block with the list of the network's group within 60 s"
  wait_answer "$n" 127.0.0.3 wait1.kids.ng-e2e.test 0.0.0.0 60 || fail "node $n doesn't block with the list of the device's group within 60 s"
  only "$n" 127.0.0.1 "$g" a
done
echo "ok (p as east by its name, r as west by its name, s as south by its site)"

# An admin made on the primary works on every node (users replicate).
PCSRF=$(curl -sf -c "$E/p.jar" -H 'content-type: application/json' \
  -d "{\"setupToken\":\"$(cat "$E/p/setup-token")\",\"username\":\"admin\",\"password\":\"node-groups-e2e-pass-1\"}" \
  "$(api p)/api/v1/auth/setup" | field 'd["csrfToken"]') || fail "couldn't set up the primary's admin"
login() { # node: signs in there (retries while users replicate, or while the node starts)
  for _ in $(seq 60); do
    curl -sf -o /dev/null -c "$E/$1.jar" -H 'content-type: application/json' \
      -d '{"username":"admin","password":"node-groups-e2e-pass-1"}' "$(api "$1")/api/v1/auth/login" 2>/dev/null \
      && return 0
    sleep 0.5
  done
  fail "the primary's admin can't sign in on $1 within 30 s"
}
login r
login s

echo "== 2. each node's query log records its own group"
for n in $NODES; do
  g=$(group_of "$n")
  expect "the row of $n for its own group's name" "$g blocked $g-block" "$(logged "$n" 127.0.0.1 "a.$g.ng-e2e.test")"
  # A name the node resolved is logged with the node's group too, not `default`.
  expect "the row of $n for the default group's name" "$g answered -" "$(logged "$n" 127.0.0.1 a.default.ng-e2e.test)"
done
# The primary's read of every node's log: one name, one client address, three groups.
want="east answered -; south answered -; west answered -"
for _ in $(seq 30); do [ "$(logged p 127.0.0.1 a.default.ng-e2e.test cluster)" = "$want" ] && break; sleep 0.5; done
expect "the cluster's rows for the default group's name, read on p" "$want" "$(logged p 127.0.0.1 a.default.ng-e2e.test cluster)"
echo "ok"

echo "== 3. Explain, the devices API and the groups API name the node rule"
for n in $NODES; do
  g=$(group_of "$n")
  expect "Explain on $n for its own group's name" "$g $(entry_of "$n") blocked note" "$(explained "$n" 127.0.0.1 "x.$g.ng-e2e.test")"
  # The same question about another group's name: the same group and entry, not blocked.
  expect "Explain on $n for the default group's name" "$g $(entry_of "$n") resolved note" "$(explained "$n" 127.0.0.1 x.default.ng-e2e.test)"
  expect "the device without groups, on $n" "$g node" "$(device "$n" printer)"
  expect "the device with groups, on $n" "kids device" "$(device "$n" tablet)"
  expect "the groups with nodes, on $n" "east=p south=site:south west=r" "$(group_nodes "$n")"
done
# `telltale explain` reads the node's files, without the server: the same answer on the primary.
"$B" explain x.east.ng-e2e.test --client 127.0.0.1 -c "$E/p.toml" > "$E/explain.txt" 2>&1 \
  || fail "telltale explain failed: $(cat "$E/explain.txt")"
grep -q "groups: east (this node's group, by \`p\` in its nodes)" "$E/explain.txt" \
  || fail "telltale explain doesn't name the node rule: $(cat "$E/explain.txt")"
echo "ok"

echo "== 4. a network's group and a device's own groups win; a device without groups takes the node's"
for n in $NODES; do
  g=$(group_of "$n")
  only "$n" 127.0.0.2 lan b
  only "$n" 127.0.0.3 kids b
  only "$n" 127.0.0.4 "$g" b
  expect "the row of $n for the address in a network" "lan blocked lan-block" "$(logged "$n" 127.0.0.2 b.lan.ng-e2e.test)"
  expect "the row of $n for the device with groups" "kids blocked kids-block" "$(logged "$n" 127.0.0.3 b.kids.ng-e2e.test)"
  expect "the row of $n for the device without groups" "$g blocked $g-block" "$(logged "$n" 127.0.0.4 "b.$g.ng-e2e.test")"
  expect "Explain on $n for the address in a network" "lan - blocked no-note" "$(explained "$n" 127.0.0.2 x.lan.ng-e2e.test)"
  expect "Explain on $n for the device with groups" "kids - blocked no-note" "$(explained "$n" 127.0.0.3 x.kids.ng-e2e.test)"
  expect "Explain on $n for the device without groups" "$g $(entry_of "$n") blocked note" "$(explained "$n" 127.0.0.4 "x.$g.ng-e2e.test")"
done
echo "ok"

# put_group <name> <json>: on the primary; prints the HTTP status, the body is in put.json.
put_group() {
  curl -s -o "$E/put.json" -w '%{http_code}' --max-time 20 -b "$E/p.jar" -X PUT -H "x-csrf-token: $PCSRF" \
    -H 'content-type: application/json' -d "$2" "$(api p)/api/v1/groups/$1"
}

echo "== 5. an entry another group has is refused, naming both groups"
code=$(put_group west '{"lists":["west-block"],"nodes":["r","p"]}')
[ "$code" = 422 ] || fail "giving \`p\` to west as well answered $code, not 422: $(cat "$E/put.json")"
grep -q 'group `east`' "$E/put.json" && grep -q 'group `west`' "$E/put.json" \
  || fail "the refusal doesn't name both groups: $(cat "$E/put.json")"
expect "the groups with nodes after the refusal, on p" "east=p south=site:south west=r" "$(group_nodes p)"
echo "ok"

echo "== 6. a node ID, added through the API, wins over the node's site"
code=$(put_group attic "{\"lists\":[\"attic-block\"],\"nodes\":[\"$S_ID\"]}")
[ "$code" = 200 ] || fail "giving the node ID of s to attic answered $code: $(cat "$E/put.json")"
wait_answer s 127.0.0.1 wait6.attic.ng-e2e.test 0.0.0.0 60 \
  || fail "node s doesn't answer 127.0.0.1 as attic within 60 s of its node ID ($S_ID) being in the group's nodes"
only s 127.0.0.1 attic c
expect "Explain on s, named by its node ID" "attic $S_ID blocked note" "$(explained s 127.0.0.1 x.attic.ng-e2e.test)"
expect "the row of s, named by its node ID" "attic blocked attic-block" "$(logged s 127.0.0.1 c.attic.ng-e2e.test)"
# The change reached r as well (it lists the entry), and r and p answer as before.
for _ in $(seq 120); do [ "$(group_nodes r)" = "attic=$S_ID east=p south=site:south west=r" ] && break; sleep 0.5; done
expect "the groups with nodes, on r" "attic=$S_ID east=p south=site:south west=r" "$(group_nodes r)"
only r 127.0.0.1 west c
only p 127.0.0.1 east c
echo "ok (s is $S_ID)"

echo "== 7. s, restarted, answers as attic again"
kill "$S_PID"; wait "$S_PID" 2>/dev/null || true
"$B" run -c "$E/s.toml" >> "$E/s.log" 2>&1 & S_PID=$!
wait_answer s 127.0.0.1 wait7.attic.ng-e2e.test 0.0.0.0 60 || fail "node s, restarted, doesn't answer 127.0.0.1 as attic within 60 s"
only s 127.0.0.1 attic e
login s
expect "Explain on s, restarted" "attic $S_ID blocked note" "$(explained s 127.0.0.1 x.attic.ng-e2e.test)"
echo "ok"

echo "== 8. control: without nodes, every node answers the address as default"
for g in east west south attic; do
  code=$(put_group "$g" "{\"lists\":[\"$g-block\"]}")
  [ "$code" = 200 ] || fail "removing the nodes of $g answered $code: $(cat "$E/put.json")"
done
for n in $NODES; do
  wait_answer "$n" 127.0.0.1 wait8.default.ng-e2e.test 0.0.0.0 60 \
    || fail "node $n doesn't answer 127.0.0.1 as default within 60 s of the nodes being removed"
  only "$n" 127.0.0.1 default d
  only "$n" 127.0.0.4 default d
  # What placed a device before still does.
  only "$n" 127.0.0.2 lan d
  only "$n" 127.0.0.3 kids d
  expect "the row of $n without nodes" "default blocked default-block" "$(logged "$n" 127.0.0.1 d.default.ng-e2e.test)"
  expect "Explain on $n without nodes" "default - blocked no-note" "$(explained "$n" 127.0.0.1 x.default.ng-e2e.test)"
  expect "the device without groups, on $n, without nodes" "default default" "$(device "$n" printer)"
  for _ in $(seq 120); do [ -z "$(group_nodes "$n")" ] && break; sleep 0.5; done
  expect "the groups with nodes, on $n" "" "$(group_nodes "$n")"
done
echo "ok"
echo "node-groups-e2e: ok"
