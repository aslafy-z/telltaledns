#!/usr/bin/env bash
# REQ: OPS-003 — `hostNetwork: true` listens on `service.dns.port`, the port devices ask; off the
# host network the pod keeps `dnsPort` behind the Service.
# Needs helm.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fail=0
ok() { echo "ok:   $*"; }
bad() { echo "FAIL: $*"; fail=1; }
render() { helm template hn "$here/telltale" "$@"; }
ports() { # the DNS listeners of 00-chart.toml, then the pod's DNS container ports
  render "$@" --show-only templates/configmap.yaml | sed -n '/^  00-chart.toml: |$/,/^  [^ ]/p' \
    | grep -A1 -E 'proto = "(udp|tcp)"' | grep -o 'addr = .*'
  render "$@" --show-only templates/statefulset.yaml | grep -A1 -E 'name: dns-(udp|tcp)$' | grep -o 'containerPort: .*'
}
check() { # label, want port, helm arguments...
  local label=$1 want=$2 got
  shift 2
  got=$(ports "$@" | grep -oE '[0-9]+$' | sort -u | tr '\n' ' ')
  [ "$got" = "$want " ] && ok "$label" || bad "$label: ports $got, not $want"
}
check "the host network listens on 53 by default" 53 --set hostNetwork=true
check "the host network listens on service.dns.port" 5300 --set hostNetwork=true --set service.dns.port=5300
check "off the host network the pod keeps dnsPort" 5353 --set service.dns.port=5300
exit "$fail"
