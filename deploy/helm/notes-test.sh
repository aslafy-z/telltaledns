#!/usr/bin/env bash
# REQ: OPS-003 (GitHub issue #2) — the install notes warn when service.dns.alsoServe is combined
# with externalTrafficPolicy Local and resolver pods (mode: scaled): a load balancer can announce
# the DNS IP from a node that runs only a resolver pod, and that node drops the extra port. The
# notes stay quiet in every setup where that can't happen.
#
# `helm template` doesn't print NOTES.txt and `helm install --dry-run` wants a cluster, so the
# notes are rendered from a temporary copy of the chart whose NOTES.txt is wrapped in a ConfigMap
# template: the chart's own text, rendered with the chart's own helpers, no cluster needed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -r "$here/telltale" "$tmp/chart"
{
  echo '{{- define "zz.notes" -}}'
  cat "$tmp/chart/templates/NOTES.txt"
  echo '{{- end -}}'
  cat <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: zz-notes
data:
  notes: |
{{ include "zz.notes" . | indent 4 }}
EOF
} > "$tmp/chart/templates/zz-notes.yaml"
rm "$tmp/chart/templates/NOTES.txt"
fail=0

# expect warn|quiet "label" <helm --set arguments...>
expect() {
  local want=$1 label=$2 out got
  shift 2
  if ! out=$(helm template notes-test "$tmp/chart" --show-only templates/zz-notes.yaml "$@" 2>&1); then
    echo "FAIL: $label: helm failed"
    echo "$out" | tail -5
    fail=1
    return
  fi
  if ! grep -q "TelltaleDNS is starting" <<<"$out"; then
    echo "FAIL: $label: the notes did not render"
    fail=1
    return
  fi
  if grep -q "service.dns.alsoServe puts the" <<<"$out"; then got=warn; else got=quiet; fi
  if [ "$got" = "$want" ]; then
    echo "ok:   $label ($got)"
  else
    echo "FAIL: $label: wanted $want, got $got"
    fail=1
  fi
}

scaled=(--set mode=scaled)
expect warn  "scaled, resolver pods, Local, alsoServe.cluster" "${scaled[@]}" --set service.dns.alsoServe.cluster=true
expect warn  "scaled, resolver pods, Local, alsoServe.api"     "${scaled[@]}" --set service.dns.alsoServe.api=true
expect quiet "scaled, no resolver pods"                        "${scaled[@]}" --set resolvers.replicas=0 --set service.dns.alsoServe.cluster=true
expect quiet "scaled, externalTrafficPolicy Cluster"           "${scaled[@]}" --set service.dns.externalTrafficPolicy=Cluster --set service.dns.alsoServe.cluster=true
expect quiet "scaled, alsoServe off (the default)"             "${scaled[@]}"
expect quiet "allInOne, the default mode"                      --set service.dns.alsoServe.cluster=true
# REQ: OPS-002 (ADR-236).
expect warn  "scaled, DaemonSet, replicas 0, alsoServe.cluster" "${scaled[@]}" --set resolvers.kind=DaemonSet --set resolvers.replicas=0 --set service.dns.alsoServe.cluster=true
expect quiet "scaled, DaemonSet, alsoServe off"                "${scaled[@]}" --set resolvers.kind=DaemonSet

# text present|absent "label" "text" <helm --set arguments...>
text() {
  local want=$1 label=$2 needle=$3 out got
  shift 3
  out=$(helm template notes-test "$tmp/chart" --show-only templates/zz-notes.yaml "$@" 2>&1) || { echo "FAIL: $label: helm failed"; fail=1; return; }
  if grep -qF -- "$needle" <<<"$out"; then got=present; else got=absent; fi
  if [ "$got" = "$want" ]; then echo "ok:   $label"; else echo "FAIL: $label: '$needle' is $got"; fail=1; fi
}
text present "DaemonSet: the notes describe it"            "get daemonset notes-test-telltale-resolver" "${scaled[@]}" --set resolvers.kind=DaemonSet
text present "DaemonSet: replicas is not used"             "resolvers.replicas" "${scaled[@]}" --set resolvers.kind=DaemonSet
text absent  "Deployment: no DaemonSet paragraph"          "DaemonSet" "${scaled[@]}"
text absent  "allInOne: no DaemonSet paragraph"            "DaemonSet" --set resolvers.kind=DaemonSet
text present "Deployment: the warning offers replicas: 0"  "resolvers.replicas: 0" "${scaled[@]}" --set service.dns.alsoServe.cluster=true
text absent  "DaemonSet: the warning doesn't"              "resolvers.replicas: 0" "${scaled[@]}" --set resolvers.kind=DaemonSet --set service.dns.alsoServe.cluster=true
text present "DaemonSet: a rollout surges"                 "needs room for two" "${scaled[@]}" --set resolvers.kind=DaemonSet
# REQ: OPS-002 (ADR-236).
text present "host network: the notes describe it"         "privileged Pod" "${scaled[@]}" --set resolvers.hostNetwork=true
text present "host network, DaemonSet: both paragraphs"    "privileged Pod" "${scaled[@]}" --set resolvers.kind=DaemonSet --set resolvers.hostNetwork=true
text absent  "host network, DaemonSet: no surge"           "needs room for two" "${scaled[@]}" --set resolvers.kind=DaemonSet --set resolvers.hostNetwork=true
text absent  "allInOne on the host network"                "privileged Pod" --set hostNetwork=true
text present "host network, LoadBalancer: ServiceLB note"  "ServiceLB" "${scaled[@]}" --set resolvers.hostNetwork=true --set service.dns.type=LoadBalancer
text absent  "host network, ClusterIP: no ServiceLB note"  "ServiceLB" "${scaled[@]}" --set resolvers.hostNetwork=true --set service.dns.type=ClusterIP
text present "allInOne on the host, LoadBalancer: ServiceLB note" "ServiceLB" --set hostNetwork=true --set service.dns.type=LoadBalancer
text absent  "pod network, LoadBalancer: no ServiceLB note" "ServiceLB" "${scaled[@]}" --set service.dns.type=LoadBalancer
text present "allInOne, Cluster: suggests hostNetwork"     "or hostNetwork: true." --set service.dns.type=LoadBalancer --set service.dns.externalTrafficPolicy=Cluster
text present "scaled, Cluster: suggests resolvers.hostNetwork" "or resolvers.hostNetwork: true." "${scaled[@]}" --set service.dns.type=LoadBalancer --set service.dns.externalTrafficPolicy=Cluster
text absent  "resolvers on the host: no host network advice" "hostNetwork: true." "${scaled[@]}" --set resolvers.hostNetwork=true --set service.dns.type=LoadBalancer --set service.dns.externalTrafficPolicy=Cluster
text absent  "allInOne on the host network: no Cluster warning" "externalTrafficPolicy is Cluster" --set hostNetwork=true --set service.dns.type=LoadBalancer --set service.dns.externalTrafficPolicy=Cluster

exit "$fail"
