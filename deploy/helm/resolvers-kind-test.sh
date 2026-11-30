#!/usr/bin/env bash
# REQ: OPS-002, OPS-003, CLU-009 (ADR-217, T35.1). `resolvers.kind` in `mode: scaled`:
#   1. `Deployment` (the default) renders a Deployment with `resolvers.replicas` pods that
#      starts a new pod before it stops an old one;
#   2. `DaemonSet` renders a DaemonSet of the same name with the same pod template, no
#      `replicas`, and `resolvers.updateStrategy`; nothing else in the release changes;
#   3. the values schema refuses another kind, and `hostNetwork` stays refused with either.
# `helm template` only: no cluster needed. deploy/helm/scaled-e2e.sh runs the DaemonSet on kind.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok:   $*"; }
bad() { echo "FAIL: $*"; fail=1; }
# A Secret of the user's own: the generated join secret is random, so two renders would differ.
scaled=(--set mode=scaled --set cluster.bootstrapSecret.existingSecret=join)
ds=("${scaled[@]}" --set resolvers.kind=DaemonSet)
render() { helm template rk "$here/telltale" -n dns "$@"; }
resolvers() { render "$@" --show-only templates/resolvers.yaml; }
# The part of the resolver object above its pod template, and the pod template itself.
head_of() { sed '/^  template:$/,$d' "$1"; }
template_of() { sed -n '/^  template:$/,$p' "$1"; }
same() { # label file file
  if diff -u "$2" "$3" > "$tmp/diff"; then ok "$1"; else bad "$1"; head -40 "$tmp/diff"; fi
}

# 1. The default kind.
render > "$tmp/allinone.yaml"
grep -q '^# Source: telltale/templates/resolvers.yaml$' "$tmp/allinone.yaml" && bad "allInOne renders a resolver object" || ok "allInOne renders no resolver object"
render --set resolvers.kind=DaemonSet > "$tmp/allinone-ds.yaml"
same "allInOne ignores resolvers.kind" "$tmp/allinone.yaml" "$tmp/allinone-ds.yaml"

render "${scaled[@]}" > "$tmp/scaled.yaml"
render "${scaled[@]}" --set resolvers.kind=Deployment > "$tmp/scaled-deploy.yaml"
same "kind: Deployment is the default, byte for byte" "$tmp/scaled.yaml" "$tmp/scaled-deploy.yaml"
grep -q '^kind: DaemonSet$' "$tmp/scaled.yaml" && bad "the default renders a DaemonSet" || ok "the default renders no DaemonSet"
resolvers "${scaled[@]}" > "$tmp/deploy.yaml"
cat > "$tmp/deploy-head.want" <<'EOF'
---
# Source: telltale/templates/resolvers.yaml
# REQ: CLU-009 — resolver pods: they join the controller on start (ephemeral members), serve
# its configuration and lists, ship their query log to it, and turn ready only once synced.
apiVersion: apps/v1
kind: Deployment
metadata:
  name: rk-telltale-resolver
  labels:
    helm.sh/chart: CHART
    app.kubernetes.io/name: telltale
    app.kubernetes.io/instance: rk
    app.kubernetes.io/component: all
    app.kubernetes.io/version: VERSION
    app.kubernetes.io/managed-by: Helm
spec:
  replicas: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: telltale
      app.kubernetes.io/instance: rk
      app.kubernetes.io/component: resolver
  strategy:
    type: RollingUpdate
    rollingUpdate: { maxUnavailable: 0, maxSurge: 1 }
EOF
# The chart's and the image's versions move with releases: those two lines are not compared.
head_of "$tmp/deploy.yaml" | sed -E -e 's|^(    helm.sh/chart: ).*|\1CHART|' \
  -e 's|^(    app.kubernetes.io/version: ).*|\1VERSION|' > "$tmp/deploy-head.got"
same "the Deployment above its pod template: replicas, selector and strategy" "$tmp/deploy-head.want" "$tmp/deploy-head.got"

# 2. The DaemonSet.
resolvers "${ds[@]}" > "$tmp/ds.yaml"
grep -q '^kind: DaemonSet$' "$tmp/ds.yaml" && ! grep -q '^kind: Deployment$' "$tmp/ds.yaml" \
  && ok "kind: DaemonSet renders a DaemonSet and no Deployment" || bad "kind: $(grep '^kind:' "$tmp/ds.yaml")"
grep -q '^  name: rk-telltale-resolver$' "$tmp/ds.yaml" && ok "named like the Deployment" || bad "name: $(grep -m1 '^  name:' "$tmp/ds.yaml")"
grep -Eq '^  (replicas|strategy):' "$tmp/ds.yaml" && bad "the DaemonSet has replicas or a Deployment strategy" || ok "no replicas and no Deployment strategy"
head_of "$tmp/ds.yaml" | sed -n '/^  updateStrategy:$/,$p' > "$tmp/us.got"
printf '%s\n' '  updateStrategy:' '    type: RollingUpdate' '    rollingUpdate:' '      maxSurge: 1' '      maxUnavailable: 0' > "$tmp/us.want"
same "updateStrategy: the new pod first, one node at a time, by default" "$tmp/us.want" "$tmp/us.got"
template_of "$tmp/deploy.yaml" > "$tmp/deploy-template.yaml"
template_of "$tmp/ds.yaml" > "$tmp/ds-template.yaml"
[ "$(wc -l < "$tmp/ds-template.yaml")" -gt 100 ] || bad "the pod template wasn't found in the render"
same "the DaemonSet's pod template is the Deployment's" "$tmp/deploy-template.yaml" "$tmp/ds-template.yaml"

resolvers "${ds[@]}" --set resolvers.replicas=7 > "$tmp/ds-replicas.yaml"
same "resolvers.replicas is not used with a DaemonSet" "$tmp/ds.yaml" "$tmp/ds-replicas.yaml"

us=$(resolvers "${ds[@]}" --set resolvers.updateStrategy.rollingUpdate.maxUnavailable=25% --set resolvers.updateStrategy.rollingUpdate.maxSurge=0)
grep -q '^      maxUnavailable: 25%$' <<<"$us" && grep -q '^      maxSurge: 0$' <<<"$us" \
  && ok "updateStrategy.rollingUpdate takes the old pod first, a percentage of the nodes at a time" || bad "in place: $(grep -A4 '^  updateStrategy:' <<<"$us")"
us=$(resolvers "${ds[@]}" --set resolvers.updateStrategy.rollingUpdate.maxSurge=50%)
grep -q '^      maxSurge: 50%$' <<<"$us" && grep -q '^      maxUnavailable: 0$' <<<"$us" \
  && ok "updateStrategy.rollingUpdate takes a surge as a percentage" || bad "surge: $(grep -A4 '^  updateStrategy:' <<<"$us")"
us=$(resolvers "${ds[@]}" --set resolvers.updateStrategy.type=OnDelete)
grep -q '^    type: OnDelete$' <<<"$us" && ! grep -q 'rollingUpdate' <<<"$us" \
  && ok "updateStrategy.type: OnDelete, without rollingUpdate" || bad "OnDelete: $(grep -A3 '^  updateStrategy:' <<<"$us")"

# The scheduling values reach both kinds alike.
cat > "$tmp/sched.yaml" <<'EOF'
resolvers:
  nodeSelector: { telltaledns.io/site: paris }
  tolerations:
    - { key: node-role.kubernetes.io/control-plane, operator: Exists, effect: NoSchedule }
  affinity:
    nodeAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        nodeSelectorTerms:
          - matchExpressions:
              - { key: kubernetes.io/arch, operator: In, values: [arm64] }
EOF
resolvers "${scaled[@]}" -f "$tmp/sched.yaml" | template_of /dev/stdin > "$tmp/deploy-sched.yaml"
resolvers "${ds[@]}" -f "$tmp/sched.yaml" | template_of /dev/stdin > "$tmp/ds-sched.yaml"
same "nodeSelector, tolerations and affinity are the same in both kinds" "$tmp/deploy-sched.yaml" "$tmp/ds-sched.yaml"
grep -q 'telltaledns.io/site: paris' "$tmp/ds-sched.yaml" && grep -q 'node-role.kubernetes.io/control-plane' "$tmp/ds-sched.yaml" \
  && grep -q 'kubernetes.io/arch' "$tmp/ds-sched.yaml" && ok "the DaemonSet carries them" || bad "scheduling values missing from the DaemonSet"

# Everything that isn't the resolver object: Services, the ConfigMap, the controller, the
# NetworkPolicy, the ServiceMonitor and the alert rules select pods by label, never by kind.
all=(--set networkPolicy.enabled=true --set serviceMonitor.enabled=true --set prometheusRule.enabled=true
  --set grafanaDashboard.enabled=true --set upgradeHook.enabled=true --set upgradeHook.tokenSecret.name=tt-upgrade
  --set kubernetes.enabled=true --set kubernetes.clusterDns=10.96.0.10)
render "${scaled[@]}" "${all[@]}" > "$tmp/rest-deploy.yaml"
render "${ds[@]}" "${all[@]}" > "$tmp/rest-ds.yaml"
# Drop the resolver object: from its "# Source:" line to the next one.
rest() { awk '/^# Source: /{skip = ($3 == "telltale/templates/resolvers.yaml")} !skip' "$1"; }
rest "$tmp/rest-deploy.yaml" > "$tmp/rest-deploy.cut"
rest "$tmp/rest-ds.yaml" > "$tmp/rest-ds.cut"
grep -q '^kind: PrometheusRule$' "$tmp/rest-ds.cut" && grep -q '^kind: NetworkPolicy$' "$tmp/rest-ds.cut" \
  && ! grep -q '^kind: DaemonSet$' "$tmp/rest-ds.cut" || bad "the comparison doesn't cover what it should"
same "every other object is the same with either kind" "$tmp/rest-deploy.cut" "$tmp/rest-ds.cut"

# 3. What is refused.
for k in StatefulSet daemonset ""; do
  if out=$(render "${scaled[@]}" --set "resolvers.kind=$k" 2>&1); then
    bad "resolvers.kind='$k' renders"
  elif grep -q 'schema' <<<"$out" && grep -Eq "resolvers[./]kind" <<<"$out"; then
    ok "resolvers.kind='$k' is refused by the values schema"
  else
    bad "resolvers.kind='$k': unexpected error: $out"
  fi
done
if out=$(render "${ds[@]}" --set resolvers.updateStrategy.type=Recreate 2>&1); then
  bad "updateStrategy.type takes any value"
elif grep -q 'schema' <<<"$out" && grep -Eq "resolvers[./]updateStrategy[./]type" <<<"$out"; then
  ok "updateStrategy.type is RollingUpdate or OnDelete (values.schema.json)"
else
  bad "updateStrategy.type: unexpected error: $out"
fi
if out=$(render "${ds[@]}" --set-json 'resolvers.updateStrategy="RollingUpdate"' 2>&1); then
  bad "updateStrategy takes a string"
elif grep -q 'schema' <<<"$out" && grep -Eq "resolvers[./]updateStrategy" <<<"$out"; then
  ok "updateStrategy is an object (values.schema.json)"
else
  bad "updateStrategy as a string: unexpected error: $out"
fi
# A DaemonSet takes exactly one of maxUnavailable and maxSurge above zero.
for ru in maxUnavailable=1 maxSurge=0 "maxSurge=0%" "maxUnavailable=25%"; do
  if out=$(render "${ds[@]}" --set "resolvers.updateStrategy.rollingUpdate.$ru" 2>&1); then
    bad "rollingUpdate.$ru alone renders"
  elif grep -q 'exactly one of maxUnavailable and maxSurge' <<<"$out"; then
    ok "rollingUpdate.$ru alone is refused"
  else
    bad "rollingUpdate.$ru alone: unexpected error: $out"
  fi
done
render "${scaled[@]}" --set resolvers.updateStrategy.rollingUpdate.maxUnavailable=1 > /dev/null \
  && ok "the Deployment doesn't read updateStrategy" || bad "the Deployment refuses an updateStrategy it doesn't use"
for ru in --set=resolvers.updateStrategy.rollingUpdate.maxSurge=-1 --set-string=resolvers.updateStrategy.rollingUpdate.maxSurge=1 \
  --set=resolvers.updateStrategy.rollingUpdate.maxSurge=half --set=resolvers.updateStrategy.rollingUpdate.partition=1; do
  if out=$(render "${ds[@]}" "$ru" 2>&1); then
    bad "$ru renders"
  elif grep -q 'schema' <<<"$out" && grep -Eq "resolvers[./]updateStrategy[./]rollingUpdate" <<<"$out"; then
    ok "${ru#*rollingUpdate.} is refused by the values schema"
  else
    bad "$ru: unexpected error: $out"
  fi
done
# A surge pod starts on the node of the pod it replaces: a required anti-affinity between
# resolver pods would leave it pending, so the DaemonSet refuses it unless the old pod stops first.
apart() { # the selector of a required anti-affinity between resolver pods
  printf '%s\n' 'resolvers:' '  affinity:' '    podAntiAffinity:' '      requiredDuringSchedulingIgnoredDuringExecution:' \
    '        - topologyKey: kubernetes.io/hostname' '          labelSelector:' "            $1"
}
apart 'matchLabels: { app.kubernetes.io/component: resolver }' > "$tmp/apart-labels.yaml"
apart 'matchExpressions: [{ key: app.kubernetes.io/component, operator: In, values: [resolver] }]' > "$tmp/apart-expr.yaml"
apart 'matchLabels: { app: something-else }' > "$tmp/apart-other.yaml"
for f in labels expr; do
  if out=$(render "${ds[@]}" -f "$tmp/apart-$f.yaml" 2>&1); then
    bad "a required anti-affinity between resolver pods renders with a surge ($f)"
  elif grep -q 'required podAntiAffinity between resolver pods' <<<"$out"; then
    ok "a required anti-affinity between resolver pods is refused with a surge ($f)"
  else
    bad "anti-affinity ($f): unexpected error: $out"
  fi
  render "${ds[@]}" -f "$tmp/apart-$f.yaml" --set resolvers.updateStrategy.rollingUpdate.maxUnavailable=1 \
    --set resolvers.updateStrategy.rollingUpdate.maxSurge=0 > /dev/null \
    && ok "and taken when the old pod stops first ($f)" || bad "the anti-affinity is refused without a surge ($f)"
  render "${scaled[@]}" -f "$tmp/apart-$f.yaml" > /dev/null \
    && ok "the Deployment takes it ($f)" || bad "the Deployment refuses the anti-affinity ($f)"
done
render "${ds[@]}" -f "$tmp/apart-other.yaml" > /dev/null \
  && ok "an anti-affinity to other pods is taken" || bad "an anti-affinity to other pods is refused"
for kind in Deployment DaemonSet; do
  if out=$(render "${scaled[@]}" --set "resolvers.kind=$kind" --set hostNetwork=true 2>&1); then
    bad "mode: scaled with hostNetwork renders ($kind)"
  elif grep -q "mode: scaled with hostNetwork isn't supported yet" <<<"$out"; then
    ok "mode: scaled with hostNetwork is refused ($kind)"
  else
    bad "hostNetwork ($kind): unexpected error: $out"
  fi
done

exit "$fail"
