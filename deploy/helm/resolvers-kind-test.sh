#!/usr/bin/env bash
# REQ: OPS-002, OPS-003, CLU-009 (ADR-234, T35.1). `resolvers.kind` in `mode: scaled`:
#   1. `Deployment` (the default) renders a Deployment with `resolvers.replicas` pods that
#      starts a new pod before it stops an old one;
#   2. `DaemonSet` renders a DaemonSet of the same name with the same pod template, no
#      `replicas`, and the same rollout; nothing else in the release changes;
#   3. the values schema refuses another kind, `hostNetwork` stays refused with either kind, and
#      so does a required anti-affinity that selects the resolver pods.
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
printf '%s\n' '  updateStrategy:' '    type: RollingUpdate' '    rollingUpdate: { maxUnavailable: 0, maxSurge: 1 }' > "$tmp/us.want"
same "updateStrategy: the new pod first, one node at a time" "$tmp/us.want" "$tmp/us.got"
template_of "$tmp/deploy.yaml" > "$tmp/deploy-template.yaml"
template_of "$tmp/ds.yaml" > "$tmp/ds-template.yaml"
[ "$(wc -l < "$tmp/ds-template.yaml")" -gt 100 ] || bad "the pod template wasn't found in the render"
same "the DaemonSet's pod template is the Deployment's" "$tmp/deploy-template.yaml" "$tmp/ds-template.yaml"

resolvers "${ds[@]}" --set resolvers.replicas=7 > "$tmp/ds-replicas.yaml"
same "resolvers.replicas is not used with a DaemonSet" "$tmp/ds.yaml" "$tmp/ds-replicas.yaml"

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
# A surge pod starts on the node of the pod it replaces: a required anti-affinity that selects
# the resolver pods (by any of their labels) would leave it pending, so the DaemonSet refuses it.
apart() { # the selector of a required anti-affinity between resolver pods
  printf '%s\n' 'resolvers:' '  affinity:' '    podAntiAffinity:' '      requiredDuringSchedulingIgnoredDuringExecution:' \
    '        - topologyKey: kubernetes.io/hostname' '          labelSelector:' "            $1"
}
apart 'matchLabels: { app.kubernetes.io/component: resolver }' > "$tmp/apart-labels.yaml"
apart 'matchExpressions: [{ key: app.kubernetes.io/component, operator: In, values: [resolver] }]' > "$tmp/apart-expr.yaml"
apart 'matchLabels: { app.kubernetes.io/instance: rk }' > "$tmp/apart-instance.yaml"
apart 'matchExpressions: [{ key: app.kubernetes.io/component, operator: Exists }]' > "$tmp/apart-exists.yaml"
apart '{}' > "$tmp/apart-empty.yaml"
apart 'matchLabels: { team: dns }' > "$tmp/apart-podlabels.yaml"
apart 'matchLabels: { app: something-else }' > "$tmp/apart-other.yaml"
apart 'matchLabels: { app.kubernetes.io/component: resolver, app.kubernetes.io/instance: other }' > "$tmp/apart-instance-other.yaml"
apart 'matchExpressions: [{ key: app.kubernetes.io/component, operator: NotIn, values: [resolver] }]' > "$tmp/apart-notin.yaml"
for f in labels expr instance exists empty podlabels; do
  extra=()
  [[ "$f" == podlabels ]] && extra=(--set podLabels.team=dns)
  if out=$(render "${ds[@]}" "${extra[@]}" -f "$tmp/apart-$f.yaml" 2>&1); then
    bad "a required anti-affinity between resolver pods renders with a surge ($f)"
  elif grep -q 'required podAntiAffinity that selects the resolver pods' <<<"$out"; then
    ok "a required anti-affinity between resolver pods is refused with a surge ($f)"
  else
    bad "anti-affinity ($f): unexpected error: $out"
  fi
  render "${scaled[@]}" "${extra[@]}" -f "$tmp/apart-$f.yaml" > /dev/null \
    && ok "the Deployment takes it ($f)" || bad "the Deployment refuses the anti-affinity ($f)"
done
for f in other instance-other notin; do
  render "${ds[@]}" -f "$tmp/apart-$f.yaml" > /dev/null \
    && ok "an anti-affinity to other pods is taken ($f)" || bad "an anti-affinity to other pods is refused ($f)"
done
printf '%s\n' 'resolvers:' '  affinity:' '    podAntiAffinity:' '      requiredDuringSchedulingIgnoredDuringExecution:' \
  '        - topologyKey: kubernetes.io/hostname' '          namespaces: [elsewhere]' '          labelSelector: {}' > "$tmp/apart-ns.yaml"
render "${ds[@]}" -f "$tmp/apart-ns.yaml" > /dev/null \
  && ok "an anti-affinity to another namespace's pods is taken" || bad "an anti-affinity to another namespace is refused"
apart 'matchLabels: { other-app: "" }' > "$tmp/apart-absent.yaml"
render "${ds[@]}" -f "$tmp/apart-absent.yaml" > /dev/null \
  && ok "an anti-affinity to a label the resolver pods don't carry is taken" || bad "a label the resolver pods lack is matched as empty"
printf '%s\n' 'resolvers:' '  affinity:' '    podAntiAffinity:' '      requiredDuringSchedulingIgnoredDuringExecution:' \
  '        - topologyKey: kubernetes.io/hostname' '          matchLabelKeys: [controller-revision-hash]' \
  '          labelSelector: { matchLabels: { app.kubernetes.io/component: resolver } }' > "$tmp/apart-revision.yaml"
render "${ds[@]}" -f "$tmp/apart-revision.yaml" > /dev/null \
  && ok "an anti-affinity within one revision (matchLabelKeys) is taken" || bad "matchLabelKeys is refused"
sed 's|matchLabelKeys: \[controller-revision-hash\]|mismatchLabelKeys: [app.kubernetes.io/instance]|' "$tmp/apart-revision.yaml" > "$tmp/apart-mismatch.yaml"
render "${ds[@]}" -f "$tmp/apart-mismatch.yaml" > /dev/null \
  && ok "an anti-affinity to other releases (mismatchLabelKeys) is taken" || bad "mismatchLabelKeys on a chart label is refused"
# Label keys that leave the old pod selected: one the old and new pods share, one a DaemonSet's
# pods don't carry (Kubernetes ignores it), and a mismatch on the revision.
for keys in "matchLabelKeys: [app.kubernetes.io/instance]" "matchLabelKeys: [pod-template-hash]" "mismatchLabelKeys: [controller-revision-hash]"; do
  sed "s|matchLabelKeys: \[controller-revision-hash\]|$keys|" "$tmp/apart-revision.yaml" > "$tmp/apart-keys.yaml"
  if out=$(render "${ds[@]}" -f "$tmp/apart-keys.yaml" 2>&1); then
    bad "$keys renders with a surge"
  elif grep -q 'required podAntiAffinity that selects the resolver pods' <<<"$out"; then
    ok "$keys still selects the old pod and is refused"
  else
    bad "$keys: unexpected error: $out"
  fi
done
printf '%s\n' 'resolvers:' '  affinity:' '    podAntiAffinity:' '      requiredDuringSchedulingIgnoredDuringExecution:' \
  '        - topologyKey: kubernetes.io/hostname' '          namespaces: [elsewhere]' '          namespaceSelector: {}' \
  '          labelSelector: {}' > "$tmp/apart-allns.yaml"
if out=$(render "${ds[@]}" -f "$tmp/apart-allns.yaml" 2>&1); then
  bad "an anti-affinity over every namespace renders with a surge"
elif grep -q 'required podAntiAffinity that selects the resolver pods' <<<"$out"; then
  ok "an anti-affinity over every namespace (namespaceSelector: {}) is refused"
else
  bad "namespaceSelector {}: unexpected error: $out"
fi
render "${ds[@]}" --set-json 'resolvers.affinity={"podAntiAffinity":null}' > /dev/null \
  && ok "a null podAntiAffinity is taken" || bad "a null podAntiAffinity fails the render"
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
