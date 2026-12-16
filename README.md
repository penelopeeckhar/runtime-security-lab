# TP8 - Kubernetes Runtime Security (Falco, Tetragon, Tracee)

## Goal
Run the chain Observe -> Detect -> Tune -> Block -> Contain -> Preserve evidence on a
single-node kind cluster, with Falco (detection), Tetragon (in-kernel enforcement) and
Tracee (investigation).

## Architecture
- kind cluster `kind` (node `kind-control-plane`, Kubernetes v1.37.0), default CNI disabled.
- Cilium 1.20.5 as CNI: enforces NetworkPolicy (quarantine).
- Falco chart 9.2.2 (Falco 0.45.2), driver `modern_ebpf`, Falcosidekick 2.35.1 + web UI.
- Tetragon chart 1.8.0 (TracingPolicy / TracingPolicyNamespaced).
- Tracee chart 0.24.1 (installed, used, then uninstalled to free CPU).
- Namespaces: `detection-lab`, `enforcement-lab`, `hardened-lab` (PSA restricted, enforce).

## Layout
- `kind-config.yaml`, `cilium-values.yaml`, `tetragon-values.yaml`, `tracee-values.yaml`
- `falco-values-base.yaml` (install), `falco-values-pretuning.yaml` (rules without exceptions),
  `falco-values.yaml` (final, with exceptions), `custom-rules.yaml` (rules extracted for validation)
- `manifests/` lab pods, quarantine NetworkPolicy, Tetragon policies, Tracee policy, hardened pods
- `scripts/count-alerts.sh` counts alerts of a pod over a time window and detects VM stalls

## Main commands
    kind create cluster --config kind-config.yaml --image kindest/node:v1.37.0
    helm install cilium cilium/cilium --version 1.20.5 -n kube-system -f cilium-values.yaml
    helm install falco falcosecurity/falco --version 9.2.2 -n falco --create-namespace -f falco-values-base.yaml
    helm upgrade falco falcosecurity/falco --version 9.2.2 -n falco -f falco-values.yaml --reuse-values
    helm install tetragon cilium/tetragon --version 1.8.0 -n kube-system -f tetragon-values.yaml
    kubectl apply -f manifests/60-tetragon-detect-shadow.yaml
    kubectl apply -f manifests/61-tetragon-enforce-shadow-ns.yaml

## Results
- Falco: shell and /etc/shadow alerts with pod, namespace and image from the container plugin.
- Tuning: `probe-demo` liveness probe = 24 alerts / 120 s before, 0 after (exceptions on the pair
  pod name + command line). A manual `kubectl exec` still alerts, also inside `probe-demo`.
- Tetragon: Sigkill (exit 137) in `enforcement-lab`, same read in `detection-lab` exits 0.
- Tracee: events `sched_process_exec`, `security_file_open`, `security_socket_connect` found.
- Quarantine: label `quarantine=true` + NetworkPolicy; inbound and outbound traffic cut, pod kept.
- Hardened pod accepted; privileged pod rejected by PodSecurity `restricted`.

## Exceptions of rule "Unexpected Shell in detection-lab"
| name | fields | justification | owner | review date |
|---|---|---|---|---|
| probe_demo_liveness | k8s.pod.name = probe-demo, proc.cmdline = `sh -c test -f /tmp/healthy` | exec liveness probe of the demo pod | platform team | 2027-03-16 |
| probe_demo_entrypoint | k8s.pod.name = probe-demo, proc.cmdline = `sh -c touch /tmp/healthy; sleep 3600` | container entrypoint of the demo pod | platform team | 2027-03-16 |

## Limits
- Lab pods `test-shell`, `enforce-test`, `webapp` run as root on purpose (the /etc/shadow read must
  succeed to produce the event); they drop all capabilities and block privilege escalation.
- Falco is privileged (required by the modern eBPF driver). `falco.rule_matching=all` is needed so
  the custom shadow rule is not hidden by the default rule (first match wins).
- The default `outbound` macro ignores RFC1918 addresses; rule 3 uses its own condition.
- The parent process of a `kubectl exec` command can be `<NA>` in Falco alerts.
- Three eBPF agents on a 4 vCPU VM shared with a desktop saturate the CPU: Tracee was removed
  after collecting its events. Image pulls were slow (about 300 KiB/s).
- Cilium needed a short delay to enforce the quarantine after the label change.
