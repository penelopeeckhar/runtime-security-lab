# Runtime Security Lab: Falco, Tetragon and Tracee on Kubernetes

A hands-on lab that follows one idea from start to finish: **observe, detect, tune, block, contain, preserve evidence**.
It runs on a single-node `kind` cluster (Cilium CNI) and combines three eBPF runtime security tools:

| Tool | Role in this lab | Acts on the workload? |
|------|------------------|-----------------------|
| **Falco** | Detects suspicious behaviour with custom rules and sends alerts | No (alerts only) |
| **Tetragon** | Observes and **blocks** a forbidden action inside the kernel | Yes (`Sigkill`) |
| **Tracee** | Records raw events for investigation | No |

Every result shown below comes from a real run on the lab VM. The screenshots are in [`docs/img`](docs/img).

---

## Table of contents

1. [Architecture](#1-architecture)
2. [Environment and versions](#2-environment-and-versions)
3. [Repository layout](#3-repository-layout)
4. [Quick start](#4-quick-start)
5. [Part 1: Falco, observe and detect](#5-part-1-falco-observe-and-detect)
6. [Part 2: Custom Falco rules](#6-part-2-custom-falco-rules)
7. [Part 3: Tuning a noisy alert](#7-part-3-tuning-a-noisy-alert)
8. [Part 4: Tetragon, detect and block](#8-part-4-tetragon-detect-and-block)
9. [Part 5: Tracee, investigate](#9-part-5-tracee-investigate)
10. [Falco vs Tetragon vs Tracee](#10-falco-vs-tetragon-vs-tracee)
11. [Part 6: Incident response](#11-part-6-incident-response)
12. [Part 7: Hardening extension](#12-part-7-hardening-extension)
13. [Results summary](#13-results-summary)
14. [Limits and lessons learned](#14-limits-and-lessons-learned)
15. [Security notes](#15-security-notes)

---

## 1. Architecture

![Architecture of the lab](docs/img/architecture.png)

Workloads in three namespaces make system calls. The Linux kernel exposes those events through eBPF.
Falco, Tetragon and Tracee each read them, but they do different jobs:

* **Falco** turns events into alerts. Falcosidekick forwards them to a UI and exposes Prometheus metrics.
* **Tetragon** can kill the offending process in the kernel, so the action never completes.
* **Tracee** keeps raw events for later analysis. It was installed temporarily because the VM has only 4 vCPUs.
* **Cilium** enforces the quarantine `NetworkPolicy`.

### The security chain

![Runtime security chain](docs/img/pipeline.png)

| Step | Question answered | Tool | Section |
|------|-------------------|------|---------|
| 1 Observe | What is happening in my containers? | Falco, Tetragon, Tracee | 5, 8, 9 |
| 2 Detect | Which behaviour is suspicious? | Falco custom rules | 6 |
| 3 Tune | How do I remove false positives without going blind? | Rule exceptions | 7 |
| 4 Block | Can I stop the action itself? | Tetragon `Sigkill` | 8 |
| 5 Contain | How do I isolate a compromised Pod? | Cilium `NetworkPolicy` | 11 |
| 6 Preserve | How do I keep proof before cleaning up? | Logs, spec, debug container, SHA-256 | 11 |

---

## 2. Environment and versions

| Component | Version |
|-----------|---------|
| Host | Debian VM, 4 vCPU, about 9.7 GB RAM |
| Kernel | 6.12.111+deb13-amd64 (BTF available at `/sys/kernel/btf/vmlinux`) |
| Kubernetes | v1.37.0 in `kind`, single node `kind-control-plane` |
| CNI | Cilium 1.20.5 (enforces `NetworkPolicy`) |
| Falco | 0.45.2, Helm chart 9.2.2, driver `modern_ebpf`, container plugin 0.7.6 |
| Falcosidekick UI | port 2802 (lab credentials `admin` / `admin`), metrics on port 2801 |
| Tetragon | Helm chart 1.8.0 |
| Tracee | Helm chart 0.24.1 (uninstalled after collecting evidence) |

The kernel must expose BTF because the `modern_ebpf` driver and Tetragon both rely on it.

![Kernel BTF check](docs/img/01-noyau-btf.png)

The `kind` cluster is created without its default CNI so that Cilium can be installed and can enforce network policies.

![Cilium ready](docs/img/02-cilium.png)

---

## 3. Repository layout

Main files of this repository (run `ls -R` to see everything, including numbered manifests):

```text
.
├── README.md                      this file
├── custom-rules.yaml              custom Falco rules
├── falco-values-base.yaml         Falco Helm values before tuning
├── falco-values.yaml              Falco Helm values after tuning (exceptions)
├── tetragon-values.yaml           Tetragon Helm values
├── tracee-values.yaml             Tracee Helm values
├── manifests/                     numbered Kubernetes manifests
│   ├── 60-tetragon-detect-shadow.yaml
│   ├── 61-tetragon-enforce-shadow-ns.yaml
│   └── 71-hardened-noncompliant.yaml
├── scripts/
│   └── count-alerts.sh            counts Falco alerts for a Pod over N seconds
└── docs/img/                      screenshots and diagrams used in this README
```

---

## 4. Quick start

### 4.1 Cluster with Cilium

The cluster must start **without** the default CNI. The two settings that matter in the `kind` config are shown below
(adapt names and ports to your own file).

```yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: "10.244.0.0/16"
```

Create the cluster, then install Cilium and wait until the node is `Ready`.

```bash
kind create cluster --config kind-config.yaml
cilium install
cilium status --wait
kubectl get nodes
```

### 4.2 Install the three tools

```bash
# Falco + Falcosidekick + UI
helm install falco falcosecurity/falco --version 9.2.2 \
  --namespace falco --create-namespace -f falco-values-base.yaml

# Tetragon
helm install tetragon cilium/tetragon --version 1.8.0 \
  -n kube-system -f tetragon-values.yaml

# Tracee (temporary, heavy on a 4 vCPU VM)
helm install tracee aqua/tracee --version 0.24.1 \
  -n tracee-system --create-namespace -f tracee-values.yaml
```

### 4.3 Test Pods

These namespaces hold the lab workloads and tools:

| Namespace | Pods | Purpose |
|-----------|------|---------|
| `detection-lab` | `test-shell`, `probe-demo`, `webapp`, `client` | Falco detection, tuning, incident |
| `enforcement-lab` | `enforce-test` | Tetragon blocking |
| `hardened-lab` | `hardened` | Pod Security `restricted` extension |
| `falco`, `kube-system`, `tracee-system` | tools | Falco, Tetragon, Tracee |

Lab Pods intentionally run as root so that file reads and shells are easy to trigger.

---

## 5. Part 1: Falco, observe and detect

Falco runs as a DaemonSet with the `modern_ebpf` driver. Check that its Pods are running and that the driver loaded.

![Falco Pods](docs/img/03-falco-pods.png)

![Falco driver](docs/img/04-falco-driver.png)

Opening a shell in a test Pod triggers the first alert from the default rule set.

![First Falco alert](docs/img/05-falco-premiere-alerte.png)

Falcosidekick forwards every alert to its web UI (`kubectl port-forward` on port 2802).
The **Events** tab shows the alerts raised by activity in `test-shell`: a critical `Shadow File Read` and a warning `Read sensitive file untrusted`.

![Falcosidekick UI, Events tab](docs/img/06-falcosidekick-ui.png)

---

## 6. Part 2: Custom Falco rules

Custom rules are loaded through the Helm `customRules` value and checked with `falco --validate`.

![Rules validated](docs/img/07-falco-validate.png)

Three rules were written. They share macros (`spawned_process`, `container`, `open_read`) and lists
(`lab_namespaces`, `shell_binaries`, `shadow_allowed_readers`).

| # | Rule | Condition (summary) | Priority | MITRE ATT&CK |
|---|------|---------------------|----------|--------------|
| 1 | `Unexpected Shell in detection-lab` | a shell binary starts in a lab namespace | WARNING | T1059.004 |
| 2 | `Shadow File Read in detection-lab` | `/etc/shadow` opened for reading by a process not in the allowed list | CRITICAL | T1003.008 |
| 3 | Outbound TCP connection | a container opens an outbound TCP connection | NOTICE | T1071 |

Rule 1 and rule 2 in full:

```yaml
- rule: Unexpected Shell in detection-lab
  desc: A shell was started inside a lab container
  condition: >
    spawned_process and container
    and k8s.ns.name in (lab_namespaces)
    and proc.name in (shell_binaries)
  output: >
    Shell in container (ns=%k8s.ns.name pod=%k8s.pod.name
    cmd=%proc.cmdline user=%user.name)
  priority: WARNING
  tags: [container, shell, mitre_execution, T1059.004]

- rule: Shadow File Read in detection-lab
  desc: /etc/shadow was opened for reading
  condition: >
    open_read and container
    and k8s.ns.name in (lab_namespaces)
    and fd.name = /etc/shadow
    and not proc.name in (shadow_allowed_readers)
  output: >
    Shadow read (ns=%k8s.ns.name pod=%k8s.pod.name
    cmd=%proc.cmdline file=%fd.name)
  priority: CRITICAL
  tags: [container, filesystem, T1003.008]
```

Both rules fire and show up in the Falco logs.

![Custom rules firing](docs/img/08-regles-alertes.png)

> The exact output strings above are illustrative. The authoritative version is `custom-rules.yaml` in this repository.

### Two problems found on the way

* **Rule 2 was silently masked.** With the default `rule_matching: first`, the built-in rule *Read sensitive file untrusted* matched the same event first, so the custom rule never fired. Setting `rule_matching: all` makes every matching rule fire.
* **Rule 3 never fired.** Falco's built-in `outbound` macro ignores private (RFC 1918) addresses, and all traffic inside the cluster is private. Rule 3 was rewritten without that macro.

Also note that alerts come out as JSON because the Falco Pod has `tty: true`, and that the `parent` field is `<NA>` for processes started with `kubectl exec`.

---

## 7. Part 3: Tuning a noisy alert

`probe-demo` has a liveness probe that runs `sh -c test -f /tmp/healthy` every 5 seconds.
Each run starts a shell, so rule 1 fires continuously. This is a false positive that would drown real alerts.

Measurement with the helper script (a clean run, after a few attempts disturbed by VM freezes):

```bash
~/tp8/scripts/count-alerts.sh probe-demo 120 "Unexpected Shell in detection-lab" 3
```

**Before tuning: 24 alerts in 120 seconds.**

![Probe-demo before tuning](docs/img/09-probe-avant-tuning.png)

The fix is an **exception on two fields at once** (Pod name and exact command line), not a blanket silence.
Each exception has an owner, a creation date and a review date.

| Exception | Fields | Values |
|-----------|--------|--------|
| `probe_demo_liveness` | `k8s.pod.name`, `proc.cmdline` | `probe-demo`, `sh -c test -f /tmp/healthy` |
| `probe_demo_entrypoint` | `k8s.pod.name`, `proc.cmdline` | `probe-demo`, `sh -c touch /tmp/healthy; sleep 3600` |

Owner: Abir Majdi. Created 2026-12-15. Review date 2027-03-16.

![Exceptions in the rule](docs/img/10-exceptions.png)

**After tuning: 0 alerts in 120 seconds.**

![Probe-demo after tuning](docs/img/11-probe-apres-tuning.png)

The exception is narrow on purpose. A manual `kubectl exec` into the same Pod still raises the alert.

![Manual exec still alerts](docs/img/12-exec-manuel-alerte.png)

| Measurement | Alerts in 120 s |
|-------------|-----------------|
| Before tuning | 24 |
| After tuning | 0 |
| Manual `kubectl exec` after tuning | still alerts |

---

## 8. Part 4: Tetragon, detect and block

Tetragon works in the kernel and can act, not only report.

### 8.1 Observation without any policy

With no `TracingPolicy`, Tetragon still reports process start and exit events.

![Tetragon without policy](docs/img/13-tetragon-sans-politique.png)

### 8.2 Detection policy (cluster scope)

`detect-shadow-read` hooks the kernel function `security_file_permission` and reports reads of `/etc/shadow`.

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: detect-shadow-read
spec:
  kprobes:
    - call: "security_file_permission"
      syscall: false
      args:
        - index: 0
          type: "file"
        - index: 1
          type: "int"
      selectors:
        - matchArgs:
            - index: 0
              operator: "Equal"
              values: ["/etc/shadow"]
            - index: 1
              operator: "Equal"
              values: ["4"]
```

![Tetragon detection event](docs/img/14-tetragon-detection.png)

### 8.3 Enforcement policy (one namespace)

`enforce-shadow-read` is a `TracingPolicyNamespaced` in `enforcement-lab`. It uses the same hook and adds an action:

```yaml
      selectors:
        - matchArgs: [ ... same arguments ... ]
          matchActions:
            - action: Sigkill
```

![Tetragon policies installed](docs/img/15-tetragon-politiques.png)

The policy is **scoped to a namespace**, so the same action in another namespace is not touched.

![Enforcement in enforcement-lab](docs/img/16-tetragon-enforcement.png)

![Sigkill result](docs/img/17-tetragon-sigkill.png)

| Namespace | Command | Exit code | Meaning |
|-----------|---------|-----------|---------|
| `enforcement-lab` | read `/etc/shadow` | **137** | killed by `SIGKILL` (128 + 9) |
| `detection-lab` | read `/etc/shadow` | **0** | allowed (Falco alerts only) |

---

## 9. Part 5: Tracee, investigate

Tracee was installed with its operator and a `Policy` CRD limited to `test-shell`, collecting three event types:
`sched_process_exec`, `security_file_open` and `security_socket_connect`.

![Tracee events](docs/img/18-tracee-evenements.png)

Tracee is heavy: with Falco and Tetragon already running, it pushed the 4 vCPU VM to a very high load.
It was **uninstalled once the three events were collected**.

---

## 10. Falco vs Tetragon vs Tracee

| Criterion | Falco | Tetragon | Tracee |
|-----------|-------|----------|--------|
| Main purpose | Alert on suspicious behaviour | Observe and enforce in the kernel | Collect raw events for investigation |
| Can block an action | No | **Yes** (`Sigkill`) | No |
| Rule language | Falco rules (YAML + conditions) | `TracingPolicy` CRDs (kprobes) | `Policy` CRD (event selection) |
| Kubernetes context in events | Yes (container plugin) | Yes | Yes |
| Output used here | JSON alerts, UI, Prometheus metrics | JSON events | Event stream |
| Weight on a small VM | Moderate | Moderate | **High** |
| Best at | Detection and alert routing | Prevention | Forensics and root cause |

They complement each other: Falco tells you something happened, Tetragon can stop it, Tracee helps you understand it afterwards.

---

## 11. Part 6: Incident response

A simulated attacker uses the `webapp` Pod in `detection-lab`.

### 11.1 Detect the chain

Falco raises five alerts that tell one story:

| Order | Alert | Priority | ATT&CK |
|-------|-------|----------|--------|
| 1 | Unexpected Shell in detection-lab | Warning | T1059.004 |
| 2 | Read sensitive file untrusted | Warning | T1555 |
| 3 | Shadow File Read in detection-lab | Critical | T1003.008 |
| 4 | Contact K8S API Server From Container | Notice | T1565 |
| 5 | Outbound TCP Connection | Notice | T1071 |

![Alert chain](docs/img/19-chaine-alertes.png)

One alert in detail (the connection goes to the in-cluster API server `10.96.0.1:443`):

![Alert detail](docs/img/20-alerte-detail.png)

### 11.2 Measure with Prometheus metrics

Falcosidekick exposes counters on port 2801:

* `falcosecurity_falcosidekick_falco_events_total`
* `falcosecurity_falcosidekick_inputs_total`
* `falcosecurity_falcosidekick_outputs_total`

```promql
sum by (rule) (rate(falcosecurity_falcosidekick_falco_events_total[5m]))
```

![Metrics](docs/img/21-metriques.png)

### 11.3 Contain, without deleting

The Pod is isolated with a `NetworkPolicy` that selects `quarantine=true` and declares both policy types with **no allow rule**.
The Pod stays alive (so evidence stays alive) but cannot send or receive traffic. Removing the `app` label also takes it out of the Service, and the Deployment starts a healthy replacement.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: quarantine
  namespace: detection-lab
spec:
  podSelector:
    matchLabels:
      quarantine: "true"
  policyTypes:
    - Ingress
    - Egress
```

```bash
kubectl -n detection-lab label pod <pod-name> quarantine=true app-
```

![Quarantine](docs/img/22-quarantaine.png)

> Cilium needs a short moment to regenerate the endpoint. The very first connectivity tests ran before the policy was applied, so verification was repeated and the result kept as evidence.

### 11.4 Preserve evidence

Before anything is deleted, the following is saved and hashed:

| File | Content |
|------|---------|
| `pod-web.log` | container logs |
| `pod-spec.yaml` | Pod specification at the time of the incident |
| `falco-alerts-webapp.jsonl` | Falco alerts for the Pod |
| `debug-forensic.txt` | output of `kubectl debug` (ephemeral container) |
| `SHA256SUMS` | hashes of the files above |

```bash
sha256sum -c SHA256SUMS
```

![Evidence integrity](docs/img/23-preuves-sha256.png)

Every line returns OK (shown as "Réussi" in the French locale), so the evidence has not changed since collection.

---

## 12. Part 7: Hardening extension

Prevention and detection are complementary. The `hardened-lab` namespace enforces Pod Security `restricted`.

* A **privileged Pod is refused** at admission with `violates PodSecurity "restricted:latest"`.
* A **compliant Pod** runs as uid `10001`, with Seccomp mode 2, no capabilities (`CapEff` = 0) and a read-only root file system.

| Check | Result |
|-------|--------|
| Running user | uid 10001 |
| Seccomp | 2 (filter) |
| Effective capabilities | 0 |
| `touch /etc/test` | `Read-only file system` |
| Privileged Pod | refused by Pod Security |
| Shell in the hardened Pod | still seen by Falco (count at least 1) |

![Hardened Pod](docs/img/24-hardened.png)

![Refusal and Falco detection](docs/img/25-hardened-refus-falco.png)

---

## 13. Results summary

| Objective | Result |
|-----------|--------|
| Falco running with `modern_ebpf` | Done |
| Custom rules (shell, `/etc/shadow`, outbound TCP) | Done, `rule_matching: all` required |
| False positive removed | 24 alerts per 120 s reduced to 0, manual exec still detected |
| Kernel-level blocking | Exit 137 in `enforcement-lab`, exit 0 in `detection-lab` |
| Raw event capture | 3 Tracee event types for `test-shell` |
| Incident chain | 5 correlated alerts, metrics and PromQL |
| Containment | `NetworkPolicy` quarantine, Pod kept |
| Evidence | Files hashed, `sha256sum -c` all OK |
| Hardening | Restricted Pod, privileged Pod refused, Falco still detects |

---

## 14. Limits and lessons learned

* **Resources.** Falco, Tetragon and Tracee together saturated 4 vCPUs and froze the VM several times (load average above 90). Tracee was removed after use, and the alert counter script detects freezes and repeats stalled attempts.
* **Slow network.** Image pulls were very slow (about 300 KiB/s), which stretched every install.
* **Rule matching.** The default `rule_matching: first` hides rules that overlap with built-in ones.
* **Built-in macros.** Falco's `outbound` macro skips private addresses, so it is useless for in-cluster traffic.
* **Missing parent.** The `parent` process is `<NA>` for `kubectl exec` processes, so rules cannot rely on it.
* **Test duration.** `sleep 86400` replaced `sleep 3600` in a test Pod because the Pod had ended as `Succeeded`.
* **Root Pods.** Lab Pods run as root on purpose. Do not copy that to production.
* **Privileged Falco.** Falco runs privileged because the `modern_ebpf` driver needs it.
* **Exceptions expire.** The tuning exceptions have an owner and a review date (2027-03-16) so they do not become permanent blind spots.

---

## 15. Security notes

* The Falcosidekick UI uses the default `admin` / `admin` credentials. This is acceptable for a throw-away lab only. Change it, and do not expose the port, anywhere else.
* No secret, token or private key is stored in this repository. Do not commit kubeconfig files or signing keys.
* Only use this lab on a cluster you own. The simulated attack steps are meant for your own test environment.

---

## Credits

Author: Abir Majdi, ENSA Fès (USMBA), GDNC.
Tools: [Falco](https://falco.org), [Tetragon](https://tetragon.io), [Tracee](https://aquasecurity.github.io/tracee/), [Cilium](https://cilium.io), [kind](https://kind.sigs.k8s.io).
