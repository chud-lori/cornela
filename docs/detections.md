# Detection Reference

Every Cornela finding names what it saw, how risky that is, and which public framework it maps to. This page lists each detection, the signal behind it, and where that signal stops being reliable.

A finding is a signal for an engineer to investigate. It does not prove exploitation.

## Framework Mapping

JSON output carries two mapping fields on every finding:

- `mitre_attack`: the MITRE ATT&CK technique ID.
- `cis`: the CIS Docker Benchmark v1.6.0 control, or `null` where no control applies.

Static findings appear in a `findings` array next to the existing `reasons` array on the host, on each container, and on each CVE profile. Informational lines carry `null` for both fields. Runtime sequence findings carry the two fields on every JSONL line and in `sequence_findings`.

Techniques used:

| ID | Technique |
|---|---|
| T1611 | Escape to Host |
| T1068 | Exploitation for Privilege Escalation |
| T1547.006 | Boot or Logon Autostart Execution: Kernel Modules and Extensions |
| T1548 | Abuse Elevation Control Mechanism |
| T1055.008 | Process Injection: Ptrace System Calls |
| T1562.006 | Impair Defenses: Indicator Blocking |

## Runtime Detections

These come from `cornela monitor`. Origin decides severity for detections that legitimate host software can also trigger: a process in a container cgroup is the strongest case, a process outside any container whose host origin cannot be confirmed is next, and a process confirmed to share Cornela's mount namespace is informational.

| Finding | Signal | Risk | MITRE | CIS |
|---|---|---|---|---|
| Copy Fail shape | `af_alg_socket` and `splice` from one process within 30 seconds | medium | T1068 | none |
| Copy Fail chain | the pair above plus a UID transition to root | critical | T1068 | none |
| Namespace and mount | `namespace_change` and `mount_attempt` within 30 seconds | high | T1611 | none |
| bpf syscall | `bpf_attempt` | critical / high / low by origin | T1611 | none |
| Kernel module | `module_load` | critical / high / low by origin | T1547.006 | none |
| Capability change | `capability_change` | high | T1548 | none |
| Keyring use | `keyring_access` | medium | T1068 | none |
| Sensitive procfs write | `sensitive_proc_write` | critical to low, see below | T1611 | none |
| io_uring from a container | `io_uring_setup` | high / medium / low by origin | T1562.006 | 5.22 |
| Dirty Pipe shape | `short_splice` before a UID transition to root | high | T1068 | none |
| Leaky Vessels shape | container exec holding a directory outside its mount namespace | high | T1611 | none |

### Sensitive procfs write (runc CVE-2025-31133, CVE-2025-52565, CVE-2025-52881)

What it detects: a process opening one of a fixed set of procfs files for writing. Two groups are watched:

- Host kernel control files: `/proc/sys/kernel/core_pattern`, `/proc/sys/kernel/modprobe`, `/proc/sysrq-trigger`. A container that can write these can make the host kernel run a program or act on the whole machine.
- Paths that container runtimes mask with `/dev/null`: `/proc/kcore`, `/proc/keys`, `/proc/timer_list`, `/proc/sched_debug`, `/proc/latency_stats`, `/proc/timer_stats`. No ordinary program writes to these. The 2025 runc issues let a container turn a masked path into a bind mount of a real procfs file, so a write to a masked path is the point where that redirect would take effect.

Why it is behaviour-based: the 2025 runc issues all end with the container writing to a host kernel interface it should never reach. Cornela watches for that write, not for the version string.

How: `openat` and `open` entry probes read the path and keep only write opens of the listed paths; the matching exit probe records whether the open succeeded.

| Origin and outcome | Risk |
|---|---|
| Container, control file opened | critical |
| Container, masked path opened | high |
| Unresolved origin, control file opened | high |
| Unresolved origin, masked path opened | medium |
| Container or unresolved, open failed | medium |
| Host process | low |

Each process is reported once for a successful open and once for a failed one.

### io_uring from a container

What it detects: a process calling `io_uring_setup`. Operations submitted through an io_uring ring run inside the kernel without passing through syscall tracepoints, so a process with a ring can open files, read, write and connect where syscall-based monitoring does not see it.

Why the container case is high: Linux applies seccomp before syscall tracepoints fire, so the event only appears if the container's seccomp profile allowed the call. Docker's default seccomp profile (since 25.0) and containerd's RuntimeDefault profile block io_uring, so seeing it from a container means that protection is missing or was replaced. Host processes such as databases and VM managers use io_uring legitimately and are reported as informational.

The host audit complements this with the `kernel.io_uring_disabled` sysctl.

### Dirty Pipe shape (CVE-2022-0847)

What it detects: a `splice()` shorter than one page followed by a UID transition from non-root to root, by the same process or by a child it started, within 30 seconds, with the splice first.

Why: Dirty Pipe corrupts the page cache of a read-only file through a pipe filled by a short splice, and is used to gain root by modifying a setuid binary or account file. The splice must end inside a single page, so it is always shorter than a page. Calls tied to a known AF_ALG process keep feeding the Copy Fail detection instead.

The lone `short_splice` event is low and hidden by the default filter. Only the sequence is a finding.

The host audit reports whether the kernel version is in the upstream affected range.

### Leaky Vessels shape (CVE-2024-21626)

What it detects: a container process that, at exec time, has its working directory or an open directory file descriptor on a mount that does not appear in its own mount table.

Why: CVE-2024-21626 leaked a host directory descriptor into the container, so the container process started with a working directory on the host filesystem. Every directory a normal container process holds is on one of its own mounts. Cornela compares the kernel's mount ID for the working directory and each directory descriptor against the IDs in `/proc/<pid>/mountinfo`.

The same check runs for every container process in `cornela containers` and `cornela audit`.

## Static Detections

### Host (`cornela audit`)

| Finding | Risk | MITRE | CIS |
|---|---|---|---|
| `algif_aead` loaded, kernel crypto API exposed | medium | T1068 | 1.2.1 |
| seccomp support not detected | medium | T1611 | 1.2.1 |
| neither AppArmor nor SELinux active | medium | T1611 | 1.2.1 |
| unprivileged user namespaces allowed | medium | T1068 | 1.2.1 |
| unprivileged eBPF enabled (`kernel.unprivileged_bpf_disabled=0`) | medium | T1068 | 1.2.1 |
| io_uring enabled for every process (`kernel.io_uring_disabled=0`) | medium | T1562.006 | 1.2.1 |
| kernel in the Dirty Pipe affected range (5.8 up to 5.10.101, 5.15.24 and 5.16.10) | high | T1068 | 1.2.1 |
| runc older than 1.1.12 (CVE-2024-21626) | high | T1611 | 1.2.2 |
| runc older than 1.2.8, 1.3.3 or 1.4.0-rc.3 on its release line (CVE-2025-31133, CVE-2025-52565, CVE-2025-52881) | high | T1611 | 1.2.2 |

Unprivileged user namespaces count as allowed when `kernel.unprivileged_userns_clone` is 1, or when that knob is absent and `user.max_user_namespaces` is above 0. `kernel.apparmor_restrict_unprivileged_userns=1` counts as restricted.

The runc version comes from `runc --version` on `PATH`. Distributions backport fixes without changing the upstream version number, so a high version finding means "check the vendor advisory", not "vulnerable".

### Container (`cornela containers`, `cornela audit`)

| Finding | Risk | MITRE | CIS |
|---|---|---|---|
| shares the host PID namespace | high | T1611 | 5.16 |
| shares the host mount namespace | medium | T1611 | 5.6 |
| shares the host network namespace | medium | T1611 | 5.10 |
| runtime reports host IPC namespace | medium | T1611 | 5.17 |
| seccomp disabled / unreadable / unconfined | high / medium / high | T1611 | 5.22 |
| `no_new_privs` not set | medium | T1548 | 5.26 |
| `CAP_SYS_ADMIN`, `CAP_BPF`, `CAP_DAC_READ_SEARCH` effective | high | T1611 | 5.4 |
| `CAP_SYS_MODULE` effective | high | T1547.006 | 5.4 |
| `CAP_SYS_PTRACE` effective | medium | T1055.008 | 5.4 |
| `CAP_NET_ADMIN` effective | medium | T1611 | 5.4 |
| privileged mode | high | T1611 | 5.5 |
| host root filesystem mounted | high | T1611 | 5.6 |
| Docker socket mounted | high | T1611 | 5.32 |
| `/proc` or `/sys` mounted read-write | medium | T1611 | 5.6 |
| `/proc/sys` not masked read-only | medium | T1611 | 5.6 |
| `/proc/sysrq-trigger` not masked read-only | high | T1611 | 5.6 |
| cgroup v1 hierarchy mounted read-write (`release_agent`) | medium | T1611 | 5.6 |
| procfs entry bind-mounted over a different path (CVE-2025-31133, CVE-2025-52881 shape) | high | T1611 | none |
| devpts terminal mounted outside `/dev` (CVE-2025-52565 shape) | high | T1611 | none |
| directory outside the mount namespace (CVE-2024-21626 shape) | high | T1611 | none |

Container runtimes mask procfs entries by bind-mounting them onto their own path read-only, such as `/sys` onto `/proc/sys`. A procfs mount whose source path differs from where it is mounted is the state the 2025 runc issues leave behind. Likewise the runtime only ever mounts a terminal at `/dev/console` or under `/dev/pts`, so a devpts mount elsewhere means the console mount was redirected.

## What Cannot Be Detected Reliably

These limits come from what eBPF tracepoints can see in Cornela's design, which reads syscall arguments and `/proc` and does not walk kernel structures.

- **io_uring operations.** Once a ring exists, the operations it carries do not hit syscall tracepoints. Cornela sees the `io_uring_setup` call and the host sysctl, not what the ring did afterwards. It also cannot read a seccomp filter's contents; the runtime event only proves the filter allowed the call.
- **DirtyCred and other credential-swap exploits.** These swap kernel credential or file objects through memory corruption. No syscall sequence separates them from normal file and credential use, and they span many CVEs, so a kernel version check cannot name them. The partial signals are the generic UID transition to root, `keyring_access`, and the host kernel exposure findings.
- **Path-based write detection.** The sensitive procfs probe matches absolute path strings. Relative paths opened from a directory descriptor, `openat2`, reopening through `/proc/self/fd`, paths reached through symlinks or extra slashes, and opens submitted through io_uring are not matched. The static mount checks are the complement.
- **CVE-2025-52881 itself.** That issue redirects writes runc makes during container setup, and runc opens those files through descriptors and paths that do not name the real target. Cornela sees the result instead: the rebound procfs mount, a later write to a control file from the container, and the runc version.
- **The Dirty Pipe write.** The write that corrupts the page cache is an ordinary pipe write, far too frequent to trace. On kernels with 64 KiB pages a qualifying splice can exceed 4096 bytes and pass the gate. An attack that modifies a host file without a UID transition, such as overwriting a binary a host process runs later, produces no sequence finding.
- **Leaky Vessels after the fact.** The exec-time check reads `/proc` after the event, so a process that exits immediately is missed. Only directory descriptors are compared; leaked regular file descriptors are not reported.
- **runc versions from distributions.** Backported fixes keep the old upstream version string. Confirm with the vendor advisory.
