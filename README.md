<p align="center">
  <img src="docs/cornela-icon.png" width="96" height="96" alt="Cornela icon" />
</p>

<h1 align="center">Cornela</h1>

Experimental Container Kernel Auditor for eBPF-based escape risk detection.

Cornela helps engineers audit Linux container servers for shared-kernel escape risk. It checks host hardening, discovers container-like processes, profiles kernel exposure signals, and can watch live syscall sequences with eBPF.

Status: alpha. Cornela is ready for public testing and defensive lab use, but it should not be treated as a mature production security product yet.

## Why This Tool Exists

Containers share the host kernel. That means a weak host configuration, an exposed kernel feature, an over-privileged container, or a suspicious syscall chain can become infrastructure risk, even when the application code looks fine.

Cornela exists to answer practical security questions:

- Is this Linux server hardened enough for container workloads?
- Are container-like processes running with risky capabilities or weak isolation?
- Are kernel features related to known escape paths exposed?
- Do live runtime events show suspicious escape-like behavior?
- What should an engineer fix first?

Cornela is for defensive auditing, DevSecOps checks, blue-team validation, and server hardening. It does not exploit vulnerabilities.

## What It Solves

Container security is often split across too many places: kernel version, loaded modules, cgroups, namespaces, capabilities, seccomp, LSM status, runtime metadata, and live syscall behavior. Cornela brings those signals into one command-line tool and returns explainable findings instead of raw kernel noise.

It helps with:

- hardening Linux container hosts before production use
- checking whether container isolation is weaker than expected
- spotting risky kernel exposure signals such as AF_ALG availability
- detecting suspicious runtime sequences such as `AF_ALG + splice`
- explaining shared-kernel container escape risk in defensive terms
- producing JSON/JSONL output for logs, CI, or security pipelines
- giving engineers concrete remediation direction

## How Cornela Works

Cornela combines static audit signals with live kernel telemetry.

1. It reads host security state from Linux system interfaces such as `/proc`, cgroups, namespaces, loaded module signals, seccomp status, and LSM indicators.
2. It groups container-like processes by cgroup and enriches them with process, namespace, capability, seccomp, and `NoNewPrivs` context.
3. It profiles kernel exposure signals relevant to container escape risk, including the Copy Fail profile and AF_ALG-related indicators.
4. When live monitoring is enabled, it loads a small eBPF program that listens to selected syscall tracepoints.
5. Userspace enriches each kernel event with container/process metadata, filters routine noise, and tracks suspicious sequences over a 30 second window. The window is applied in userspace, not in the eBPF program.
6. Cornela reports findings with severity, reason, affected process/container context, and machine-readable output when requested.

The important part is correlation. Cornela does not alert just because one syscall happened. It looks for meaningful chains, such as a process using AF_ALG and `splice()` close together, then raises the severity if that activity is followed by a root UID transition. Any unprivileged process can produce the AF_ALG and `splice()` pair on its own, so that finding is medium and says exploitation is not confirmed; the root UID transition is what makes it critical.

For a fuller explanation of the Linux, container, and eBPF internals, see [How Cornela Works](docs/how-cornela-works.md). For a reader-friendly Copy Fail walkthrough and safe demo, see [Copy Fail Demo Guide](docs/copy-fail-demo.md). For authorized assessment workflows and reporting guidance, see [Pentest Validation Guide](docs/pentest-validation.md). For supported kernels and what each probe needs, see [Kernel Support](docs/kernel-support.md).

## Architecture

Cornela has two paths: a static audit path for host/container posture and a runtime monitor path for live kernel events.

```text
             ┌──────────────────────────────┐
             │ Linux host / container node  │
             └───────────────┬──────────────┘
                             │
        ┌────────────────────┴────────────────────┐
        │                                         │
        ▼                                         ▼
┌───────────────────┐                   ┌───────────────────┐
│ Static audit      │                   │ eBPF monitor      │
│ /proc, cgroups,   │                   │ syscall           │
│ namespaces, LSM,  │                   │ tracepoints       │
│ runtime metadata  │                   │                   │
└─────────┬─────────┘                   └─────────┬─────────┘
          │                                       │
          ▼                                       ▼
┌───────────────────┐                   ┌───────────────────┐
│ Container         │                   │ Ring buffer       │
│ discovery and     │                   │ kernel events     │
│ risk scoring      │                   │                   │
└─────────┬─────────┘                   └─────────┬─────────┘
          │                                       │
          └────────────────────┬──────────────────┘
                               ▼
                    ┌──────────────────────┐
                    │ Userspace enrichment │
                    │ command line, cgroup,│
                    │ container ID, ns IDs │
                    └──────────┬───────────┘
                               ▼
                    ┌──────────────────────┐
                    │ Sequence correlation │
                    │ risk findings        │
                    └──────────┬───────────┘
                               ▼
                    ┌──────────────────────┐
                    │ Human, JSON, JSONL   │
                    │ reports              │
                    └──────────────────────┘
```

Main components:

- Static audit: reads Linux state from `/proc`, namespace links, cgroups, security module signals, kernel crypto signals, and runtime metadata when available.
- Container analyzer: groups processes by container-like cgroup IDs and scores isolation risk from capabilities, seccomp, `NoNewPrivs`, namespaces, and mounts.
- eBPF probe: attaches to selected syscall tracepoints and sends compact events through a ring buffer.
- Enrichment layer: adds process, command line, cgroup, container ID, and namespace context to raw kernel events.
- Sequence engine: correlates short event chains such as `AF_ALG + splice` or namespace activity plus mount attempts.
- Output layer: prints human-readable reports, JSON summaries, or JSONL event streams for pipelines.

## Why Rust And C

Cornela uses a small C program for the kernel-side eBPF probes and Rust for the userspace tool.

```text
C eBPF code:
  runs through the kernel eBPF verifier
  attaches to syscall tracepoints
  emits compact events to a ring buffer

Rust userspace:
  loads and attaches the eBPF object
  reads ring buffer events
  parses /proc and cgroup metadata
  enriches events with container context
  tracks suspicious syscall sequences
  scores risk and prints reports
```

C is used where Cornela needs low-level eBPF bytecode. Rust is used for the larger security tool around it because it gives memory safety, strong data modeling, safer parsing, easier tests, and good support for structured CLI and JSON/JSONL output.

The important split is:

```text
C: minimal kernel-facing probes
Rust: safer auditor, monitor, correlator, and reporter
```

## Copy Fail Risk In One Minute

Copy Fail matters to container platforms because the container boundary usually shares the host kernel and page cache.

```text
untrusted workload
  -> AF_ALG + splice kernel path
  -> shared host page cache
  -> trusted workload later reads or executes cached bytes
  -> possible higher-privilege impact on an affected kernel
```

Cornela does not run exploit code. It helps defenders inspect this architecture:

- `cornela audit` checks kernel exposure, hardening, runtimes, and detected containers.
- `cornela containers` shows isolation gaps such as capabilities, host namespaces, risky mounts, seccomp, and `NoNewPrivs`.
- `cornela cve CVE-2026-31431` summarizes Copy Fail exposure signals.
- `sudo cornela monitor --events` watches the live `AF_ALG + splice` syscall sequence and related kernel-boundary activity.

For authorized lab validation with external exploit material, see the [Pentest Validation Guide](docs/pentest-validation.md). Public external references include `https://github.com/tgies/copy-fail-c` for a pure Copy Fail PoC and `https://github.com/Percivalll/Copy-Fail-CVE-2026-31431-Kubernetes-PoC` for a Kubernetes/container-escape-oriented PoC. Cornela does not vendor or run that code.

## Install

Install from a published release. Users do not need Rust, Cargo, Git, or the source tree.

```bash
curl -fsSL https://raw.githubusercontent.com/chud-lori/cornela/main/scripts/install-release.sh | sh
```

For a non-root install prefix:

```bash
curl -fsSL https://raw.githubusercontent.com/chud-lori/cornela/main/scripts/install-release.sh | PREFIX="$HOME/.local" sh
```

Manual install from a downloaded release archive:

```bash
tar -xzf cornela-latest-x86_64-linux.tar.gz
cd cornela-*-linux
sudo ./install.sh
```

Release archives are built on an x86_64 Linux runner, so x86_64 is the architecture published today. The installer recognises `aarch64` but no aarch64 archive exists yet, so on aarch64 build from source instead. That path needs `cargo` and `clang`, and asks for `sudo` only for the final copy into `$PREFIX/bin`:

```bash
git clone https://github.com/chud-lori/cornela.git
cd cornela
./scripts/install.sh
```

Release files are published at:

```text
https://github.com/chud-lori/cornela/releases
```

The installer verifies the published SHA-256 checksum and the release signature before unpacking, and refuses to install an archive that fails either check. The signature check uses `cosign` when it is installed, otherwise `gh attestation verify`. If neither is available, the installer stops; set `CORNELA_SKIP_SIGNATURE=1` to accept the checksum alone, for example to install a release published before signing was added.

### Verify a Release

Every release archive is signed in the release workflow with a keyless Sigstore certificate issued to `https://github.com/chud-lori/cornela/.github/workflows/release.yml@refs/tags/<tag>`. There is no long-lived key to distribute: that workflow identity, recorded in the public Rekor transparency log, is what you trust. Each release also carries a CycloneDX SBOM (`cornela.cdx.json`), a SLSA build provenance attestation, and an SBOM attestation bound to the archive.

Set `tag` to the release you downloaded, then verify the archive's signature with `cosign`:

```bash
tag=v0.1.8-alpha
archive="cornela-${tag#v}-x86_64-linux.tar.gz"
cosign verify-blob \
  --bundle "$archive.sigstore.json" \
  --certificate-identity "https://github.com/chud-lori/cornela/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$archive"
```

Verify the build provenance and the SBOM attestation with the GitHub CLI:

```bash
gh attestation verify "$archive" --repo chud-lori/cornela \
  --signer-workflow chud-lori/cornela/.github/workflows/release.yml
gh attestation verify "$archive" --repo chud-lori/cornela \
  --predicate-type https://cyclonedx.org/bom
```

See [SECURITY.md](SECURITY.md#verifying-releases) for how the SBOM file itself is verified and what each check proves.

## Quick Start

Run a host and container audit:

```bash
cornela audit
```

List detected container-like process groups:

```bash
cornela containers
```

Check the Copy Fail exposure profile:

```bash
cornela cve CVE-2026-31431
```

Run the live eBPF monitor:

```bash
sudo cornela monitor --events --duration 30
```

Stream high-signal runtime events as JSONL:

```bash
sudo cornela monitor --jsonl --max-events 20
```

`cornela` with no arguments, `cornela help`, `--help`, and `-h` print the usage text. `--help` is also honoured on `report` and `monitor`. On `audit`, `containers`, and `cve` it is consumed as an output mode token instead, so those commands run normally in text mode rather than printing usage.

The full command, option, event type, and finding reference is on the project page: <https://chud-lori.github.io/cornela/>

## Common Workflows

Generate a JSON report:

```bash
cornela report --output cornela-report.json
```

Send audit output to another tool:

```bash
cornela audit --json
```

Run a bounded live check on a busy server:

```bash
sudo cornela monitor --jsonl --max-events 50
```

Debug raw tracepoint volume:

```bash
sudo cornela monitor --jsonl --all-events --max-events 50
```

`--all-events` is intentionally noisy. Normal monitor output filters routine process execution and non-root UID-change events so engineers see higher-signal activity first.

## How Cornela Helps Secure a Server

Cornela turns low-level Linux/container signals into an audit view engineers can act on.

- Host hardening: reports kernel, module, seccomp, AppArmor, SELinux, user namespace, and runtime signals.
- Container isolation: detects container-like cgroups, namespace context, effective capabilities, seccomp mode, and `NoNewPrivs`.
- Runtime configuration: reports Docker privileged mode, host namespace settings, configured seccomp hints, configured capabilities, and risky host mounts when detectable.
- Kernel exposure: profiles Copy Fail-relevant signals such as `algif_aead`, AF_ALG, and kernel version ranges.
- Runtime detection: uses eBPF tracepoints to observe suspicious syscall sequences without exploit code.
- Prioritization: assigns risk levels and explains why a finding matters.

Typical remediation after a Cornela finding may include patching the kernel, removing risky capabilities, enabling seccomp, enabling AppArmor/SELinux, disabling unnecessary kernel features, avoiding host namespaces, or moving risky workloads to stronger isolation.

## Runtime Detection

Cornela tracks syscall sequences, not just isolated syscalls.

Current high-signal sequence:

```text
socket(AF_ALG) + splice()
```

Higher-risk sequence:

```text
socket(AF_ALG) + splice() + UID transition to root
```

These patterns are treated as defensive escape-risk signals. A finding does not prove exploitation; it tells engineers where to investigate and harden.

Cornela also monitors high-signal kernel boundary activity such as namespace changes, mount attempts, BPF syscall use, capability changes, module load/unload attempts, and keyring syscalls.

Container escape classes covered by behaviour, not only by version:

- runc CVE-2025-31133, CVE-2025-52565, CVE-2025-52881: write opens of host kernel control files and runtime-masked procfs paths, plus rebound procfs and misplaced devpts mounts in a container's mount table.
- Leaky Vessels (CVE-2024-21626): a container process holding a working directory or directory descriptor outside its own mount namespace.
- io_uring: `io_uring_setup` from a container, and the host `kernel.io_uring_disabled` setting.
- Dirty Pipe (CVE-2022-0847): a sub-page `splice` followed by a UID transition to root, and the kernel version range.

Every finding carries a MITRE ATT&CK technique ID (`mitre_attack`) and, where one applies, a CIS Docker Benchmark v1.6.0 control (`cis`) in JSON output. See [Detection Reference](docs/detections.md) for each signal, its mapping, and its limits.

The correlation window is 30 seconds and is enforced in userspace (`src/event.rs`). The eBPF side has no time bound: after a process opens an AF_ALG socket, its `splice` calls are forwarded until the process exits.

### Harmless Copy Fail Demo

Cornela includes a safe demo script for validating detection. It does not exploit CVE-2026-31431, does not attempt container escape, and does not modify host files. It only generates the syscall signals Cornela correlates for Copy Fail-style exposure.

For a complete explanation of the CVE, the exploit concept, and how to present the demo to engineers, see [Copy Fail Demo Guide](docs/copy-fail-demo.md).

Terminal 1:

```bash
sudo cornela monitor --events --duration 30
```

Terminal 2:

```bash
python3 scripts/demo_copy_fail_signals.py
```

To run the same harmless signal demo from a disposable container:

```bash
docker run --rm -v "$PWD/scripts:/scripts:ro" python:3.12-slim python /scripts/demo_copy_fail_signals.py
```

Expected Cornela finding:

```text
process reached the Copy Fail syscall shape (AF_ALG and splice) within the correlation window; exploitation not confirmed
```

## Requirements

Cornela is designed for Linux container hosts.

Runtime monitoring requires:

- Linux 5.8 or newer, for BPF ring buffers. On 5.8 to 5.10 the kernel charges BPF maps to `RLIMIT_MEMLOCK`, so raise it (for example `ulimit -l unlimited`) before starting the monitor
- root or sufficient BPF capabilities
- `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_EVENTS`, `CONFIG_FTRACE_SYSCALLS`, and tracefs mounted at `/sys/kernel/tracing` or `/sys/kernel/debug/tracing`
- ten required syscall tracepoints: socket enter and exit, `splice`, process exec, and the setuid and setgid families. The monitor stops if any of them fails to attach
- twenty optional syscall tracepoints: namespace, mount, BPF, capability, module, keyring, `open` and `openat` enter and exit, `io_uring_setup`, and process exit. Each is skipped on its own when the kernel does not offer it
- the host's initial PID namespace. Events carry host PIDs, and Cornela uses them to read `/proc` and to recognise its own events. Inside a nested PID namespace, enrichment fails and Cornela's own `bpf` calls are reported

Kernel BTF (`/sys/kernel/btf/vmlinux`) is not required. The eBPF program is built with a hand-written `bpf/vmlinux.h` and uses no CO-RE relocations, so it reads syscall arguments at offsets fixed at build time. No kernel version has a recorded load test yet. The full matrix, with the source of each requirement and what is lost on kernels without a feature, is in [Kernel Support](docs/kernel-support.md).

On macOS, Docker Desktop runs containers inside a Linux VM. Run Cornela inside the Linux VM or on the real Linux server, not on the macOS host.

## Output Formats

Human-readable output:

```bash
cornela audit
sudo cornela monitor --events --duration 30
```

JSON output:

```bash
cornela audit --json
cornela containers --json
cornela cve CVE-2026-31431 --json
```

JSONL stream for log pipelines:

```bash
sudo cornela monitor --jsonl --max-events 20
```

## Safety Model

Cornela is an auditor and monitor.

- It does not exploit vulnerabilities.
- It does not run proof-of-concept exploit code.
- It does not modify containers.
- It does not replace kernel patching or container hardening.
- It helps engineers find and prioritize shared-kernel risk.

## License

Apache-2.0. See `LICENSE`.
