# Changelog

## 0.1.9-alpha

- The release workflow now fails before building when the pushed tag does not match the `Cargo.toml` version, so archive names always match the tag. The `v0.1.8-alpha` archives were named `0.1.7-alpha`, which broke pinned installs with `CORNELA_VERSION=v0.1.8-alpha`.

## 0.1.8-alpha

- Removed the claim that the eBPF monitor is CO-RE portable. The program uses a hand-written `bpf/vmlinux.h`, has no CO-RE relocations, and does not need kernel BTF, so the monitor no longer reports missing `/sys/kernel/btf/vmlinux` as a portability limit.
- Added `docs/kernel-support.md`, a kernel support matrix: Linux 5.8 or newer for BPF ring buffers, the `RLIMIT_MEMLOCK` caveat on 5.8 to 5.10, required kernel config, per-probe degradation, and syscalls the monitor cannot see.
- When the monitor fails to load or attach, the error now ends with host hints: a kernel older than 5.8, a locked memory limit below 16 MiB on 5.8 to 5.10, or no readable tracefs.
- Docs state that the 30 second correlation window is enforced in userspace, and no longer claim the monitor observes Docker socket or kernel control path opens.

## 0.1.6-alpha

- Initial experimental Linux container kernel auditor.
- Host hardening audit for kernel, module, seccomp, LSM, namespace, and runtime signals.
- Container discovery from `/proc` cgroups with namespace, capability, seccomp, `NoNewPrivs`, mount, and Docker inspect hints.
- eBPF runtime monitor for AF_ALG, splice, process exec, UID, and GID transition tracepoints.
- eBPF runtime monitor for namespace, mount, BPF, capability, module, and keyring signals.
- Sequence detection for `AF_ALG + splice`, `AF_ALG + splice + UID transition to root`, and namespace-change plus mount-attempt chains.
- Default monitor filtering suppresses Cornela self-events and routine container runtime setup noise.
- CVE-2026-31431 Copy Fail exposure profile.
- JSON, JSONL, and report outputs.
