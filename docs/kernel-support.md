# Kernel Support

This page states which Linux kernels the live monitor (`cornela monitor`) needs and what it loses on kernels that lack a feature. Every row cites the code that creates the requirement and the kernel change that provides it. The static commands (`audit`, `containers`, `cve`, `report`) read `/proc` and `/sys` and load no eBPF, so this page does not apply to them.

## Testing status

No kernel version has a recorded monitor load test in this repository. CI (`.github/workflows/ci.yml`) compiles the eBPF object and runs `cargo test` on `ubuntu-latest`, but it never loads the object or attaches a probe. The ranges below are derived from the code and from the kernel release that added each feature. Treat every range as untested until it has been run on that kernel.

## How the eBPF object is built

- `build.rs` compiles `bpf/monitor.bpf.c` with `clang -O2 -g -target bpf`. There is no CO-RE step and no `bpftool` or skeleton generation.
- `bpf/vmlinux.h` is a short hand-written header, not a `vmlinux.h` generated from kernel BTF. It declares only the four map types and the tracepoint context structs the program uses.
- The program uses no CO-RE relocations. It never calls `BPF_CORE_READ` or `bpf_core_*`, the header has no `preserve_access_index` attribute, and the `.BTF.ext` section of the compiled object has a CO-RE relocation length of 0. Check it yourself with `llvm-objcopy --dump-section .BTF.ext=ext.bin monitor.bpf.o` and read the little-endian `u32` at byte offset 28 of `ext.bin`.
- The only kernel data the program reads directly are syscall tracepoint arguments (`ctx->args[n]` and `ctx->ret`) at offsets fixed at build time by `bpf/vmlinux.h`. Portability across kernels rests on the syscall tracepoint layout staying the same, not on BTF relocation. You can compare a host against the header with `cat /sys/kernel/tracing/events/syscalls/sys_enter_setuid/format`: the header expects `args` at offset 16 on 64-bit kernels. Cornela does not check this at runtime.

## Kernel BTF is not required

`/sys/kernel/btf/vmlinux` (`CONFIG_DEBUG_INFO_BTF`) is not needed. Cornela loads the object through aya 0.13.1 (`Cargo.toml:11`). aya reads kernel BTF if it is present (`Btf::from_sys_fs().ok()` in aya `src/bpf.rs`) but only uses it to apply CO-RE relocations, and this object has none. If the kernel rejects the object's own BTF, aya logs a warning and continues for tracepoint programs (aya `src/bpf.rs`, the `load_btf` error branch).

## Minimum kernel

The monitor needs **Linux 5.8 or newer**. The program creates a `BPF_MAP_TYPE_RINGBUF` map (`bpf/monitor.bpf.c:49`) and calls `bpf_ringbuf_reserve` and `bpf_ringbuf_submit` (`bpf/monitor.bpf.c:96`, `:118`). Both arrived in 5.8 (kernel commit `457f44363a88`, "bpf: Implement BPF ring buffer and verifier support for it"). aya creates every map when the object is loaded (`src/monitor.rs:207`), so on an older kernel the whole monitor fails at load time and no probe is attached.

Distribution kernels sometimes backport BPF features under an older version number. Cornela does not probe for features directly; it only reports the version as a hint when loading fails (see "Failure hints" below). Whether a given backport kernel works is untested.

## Feature matrix

| Requirement | Used at | Needed since | If missing |
|---|---|---|---|
| `BPF_PROG_TYPE_TRACEPOINT` programs | every `SEC("tracepoint/...")` in `bpf/monitor.bpf.c` | 4.7 (commit `98b5c2c65c29`) | load fails |
| `BPF_MAP_TYPE_HASH` | `afalg_socket_inflight`, `bpf/monitor.bpf.c:84` | 3.19 | load fails |
| `BPF_MAP_TYPE_PERCPU_ARRAY` | `events_dropped`, `bpf/monitor.bpf.c:55` | 4.6 | load fails |
| `BPF_MAP_TYPE_LRU_HASH` | `af_alg_tgids`, `bpf/monitor.bpf.c:72` | 4.10 | load fails |
| `BPF_MAP_TYPE_RINGBUF`, `bpf_ringbuf_reserve`, `bpf_ringbuf_submit` | `events`, `bpf/monitor.bpf.c:49`, `:96`, `:118` | 5.8 (commit `457f44363a88`) | load fails |
| `bpf_get_current_pid_tgid`, `bpf_get_current_uid_gid`, `bpf_get_current_comm` | `bpf/monitor.bpf.c:107`, `:108`, `:116` | 4.2 | load fails |
| `bpf_ktime_get_ns` | `bpf/monitor.bpf.c:110` | 4.1 | load fails |
| Map memory charged to the memory cgroup instead of `RLIMIT_MEMLOCK` | 16 MiB `events` ring buffer, `bpf/monitor.bpf.c:50` | 5.11 (commit `80ee81e0403c`) | on 5.8 to 5.10, load fails with a permission error unless `RLIMIT_MEMLOCK` covers all maps; see below |

The helper and map versions before 5.8 are below the 5.8 floor, so they never decide support on their own. They are listed so the floor can be rechecked if the ring buffer is ever replaced.

### 5.8 to 5.10: locked memory limit

Before 5.11 the kernel charged BPF map memory against the loading user's `RLIMIT_MEMLOCK`, with no exemption for root or `CAP_IPC_LOCK` (`bpf_charge_memlock` in `kernel/bpf/syscall.c` at v5.10). The `events` ring buffer alone is 16 MiB. Common defaults are 64 KiB or 8 MiB, so on these kernels run the monitor with a raised limit:

```bash
sudo sh -c 'ulimit -l unlimited && cornela monitor --events --duration 30'
```

Cornela does not raise the limit itself.

## Kernel configuration

| Option | Why | If missing |
|---|---|---|
| `CONFIG_BPF_SYSCALL` | `bpf()` syscall and ring buffer maps (`kernel/bpf/Makefile` builds `ringbuf.o` under it) | load fails |
| `CONFIG_BPF_EVENTS` | attaching BPF programs to tracepoints (`kernel/trace/Makefile` builds `bpf_trace.o` under it) | load or attach fails |
| `CONFIG_FTRACE_SYSCALLS` | the `syscalls:sys_enter_*` and `sys_exit_*` tracepoints (`kernel/trace/Makefile` builds `trace_syscalls.o` under it) | the first required probe fails to attach and the monitor stops |
| `CONFIG_PERF_EVENTS` | aya attaches tracepoints through `perf_event_open` (aya `src/programs/trace_point.rs`) | attach fails |
| tracefs mounted at `/sys/kernel/tracing` or `/sys/kernel/debug/tracing` | aya reads each tracepoint ID from tracefs (aya `src/programs/utils.rs`, `find_tracefs_path`) | attach fails |
| `CONFIG_KEYS` | `keyctl`, `add_key`, `request_key` exist only with it (`kernel/sys_ni.c`) | keyring probes are skipped |
| `CONFIG_MODULES` | `init_module`, `finit_module`, `delete_module` exist only with it (`kernel/sys_ni.c`) | module probes are skipped |
| `CONFIG_DEBUG_INFO_BTF` | not used | nothing |

The monitor also needs root, or enough capabilities to load BPF programs and open perf events.

## Probes and what degrades

The probe list is `planned_probes()` in `src/monitor.rs`, and attach order is in `run_loader()`.

| Probe | Required | Syscall exists since | Events lost when it cannot attach |
|---|---|---|---|
| `syscalls/sys_enter_socket`, `sys_exit_socket` | yes | before 5.8 | the monitor stops |
| `syscalls/sys_enter_splice` | yes | before 5.8 | the monitor stops |
| `sched/sched_process_exec` | yes | before 5.8 | the monitor stops |
| `syscalls/sys_enter_setuid`, `setreuid`, `setresuid`, `setgid`, `setregid`, `setresgid` | yes | before 5.8 | the monitor stops |
| `syscalls/sys_enter_unshare`, `sys_enter_setns` | no | before 5.8 | `namespace_change`, and the namespace plus mount finding |
| `syscalls/sys_enter_mount` | no | before 5.8 | `mount_attempt` from `mount` |
| `syscalls/sys_enter_move_mount`, `open_tree`, `fsopen` | no | 5.2, below the 5.8 floor | `mount_attempt` from the new mount API |
| `syscalls/sys_enter_bpf` | no | before 5.8 | `bpf_attempt` |
| `syscalls/sys_enter_capset` | no | before 5.8 | `capability_change` |
| `syscalls/sys_enter_init_module`, `finit_module`, `delete_module` | no | before 5.8, needs `CONFIG_MODULES` | `module_load` |
| `syscalls/sys_enter_keyctl`, `add_key`, `request_key` | no | before 5.8, needs `CONFIG_KEYS` | `keyring_access` |
| `sched/sched_process_exit` | no | before 5.8 | none directly; exited processes stay in the `af_alg_tgids` gate until LRU eviction |

A skipped optional probe is listed in the run's reasons as `optional probe was not attached: <probe> (<error>)`.

## What the monitor does not see on any kernel

- **32-bit compat syscalls on x86_64.** The kernel skips syscall tracepoints for 32-bit syscalls made on a 64-bit x86 kernel (`ARCH_TRACE_IGNORE_COMPAT_SYSCALLS` in `arch/x86/include/asm/ftrace.h`, used by `trace_get_syscall_nr` in `kernel/trace/trace_syscalls.c`). A 32-bit process on such a host produces no syscall events.
- **io_uring.** Work submitted through io_uring runs in the kernel without a syscall entry, so it does not fire the syscall tracepoints. For example `IORING_OP_SPLICE` calls `do_splice` directly (`io_uring/splice.c`) and `IORING_OP_SOCKET` calls `__sys_socket_file` (`io_uring/net.c`). An AF_ALG socket or `splice` done this way is not seen.

## Failure hints

When the monitor fails to start, Cornela appends hints about the host to the error (`host_kernel_support_hints` and `kernel_support_hints` in `src/monitor.rs`):

- the kernel release from `/proc/sys/kernel/osrelease` is older than 5.8;
- the kernel is 5.8 to 5.10 and the soft `Max locked memory` limit in `/proc/self/limits` is below 16 MiB;
- neither tracefs path exists and is readable.

These are hints from the version number and limits, not feature probes. They are not printed when the monitor starts successfully.

## Correlation window

The 30 second correlation window is enforced in userspace (`DEFAULT_SEQUENCE_WINDOW_NS` in `src/event.rs`). The kernel side has no time bound: once a process opens an AF_ALG socket, `af_alg_tgids` (`bpf/monitor.bpf.c:72`) lets its `splice` calls through until the process exits or the LRU map evicts it. Userspace then drops pairs whose timestamps are more than 30 seconds apart.

## Architectures

`build.rs` sets `__TARGET_ARCH_*` for x86_64, aarch64, arm, riscv64, powerpc64, and s390x. Release archives are built only for x86_64 (`.github/workflows/release.yml`). Other architectures are untested.

## Testing more kernels in CI

CI runs one job on `ubuntu-latest` and does not load the object. Loading on several kernels would need a VM per kernel, for example a QEMU job that boots prebuilt kernel images and runs `sudo cornela monitor --max-events 1`. That job does not exist yet.
