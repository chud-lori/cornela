// SPDX-License-Identifier: Apache-2.0
//
// Cornela runtime monitor eBPF program.
//
// This source defines Cornela's probe targets and event payload shape. Keep
// field sizes stable so JSON/event handling remains compatible.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define TASK_COMM_LEN 16
#define AF_ALG 38
#define CLONE_NEWNS 0x00020000
#define CLONE_NEWCGROUP 0x02000000
#define CLONE_NEWUTS 0x04000000
#define CLONE_NEWIPC 0x08000000
#define CLONE_NEWUSER 0x10000000
#define CLONE_NEWPID 0x20000000
#define CLONE_NEWNET 0x40000000

#define CORNELA_NAMESPACE_FLAGS (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET)

#define O_ACCMODE 3
#define SENSITIVE_PATH_MAX 32
#define PROC_WRITE_FAILED 0x100
// Dirty Pipe splices end inside one page cache page, so they are always shorter than a page.
#define SHORT_SPLICE_MAX 4096

enum cornela_event_type {
    CORNELA_EVENT_AF_ALG_SOCKET = 1,
    CORNELA_EVENT_SPLICE = 2,
    CORNELA_EVENT_PROCESS_EXEC = 3,
    CORNELA_EVENT_UID_TRANSITION = 4,
    CORNELA_EVENT_GID_TRANSITION = 5,
    CORNELA_EVENT_NAMESPACE_CHANGE = 6,
    CORNELA_EVENT_MOUNT_ATTEMPT = 7,
    CORNELA_EVENT_BPF_ATTEMPT = 8,
    CORNELA_EVENT_CAPABILITY_CHANGE = 9,
    CORNELA_EVENT_MODULE_LOAD = 10,
    CORNELA_EVENT_KEYRING_ACCESS = 11,
    CORNELA_EVENT_SENSITIVE_PROC_WRITE = 12,
    CORNELA_EVENT_IO_URING_SETUP = 13,
    CORNELA_EVENT_SHORT_SPLICE = 14,
};

struct cornela_event {
    __u64 timestamp_ns;
    __u32 event_type;
    __u32 pid;
    __u32 uid;
    __u32 gid;
    __u32 syscall_arg0;
    char comm[TASK_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

// Per-CPU count of events lost because the ringbuf was full.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} events_dropped SEC(".maps");

// Tracks tgids that have opened an AF_ALG socket. Used to gate high-frequency
// probes (currently splice) so the ringbuf only carries events for processes
// that are part of a Copy-Fail-shaped sequence. Cleared on process exit.
//
// LRU_HASH (not plain HASH): on kernels where sched_process_exit fails to
// attach (the program treats that probe as optional) the map would otherwise
// fill at 8192 entries and silently stop accepting new tgids — making splice
// events stop being emitted for new AF_ALG users. LRU evicts the oldest
// entry on insert pressure so the gate degrades gracefully instead of
// failing closed.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u8);
} af_alg_tgids SEC(".maps");

// Per-tid scratch: pid_tgid → 1 while an AF_ALG socket() is in flight. Lets
// trace_socket_exit promote the splice gate (and emit the user-visible event)
// only when the syscall actually returned a valid fd. Without this, a process
// that merely *attempts* AF_ALG (seccomp denial, EAFNOSUPPORT) would still
// match the Copy Fail splice correlation and produce a false-positive finding.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u8);
} afalg_socket_inflight SEC(".maps");

// Per-tid scratch: pid_tgid -> sensitive path code while a write open is in flight.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u32);
} proc_write_inflight SEC(".maps");

static __always_inline void submit_event(__u32 event_type, __u32 syscall_arg0)
{
    struct cornela_event *event;
    __u64 pid_tgid;
    __u64 uid_gid;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        __u32 key = 0;
        __u64 *dropped = bpf_map_lookup_elem(&events_dropped, &key);

        if (dropped) {
            *dropped += 1;
        }
        return;
    }

    pid_tgid = bpf_get_current_pid_tgid();
    uid_gid = bpf_get_current_uid_gid();

    event->timestamp_ns = bpf_ktime_get_ns();
    event->event_type = event_type;
    event->pid = pid_tgid >> 32;
    event->uid = uid_gid & 0xffffffff;
    event->gid = uid_gid >> 32;
    event->syscall_arg0 = syscall_arg0;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));

    bpf_ringbuf_submit(event, 0);
}

SEC("tracepoint/syscalls/sys_enter_socket")
int trace_socket(struct trace_event_raw_sys_enter *ctx)
{
    int family = ctx->args[0];

    if (family == AF_ALG) {
        __u64 pid_tgid = bpf_get_current_pid_tgid();
        __u8 marker = 1;
        bpf_map_update_elem(&afalg_socket_inflight, &pid_tgid, &marker, BPF_ANY);
    }

    return 0;
}

SEC("tracepoint/syscalls/sys_exit_socket")
int trace_socket_exit(struct trace_event_raw_sys_exit *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u8 *inflight = bpf_map_lookup_elem(&afalg_socket_inflight, &pid_tgid);
    if (!inflight) {
        return 0;
    }
    bpf_map_delete_elem(&afalg_socket_inflight, &pid_tgid);

    if (ctx->ret < 0) {
        return 0;
    }

    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u8 marker = 1;
    bpf_map_update_elem(&af_alg_tgids, &tgid, &marker, BPF_ANY);
    submit_event(CORNELA_EVENT_AF_ALG_SOCKET, AF_ALG);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_splice")
int trace_splice(struct trace_event_raw_sys_enter *ctx)
{
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (bpf_map_lookup_elem(&af_alg_tgids, &tgid)) {
        submit_event(CORNELA_EVENT_SPLICE, 0);
        return 0;
    }

    __u64 len = ctx->args[4];
    if (len > 0 && len < SHORT_SPLICE_MAX) {
        submit_event(CORNELA_EVENT_SHORT_SPLICE, (__u32)len);
    }
    return 0;
}

static __always_inline int path_matches(const char *path, const char *target, int len)
{
#pragma unroll
    for (int i = 0; i < SENSITIVE_PATH_MAX; i++) {
        if (i >= len) {
            return 1;
        }
        if (path[i] != target[i]) {
            return 0;
        }
    }
    return 1;
}

// sizeof keeps the terminating NUL, so only exact paths match.
#define PATH_IS(path, literal) path_matches(path, literal, sizeof(literal))

// Codes index SENSITIVE_PROC_PATHS in src/monitor.rs; keep both lists in the same order.
static __always_inline __u32 sensitive_path_code(const char *path)
{
    if (!path_matches(path, "/proc/", 6)) {
        return 0;
    }
    if (PATH_IS(path, "/proc/sys/kernel/core_pattern")) {
        return 1;
    }
    if (PATH_IS(path, "/proc/sys/kernel/modprobe")) {
        return 2;
    }
    if (PATH_IS(path, "/proc/sysrq-trigger")) {
        return 3;
    }
    if (PATH_IS(path, "/proc/kcore")) {
        return 4;
    }
    if (PATH_IS(path, "/proc/keys")) {
        return 5;
    }
    if (PATH_IS(path, "/proc/timer_list")) {
        return 6;
    }
    if (PATH_IS(path, "/proc/sched_debug")) {
        return 7;
    }
    if (PATH_IS(path, "/proc/latency_stats")) {
        return 8;
    }
    if (PATH_IS(path, "/proc/timer_stats")) {
        return 9;
    }
    return 0;
}

static __always_inline void track_sensitive_open(const char *filename, unsigned long flags)
{
    char path[SENSITIVE_PATH_MAX] = {};
    __u64 pid_tgid;
    __u32 code;

    if (!(flags & O_ACCMODE)) {
        return;
    }
    if (bpf_probe_read_user_str(path, sizeof(path), filename) <= 0) {
        return;
    }
    code = sensitive_path_code(path);
    if (!code) {
        return;
    }
    pid_tgid = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&proc_write_inflight, &pid_tgid, &code, BPF_ANY);
}

static __always_inline void finish_sensitive_open(long ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 *code = bpf_map_lookup_elem(&proc_write_inflight, &pid_tgid);
    __u32 arg;

    if (!code) {
        return;
    }
    arg = *code;
    bpf_map_delete_elem(&proc_write_inflight, &pid_tgid);
    if (ret < 0) {
        arg |= PROC_WRITE_FAILED;
    }
    submit_event(CORNELA_EVENT_SENSITIVE_PROC_WRITE, arg);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(struct trace_event_raw_sys_enter *ctx)
{
    track_sensitive_open((const char *)ctx->args[1], ctx->args[2]);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int trace_openat_exit(struct trace_event_raw_sys_exit *ctx)
{
    finish_sensitive_open(ctx->ret);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_open")
int trace_open(struct trace_event_raw_sys_enter *ctx)
{
    track_sensitive_open((const char *)ctx->args[0], ctx->args[1]);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_open")
int trace_open_exit(struct trace_event_raw_sys_exit *ctx)
{
    finish_sensitive_open(ctx->ret);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_io_uring_setup")
int trace_io_uring_setup(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_IO_URING_SETUP, ctx->args[0]);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int trace_exit(struct trace_event_raw_sched_process_template *ctx)
{
    // sched_process_exit fires for every task exit, including individual
    // worker threads. Only clear the AF_ALG marker when the thread group
    // leader exits (tid == tgid) — otherwise a worker thread terminating
    // would drop the marker while the process is still alive and may still
    // call splice from a sibling thread, producing false negatives.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)(pid_tgid & 0xffffffff);
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (tid != tgid) {
        return 0;
    }
    bpf_map_delete_elem(&af_alg_tgids, &tgid);
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int trace_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    submit_event(CORNELA_EVENT_PROCESS_EXEC, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setuid")
int trace_setuid(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_UID_TRANSITION, ctx->args[0]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setreuid")
int trace_setreuid(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_UID_TRANSITION, ctx->args[1]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setresuid")
int trace_setresuid(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_UID_TRANSITION, ctx->args[1]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setgid")
int trace_setgid(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_GID_TRANSITION, ctx->args[0]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setregid")
int trace_setregid(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_GID_TRANSITION, ctx->args[1]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setresgid")
int trace_setresgid(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_GID_TRANSITION, ctx->args[1]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_unshare")
int trace_unshare(struct trace_event_raw_sys_enter *ctx)
{
    unsigned long flags = ctx->args[0];

    if (flags & CORNELA_NAMESPACE_FLAGS) {
        submit_event(CORNELA_EVENT_NAMESPACE_CHANGE, flags);
    }

    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setns")
int trace_setns(struct trace_event_raw_sys_enter *ctx)
{
    unsigned long nstype = ctx->args[1];

    if (nstype == 0 || (nstype & CORNELA_NAMESPACE_FLAGS)) {
        submit_event(CORNELA_EVENT_NAMESPACE_CHANGE, nstype);
    }

    return 0;
}

SEC("tracepoint/syscalls/sys_enter_mount")
int trace_mount(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_MOUNT_ATTEMPT, ctx->args[3]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_move_mount")
int trace_move_mount(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_MOUNT_ATTEMPT, ctx->args[4]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_open_tree")
int trace_open_tree(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_MOUNT_ATTEMPT, ctx->args[2]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_fsopen")
int trace_fsopen(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_MOUNT_ATTEMPT, ctx->args[1]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_bpf")
int trace_bpf(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_BPF_ATTEMPT, ctx->args[0]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_capset")
int trace_capset(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_CAPABILITY_CHANGE, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_init_module")
int trace_init_module(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_MODULE_LOAD, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int trace_finit_module(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_MODULE_LOAD, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_delete_module")
int trace_delete_module(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_MODULE_LOAD, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_keyctl")
int trace_keyctl(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_KEYRING_ACCESS, ctx->args[0]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_add_key")
int trace_add_key(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_KEYRING_ACCESS, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_request_key")
int trace_request_key(struct trace_event_raw_sys_enter *ctx)
{
    submit_event(CORNELA_EVENT_KEYRING_ACCESS, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Apache-2.0";
