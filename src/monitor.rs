use std::env;
use std::path::Path;

#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use crate::container;
use crate::event::{EventType, RuntimeEvent, SequenceFinding, SequenceTracker};

// Indexed by the path code that sensitive_path_code in bpf/monitor.bpf.c assigns.
const SENSITIVE_PROC_PATHS: [&str; 10] = [
    "unknown",
    "/proc/sys/kernel/core_pattern",
    "/proc/sys/kernel/modprobe",
    "/proc/sysrq-trigger",
    "/proc/kcore",
    "/proc/keys",
    "/proc/timer_list",
    "/proc/sched_debug",
    "/proc/latency_stats",
    "/proc/timer_stats",
];
const PROC_WRITE_FAILED: u32 = 0x100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorStatus {
    pub operating_system: String,
    pub linux_supported: bool,
    pub loader_ready: bool,
    pub sequence_tracking_ready: bool,
    pub event_enrichment_ready: bool,
    pub sequence_window_seconds: u64,
    pub duration_seconds: Option<u64>,
    pub max_events: Option<u64>,
    pub planned_probes: Vec<String>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MonitorOptions {
    pub duration_seconds: Option<u64>,
    pub simulate: bool,
    pub collect_events: bool,
    pub jsonl: bool,
    pub max_events: Option<u64>,
    pub event_filter: EventFilter,
}

#[derive(Debug, Clone)]
pub struct MonitorRun {
    pub status: MonitorStatus,
    pub simulated: bool,
    pub events_seen: u64,
    pub events_emitted: u64,
    pub events_dropped: u64,
    pub events: Vec<RuntimeEvent>,
    pub findings: Vec<SequenceFinding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventFilter {
    Interesting,
    All,
}

pub fn preflight(duration_seconds: Option<u64>, max_events: Option<u64>) -> MonitorStatus {
    let operating_system = env::consts::OS.to_string();
    let linux_supported = operating_system == "linux";
    let planned_probes = planned_probes();
    let mut reasons = Vec::new();

    if !linux_supported {
        reasons.push(format!(
            "runtime eBPF monitoring requires Linux; current OS is {operating_system}"
        ));
    }

    reasons.push("preflight only; eBPF loader has not attached probes in this mode".to_string());

    MonitorStatus {
        operating_system,
        linux_supported,
        loader_ready: false,
        sequence_tracking_ready: true,
        event_enrichment_ready: true,
        sequence_window_seconds: 30,
        duration_seconds,
        max_events,
        planned_probes,
        reasons,
    }
}

pub fn planned_probes() -> Vec<String> {
    [
        "tracepoint/syscalls/sys_enter_socket",
        "tracepoint/syscalls/sys_exit_socket",
        "tracepoint/syscalls/sys_enter_splice",
        "tracepoint/sched/sched_process_exec",
        "tracepoint/sched/sched_process_exit",
        "tracepoint/syscalls/sys_enter_setuid",
        "tracepoint/syscalls/sys_enter_setreuid",
        "tracepoint/syscalls/sys_enter_setresuid",
        "tracepoint/syscalls/sys_enter_setgid",
        "tracepoint/syscalls/sys_enter_setregid",
        "tracepoint/syscalls/sys_enter_setresgid",
        "tracepoint/syscalls/sys_enter_unshare",
        "tracepoint/syscalls/sys_enter_setns",
        "tracepoint/syscalls/sys_enter_mount",
        "tracepoint/syscalls/sys_enter_move_mount",
        "tracepoint/syscalls/sys_enter_open_tree",
        "tracepoint/syscalls/sys_enter_fsopen",
        "tracepoint/syscalls/sys_enter_bpf",
        "tracepoint/syscalls/sys_enter_capset",
        "tracepoint/syscalls/sys_enter_init_module",
        "tracepoint/syscalls/sys_enter_finit_module",
        "tracepoint/syscalls/sys_enter_delete_module",
        "tracepoint/syscalls/sys_enter_keyctl",
        "tracepoint/syscalls/sys_enter_add_key",
        "tracepoint/syscalls/sys_enter_request_key",
        "tracepoint/syscalls/sys_enter_openat",
        "tracepoint/syscalls/sys_exit_openat",
        "tracepoint/syscalls/sys_enter_open",
        "tracepoint/syscalls/sys_exit_open",
        "tracepoint/syscalls/sys_enter_io_uring_setup",
    ]
    .iter()
    .map(|probe| (*probe).to_string())
    .collect()
}

pub fn run(options: MonitorOptions) -> Result<MonitorRun, String> {
    if options.simulate {
        return Ok(simulate_run(&options));
    }

    let status = preflight(options.duration_seconds, options.max_events);

    if !status.linux_supported {
        return Ok(MonitorRun {
            status,
            simulated: false,
            events_seen: 0,
            events_emitted: 0,
            events_dropped: 0,
            events: Vec::new(),
            findings: Vec::new(),
        });
    }

    run_loader(&options).map_err(|err| {
        let hints = host_kernel_support_hints();
        if hints.is_empty() {
            err
        } else {
            format!("{err}; {}", hints.join("; "))
        }
    })
}

const RINGBUF_MIN_KERNEL: (u16, u16) = (5, 8);
// Before 5.11 the kernel charged BPF map memory against RLIMIT_MEMLOCK instead of the memory cgroup.
const MEMCG_MAP_ACCOUNTING_KERNEL: (u16, u16) = (5, 11);
// Matches max_entries of the events map in bpf/monitor.bpf.c.
const EVENTS_RINGBUF_BYTES: u64 = 1 << 24;
const TRACEFS_PATHS: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];

fn host_kernel_support_hints() -> Vec<String> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok();
    let memlock_limit = std::fs::read_to_string("/proc/self/limits")
        .ok()
        .and_then(|limits| parse_memlock_limit(&limits));
    // Same lookup aya uses: the first tracefs mount that exists and is not empty.
    let tracefs_readable = TRACEFS_PATHS.iter().any(|path| {
        Path::new(path)
            .read_dir()
            .is_ok_and(|mut entries| entries.next().is_some())
    });
    kernel_support_hints(release.as_deref(), memlock_limit, tracefs_readable)
}

fn kernel_support_hints(
    release: Option<&str>,
    memlock_limit: Option<u64>,
    tracefs_readable: bool,
) -> Vec<String> {
    let mut hints = Vec::new();
    let release = release.map(str::trim).unwrap_or_default();
    if let Some(version) = crate::cve::parse_kernel_version(release) {
        let version = (version.major, version.minor);
        if version < RINGBUF_MIN_KERNEL {
            hints.push(format!(
                "kernel {release} is older than 5.8, where BPF ring buffers were added; the monitor needs them unless the distribution backported them"
            ));
        } else if version < MEMCG_MAP_ACCOUNTING_KERNEL {
            if let Some(limit) = memlock_limit.filter(|limit| *limit < EVENTS_RINGBUF_BYTES) {
                hints.push(format!(
                    "kernel {release} charges BPF maps against RLIMIT_MEMLOCK (before 5.11) and the {limit} byte limit is below the 16 MiB event ring buffer; raise it with ulimit -l unlimited"
                ));
            }
        }
    }
    if !tracefs_readable {
        hints.push(format!(
            "tracefs was not found or is not readable at {}; tracepoints cannot be attached",
            TRACEFS_PATHS.join(" or ")
        ));
    }
    hints
}

// Soft limit from the "Max locked memory" row of /proc/self/limits; None when unlimited or absent.
fn parse_memlock_limit(limits: &str) -> Option<u64> {
    limits
        .lines()
        .find_map(|line| line.strip_prefix("Max locked memory"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|soft| soft.parse().ok())
}

#[cfg(target_os = "linux")]
fn run_loader(options: &MonitorOptions) -> Result<MonitorRun, String> {
    use aya::maps::{PerCpuArray, RingBuf};
    use aya::{include_bytes_aligned, Ebpf};

    let mut bpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/monitor.bpf.o"
    )))
    .map_err(|err| format!("failed to load eBPF object: {err}"))?;

    attach_tracepoint(&mut bpf, "trace_socket", "syscalls", "sys_enter_socket")?;
    attach_tracepoint(&mut bpf, "trace_socket_exit", "syscalls", "sys_exit_socket")?;
    attach_tracepoint(&mut bpf, "trace_splice", "syscalls", "sys_enter_splice")?;
    attach_tracepoint(&mut bpf, "trace_exec", "sched", "sched_process_exec")?;
    attach_tracepoint(&mut bpf, "trace_setuid", "syscalls", "sys_enter_setuid")?;
    attach_tracepoint(&mut bpf, "trace_setreuid", "syscalls", "sys_enter_setreuid")?;
    attach_tracepoint(
        &mut bpf,
        "trace_setresuid",
        "syscalls",
        "sys_enter_setresuid",
    )?;
    attach_tracepoint(&mut bpf, "trace_setgid", "syscalls", "sys_enter_setgid")?;
    attach_tracepoint(&mut bpf, "trace_setregid", "syscalls", "sys_enter_setregid")?;
    attach_tracepoint(
        &mut bpf,
        "trace_setresgid",
        "syscalls",
        "sys_enter_setresgid",
    )?;
    let mut skipped_probes = Vec::new();
    attach_optional_tracepoint(
        &mut bpf,
        "trace_unshare",
        "syscalls",
        "sys_enter_unshare",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_setns",
        "syscalls",
        "sys_enter_setns",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_mount",
        "syscalls",
        "sys_enter_mount",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_move_mount",
        "syscalls",
        "sys_enter_move_mount",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_open_tree",
        "syscalls",
        "sys_enter_open_tree",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_fsopen",
        "syscalls",
        "sys_enter_fsopen",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_bpf",
        "syscalls",
        "sys_enter_bpf",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_capset",
        "syscalls",
        "sys_enter_capset",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_init_module",
        "syscalls",
        "sys_enter_init_module",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_finit_module",
        "syscalls",
        "sys_enter_finit_module",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_delete_module",
        "syscalls",
        "sys_enter_delete_module",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_keyctl",
        "syscalls",
        "sys_enter_keyctl",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_add_key",
        "syscalls",
        "sys_enter_add_key",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_request_key",
        "syscalls",
        "sys_enter_request_key",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_openat",
        "syscalls",
        "sys_enter_openat",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_openat_exit",
        "syscalls",
        "sys_exit_openat",
        &mut skipped_probes,
    );
    // open(2) only exists on some architectures, x86_64 among them.
    attach_optional_tracepoint(
        &mut bpf,
        "trace_open",
        "syscalls",
        "sys_enter_open",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_open_exit",
        "syscalls",
        "sys_exit_open",
        &mut skipped_probes,
    );
    attach_optional_tracepoint(
        &mut bpf,
        "trace_io_uring_setup",
        "syscalls",
        "sys_enter_io_uring_setup",
        &mut skipped_probes,
    );
    // Cleanup probe: removes exited tgids from af_alg_tgids so the BPF map
    // stays bounded over long monitor runs. Treated as optional so an old
    // kernel without sched_process_exit just leaks map entries until the
    // hash fills.
    attach_optional_tracepoint(
        &mut bpf,
        "trace_exit",
        "sched",
        "sched_process_exit",
        &mut skipped_probes,
    );
    let dropped_counter: PerCpuArray<_, u64> = PerCpuArray::try_from(
        bpf.take_map("events_dropped")
            .ok_or_else(|| "events_dropped map not found".to_string())?,
    )
    .map_err(|err| format!("failed to open events_dropped map: {err}"))?;
    let mut ring = RingBuf::try_from(
        bpf.map_mut("events")
            .ok_or_else(|| "events ring buffer map not found".to_string())?,
    )
    .map_err(|err| format!("failed to open events ring buffer: {err}"))?;

    let deadline = options
        .duration_seconds
        .map(|seconds| Instant::now() + Duration::from_secs(seconds));
    let mut tracker = SequenceTracker::copy_fail_default()
        .with_host_mount_namespace(container::own_mount_namespace());
    let mut enrichment = container::EnrichmentCache::new();
    let self_pid = std::process::id();
    let mut findings = Vec::new();
    let mut events = Vec::new();
    let mut events_seen = 0_u64;
    let mut events_emitted = 0_u64;
    let mut events_dropped = 0_u64;

    loop {
        while let Some(item) = ring.next() {
            if let Some(raw) = parse_raw_event(&item) {
                let mut event = raw.into_runtime_event();
                if matches!(event.event_type, EventType::ProcessExec) {
                    enrichment.invalidate(event.pid);
                }
                enrichment.enrich(&mut event);
                events_seen += 1;
                if should_suppress_event(
                    &event,
                    options.event_filter,
                    self_pid,
                    container::trusted_host_executable,
                ) {
                    continue;
                }

                let emit_event = should_emit_event(&event, options.event_filter);
                if options.jsonl && emit_event {
                    println!("{}", crate::json::runtime_event_to_jsonl(&event));
                }
                let mut new_findings = tracker.observe(&event);
                if matches!(event.event_type, EventType::ProcessExec)
                    && event.container_id.is_some()
                {
                    let leaks = container::host_mount_leaks(event.pid);
                    new_findings.extend(tracker.observe_host_mount_leaks(&event, &leaks));
                }
                if options.jsonl {
                    for finding in &new_findings {
                        println!("{}", crate::json::sequence_finding_to_jsonl(finding));
                    }
                }
                findings.extend(new_findings);
                if emit_event {
                    events_emitted += 1;
                }
                if options.collect_events && emit_event {
                    events.push(event);
                }

                if reached_max_events(events_seen, options.max_events) || deadline_reached(deadline)
                {
                    break;
                }
            }
        }

        if let Ok(per_cpu) = dropped_counter.get(&0, 0) {
            let total = sum_per_cpu(&per_cpu);
            if total > events_dropped {
                eprintln!(
                    "cornela: warning: {} events dropped (ring buffer full), {total} total",
                    total - events_dropped
                );
                events_dropped = total;
            }
        }

        if reached_max_events(events_seen, options.max_events) || deadline_reached(deadline) {
            break;
        }

        std::thread::sleep(Duration::from_millis(100));
    }

    let mut status = preflight(options.duration_seconds, options.max_events);
    status.loader_ready = true;
    status.reasons.retain(|reason| {
        reason != "preflight only; eBPF loader has not attached probes in this mode"
    });
    for probe in skipped_probes {
        status
            .reasons
            .push(format!("optional probe was not attached: {probe}"));
    }

    Ok(MonitorRun {
        status,
        simulated: false,
        events_seen,
        events_emitted,
        events_dropped,
        events,
        findings,
    })
}

#[cfg(not(target_os = "linux"))]
fn run_loader(_options: &MonitorOptions) -> Result<MonitorRun, String> {
    unreachable!("run_loader is only called after linux_supported is true")
}

fn simulate_run(options: &MonitorOptions) -> MonitorRun {
    let mut status = preflight(options.duration_seconds, options.max_events);
    status.loader_ready = false;
    status.reasons.clear();
    status
        .reasons
        .push("simulation mode generated synthetic AF_ALG and splice events".to_string());

    let mut tracker = SequenceTracker::copy_fail_default();
    let events = simulated_events();
    let mut findings = Vec::new();
    let mut events_seen = 0_u64;
    let mut events_emitted = 0_u64;
    let mut collected_events = Vec::new();

    for event in &events {
        events_seen += 1;
        if should_suppress_event(event, options.event_filter, std::process::id(), |_| None) {
            continue;
        }
        let emit_event = should_emit_event(event, options.event_filter);
        if options.jsonl && emit_event {
            println!("{}", crate::json::runtime_event_to_jsonl(event));
        }
        let new_findings = tracker.observe(event);
        if options.jsonl {
            for finding in &new_findings {
                println!("{}", crate::json::sequence_finding_to_jsonl(finding));
            }
        }
        findings.extend(new_findings);
        if emit_event {
            events_emitted += 1;
        }
        if options.collect_events && emit_event {
            collected_events.push(event.clone());
        }
        if reached_max_events(events_seen, options.max_events) {
            break;
        }
    }

    MonitorRun {
        status,
        simulated: true,
        events_seen,
        events_emitted,
        events_dropped: 0,
        events: collected_events,
        findings,
    }
}

fn should_emit_event(event: &RuntimeEvent, filter: EventFilter) -> bool {
    match filter {
        EventFilter::All => true,
        EventFilter::Interesting => match event.event_type {
            EventType::AfAlgSocket
            | EventType::Splice
            | EventType::NamespaceChange
            | EventType::MountAttempt
            | EventType::BpfAttempt
            | EventType::CapabilityChange
            | EventType::ModuleLoad
            | EventType::KeyringAccess
            | EventType::SensitiveProcWrite
            | EventType::IoUringSetup => true,
            EventType::ShortSplice => false,
            EventType::PrivilegeTransition => event.detail.contains("target_uid=0"),
            EventType::GroupTransition => event.detail.contains("target_gid=0"),
            EventType::ProcessExec => {
                let text = event
                    .command_line
                    .as_deref()
                    .unwrap_or(event.detail.as_str());
                crate::event::is_setuid_basename(text)
            }
        },
    }
}

fn should_suppress_event(
    event: &RuntimeEvent,
    filter: EventFilter,
    self_pid: u32,
    trusted_host_executable: impl Fn(u32) -> Option<String>,
) -> bool {
    if matches!(filter, EventFilter::All) {
        return false;
    }

    if event.pid == self_pid {
        return true;
    }

    match event.event_type {
        EventType::NamespaceChange
        | EventType::MountAttempt
        | EventType::CapabilityChange
        | EventType::KeyringAccess
        | EventType::PrivilegeTransition
        | EventType::GroupTransition => is_runtime_setup_noise(event, trusted_host_executable),
        _ => false,
    }
}

// comm is process-controlled, so it only pre-filters; trust comes from the verified executable.
fn is_runtime_setup_noise(
    event: &RuntimeEvent,
    trusted_host_executable: impl Fn(u32) -> Option<String>,
) -> bool {
    if !is_runtime_name(&event.comm) {
        return false;
    }
    if trusted_host_executable(event.pid).is_some_and(|exe| is_runtime_name(&exe)) {
        return true;
    }
    // runc init joins the container cgroup before setup, so it is trusted through a verified runc parent.
    event.comm.starts_with("runc")
        && event
            .ppid
            .and_then(&trusted_host_executable)
            .is_some_and(|exe| exe.starts_with("runc"))
}

fn is_runtime_name(name: &str) -> bool {
    name.starts_with("runc") || name.starts_with("containerd") || name == "dockerd"
}

fn reached_max_events(events_seen: u64, max_events: Option<u64>) -> bool {
    max_events.is_some_and(|max_events| events_seen >= max_events)
}

#[cfg(target_os = "linux")]
fn deadline_reached(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

fn simulated_events() -> Vec<RuntimeEvent> {
    let mut first = RuntimeEvent::suspicious_syscall(
        EventType::AfAlgSocket,
        4242,
        "python3".to_string(),
        "socket".to_string(),
        "family=AF_ALG".to_string(),
        1_000,
    );
    first.container_id = Some("simulated-container".to_string());
    first.cgroup_path = Some("/docker/simulated-container".to_string());

    let mut second = RuntimeEvent::suspicious_syscall(
        EventType::Splice,
        4242,
        "python3".to_string(),
        "splice".to_string(),
        "splice called".to_string(),
        2_000,
    );
    second.container_id = Some("simulated-container".to_string());
    second.cgroup_path = Some("/docker/simulated-container".to_string());

    let mut third = RuntimeEvent::suspicious_syscall(
        EventType::PrivilegeTransition,
        4242,
        "python3".to_string(),
        "setuid".to_string(),
        "target_uid=0".to_string(),
        3_000,
    );
    third.container_id = Some("simulated-container".to_string());
    third.cgroup_path = Some("/docker/simulated-container".to_string());

    let mut fourth = RuntimeEvent::suspicious_syscall(
        EventType::BpfAttempt,
        4242,
        "python3".to_string(),
        "bpf".to_string(),
        "bpf command=5".to_string(),
        4_000,
    );
    fourth.container_id = Some("simulated-container".to_string());
    fourth.cgroup_path = Some("/docker/simulated-container".to_string());

    vec![first, second, third, fourth]
}

#[cfg(target_os = "linux")]
fn attach_tracepoint(
    bpf: &mut aya::Ebpf,
    program_name: &str,
    category: &str,
    name: &str,
) -> Result<(), String> {
    let program: &mut aya::programs::TracePoint = bpf
        .program_mut(program_name)
        .ok_or_else(|| format!("{program_name} program not found"))?
        .try_into()
        .map_err(|err| format!("failed to access {program_name}: {err}"))?;
    program
        .load()
        .map_err(|err| format!("failed to load {program_name}: {err}"))?;
    program
        .attach(category, name)
        .map_err(|err| format!("failed to attach {program_name}: {err}"))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn attach_optional_tracepoint(
    bpf: &mut aya::Ebpf,
    program_name: &str,
    category: &str,
    name: &str,
    skipped: &mut Vec<String>,
) {
    if let Err(err) = attach_tracepoint(bpf, program_name, category, name) {
        skipped.push(format!("{category}/{name} ({err})"));
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct RawBpfEvent {
    timestamp_ns: u64,
    event_type: u32,
    pid: u32,
    uid: u32,
    gid: u32,
    syscall_arg0: u32,
    comm: [u8; 16],
}

impl RawBpfEvent {
    #[allow(dead_code)]
    fn into_runtime_event(self) -> RuntimeEvent {
        let event_type = match self.event_type {
            1 => EventType::AfAlgSocket,
            2 => EventType::Splice,
            3 => EventType::ProcessExec,
            4 => EventType::PrivilegeTransition,
            5 => EventType::GroupTransition,
            6 => EventType::NamespaceChange,
            7 => EventType::MountAttempt,
            8 => EventType::BpfAttempt,
            9 => EventType::CapabilityChange,
            10 => EventType::ModuleLoad,
            11 => EventType::KeyringAccess,
            12 => EventType::SensitiveProcWrite,
            13 => EventType::IoUringSetup,
            14 => EventType::ShortSplice,
            _ => EventType::ProcessExec,
        };
        let syscall = match event_type {
            EventType::AfAlgSocket => Some("socket".to_string()),
            EventType::Splice => Some("splice".to_string()),
            EventType::ProcessExec => Some("exec".to_string()),
            EventType::PrivilegeTransition => Some("setuid".to_string()),
            EventType::GroupTransition => Some("setgid".to_string()),
            EventType::NamespaceChange => Some("namespace".to_string()),
            EventType::MountAttempt => Some("mount".to_string()),
            EventType::BpfAttempt => Some("bpf".to_string()),
            EventType::CapabilityChange => Some("capset".to_string()),
            EventType::ModuleLoad => Some("module".to_string()),
            EventType::KeyringAccess => Some("keyring".to_string()),
            EventType::SensitiveProcWrite => Some("open".to_string()),
            EventType::IoUringSetup => Some("io_uring_setup".to_string()),
            EventType::ShortSplice => Some("splice".to_string()),
        };
        let detail = match event_type {
            EventType::AfAlgSocket => format!("family={}", self.syscall_arg0),
            EventType::Splice => "splice called".to_string(),
            EventType::ProcessExec => "process exec".to_string(),
            EventType::PrivilegeTransition => format!("target_uid={}", self.syscall_arg0),
            EventType::GroupTransition => format!("target_gid={}", self.syscall_arg0),
            EventType::NamespaceChange => format!("namespace flags={}", self.syscall_arg0),
            EventType::MountAttempt => format!("mount flags={}", self.syscall_arg0),
            EventType::BpfAttempt => format!("bpf command={}", self.syscall_arg0),
            EventType::CapabilityChange => "capset called".to_string(),
            EventType::ModuleLoad => "kernel module syscall called".to_string(),
            EventType::KeyringAccess => format!("keyring operation={}", self.syscall_arg0),
            EventType::SensitiveProcWrite => sensitive_proc_write_detail(self.syscall_arg0),
            EventType::IoUringSetup => format!("io_uring entries={}", self.syscall_arg0),
            EventType::ShortSplice => format!("splice length={}", self.syscall_arg0),
        };

        RuntimeEvent {
            severity: event_type.severity(),
            event_type,
            pid: self.pid,
            ppid: None,
            uid: Some(self.uid),
            gid: Some(self.gid),
            comm: comm_to_string(&self.comm),
            command_line: None,
            container_id: None,
            cgroup_path: None,
            pid_namespace: None,
            mount_namespace: None,
            network_namespace: None,
            syscall,
            detail,
            timestamp_ns: self.timestamp_ns,
        }
    }
}

fn sensitive_proc_write_detail(syscall_arg0: u32) -> String {
    let code = (syscall_arg0 & 0xff) as usize;
    let path = SENSITIVE_PROC_PATHS.get(code).copied().unwrap_or("unknown");
    let result = if syscall_arg0 & PROC_WRITE_FAILED != 0 {
        "failed"
    } else {
        "opened"
    };
    format!("path={path} result={result}")
}

#[allow(dead_code)]
fn sum_per_cpu(values: &[u64]) -> u64 {
    values
        .iter()
        .fold(0_u64, |total, value| total.saturating_add(*value))
}

#[allow(dead_code)]
fn parse_raw_event(bytes: &[u8]) -> Option<RawBpfEvent> {
    if bytes.len() < std::mem::size_of::<RawBpfEvent>() {
        return None;
    }

    let ptr = bytes.as_ptr().cast::<RawBpfEvent>();
    Some(unsafe { std::ptr::read_unaligned(ptr) })
}

#[allow(dead_code)]
fn comm_to_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::risk::RiskLevel;

    #[test]
    fn includes_expected_probe_plan() {
        let probes = planned_probes();

        assert!(probes
            .iter()
            .any(|probe| probe.ends_with("sys_enter_socket")));
        assert!(probes
            .iter()
            .any(|probe| probe.ends_with("sys_enter_splice")));
        assert!(probes
            .iter()
            .any(|probe| probe.ends_with("sched_process_exec")));
    }

    #[test]
    fn carries_requested_duration() {
        let status = preflight(Some(15), Some(99));

        assert_eq!(status.duration_seconds, Some(15));
        assert_eq!(status.max_events, Some(99));
        assert!(!status.loader_ready);
        assert!(status.sequence_tracking_ready);
        assert!(status.event_enrichment_ready);
    }

    #[test]
    fn converts_raw_event_to_runtime_event() {
        let mut comm = [0_u8; 16];
        comm[..6].copy_from_slice(b"python");
        let raw = RawBpfEvent {
            timestamp_ns: 123,
            event_type: 1,
            pid: 42,
            uid: 1000,
            gid: 1000,
            syscall_arg0: 38,
            comm,
        };

        let event = raw.into_runtime_event();

        assert_eq!(event.event_type, EventType::AfAlgSocket);
        assert_eq!(event.comm, "python");
        assert_eq!(event.syscall.as_deref(), Some("socket"));
    }

    #[test]
    fn raw_event_severity_follows_event_type() {
        let raw = |event_type| RawBpfEvent {
            timestamp_ns: 1,
            event_type,
            pid: 42,
            uid: 1000,
            gid: 1000,
            syscall_arg0: 0,
            comm: [0_u8; 16],
        };

        assert_eq!(raw(3).into_runtime_event().severity, RiskLevel::Low);
        assert_eq!(raw(7).into_runtime_event().severity, RiskLevel::Medium);
        assert_eq!(raw(8).into_runtime_event().severity, RiskLevel::High);
        assert_eq!(raw(10).into_runtime_event().severity, RiskLevel::High);
    }

    #[test]
    fn decodes_sensitive_proc_write_codes() {
        let raw = |syscall_arg0| RawBpfEvent {
            timestamp_ns: 1,
            event_type: 12,
            pid: 42,
            uid: 0,
            gid: 0,
            syscall_arg0,
            comm: [0_u8; 16],
        };

        let opened = raw(1).into_runtime_event();
        let failed = raw(PROC_WRITE_FAILED | 3).into_runtime_event();

        assert_eq!(opened.event_type, EventType::SensitiveProcWrite);
        assert_eq!(
            opened.detail,
            "path=/proc/sys/kernel/core_pattern result=opened"
        );
        assert_eq!(failed.detail, "path=/proc/sysrq-trigger result=failed");
        assert_eq!(
            raw(200).into_runtime_event().detail,
            "path=unknown result=opened"
        );
    }

    #[test]
    fn decodes_io_uring_and_short_splice_events() {
        let raw = |event_type, syscall_arg0| RawBpfEvent {
            timestamp_ns: 1,
            event_type,
            pid: 42,
            uid: 1000,
            gid: 1000,
            syscall_arg0,
            comm: [0_u8; 16],
        };

        let ring = raw(13, 8).into_runtime_event();
        let splice = raw(14, 1).into_runtime_event();

        assert_eq!(ring.event_type, EventType::IoUringSetup);
        assert_eq!(ring.detail, "io_uring entries=8");
        assert_eq!(splice.event_type, EventType::ShortSplice);
        assert_eq!(splice.detail, "splice length=1");
        assert!(!should_emit_event(&splice, EventFilter::Interesting));
        assert!(should_emit_event(&ring, EventFilter::Interesting));
    }

    #[test]
    fn sums_dropped_events_across_cpus() {
        assert_eq!(sum_per_cpu(&[]), 0);
        assert_eq!(sum_per_cpu(&[3, 0, 7, 1]), 11);
        assert_eq!(sum_per_cpu(&[u64::MAX, 1]), u64::MAX);
    }

    #[test]
    fn simulation_produces_sequence_finding() {
        let run = simulate_run(&MonitorOptions {
            duration_seconds: Some(1),
            simulate: true,
            collect_events: true,
            jsonl: false,
            max_events: None,
            event_filter: EventFilter::Interesting,
        });

        assert!(run.simulated);
        assert_eq!(run.events_seen, 4);
        assert_eq!(run.events_emitted, 4);
        assert_eq!(run.events.len(), 4);
        assert!(run
            .findings
            .iter()
            .any(|finding| finding.severity == RiskLevel::Medium));
        assert!(run
            .findings
            .iter()
            .any(|finding| finding.severity == RiskLevel::Critical));
    }

    #[test]
    fn simulation_honors_max_events() {
        let run = simulate_run(&MonitorOptions {
            duration_seconds: None,
            simulate: true,
            collect_events: true,
            jsonl: false,
            max_events: Some(2),
            event_filter: EventFilter::Interesting,
        });

        assert_eq!(run.events_seen, 2);
        assert_eq!(run.events_emitted, 2);
        assert_eq!(run.events.len(), 2);
        assert!(run
            .findings
            .iter()
            .any(|finding| finding.severity == RiskLevel::Medium));
        assert!(!run
            .findings
            .iter()
            .any(|finding| finding.severity == RiskLevel::Critical));
    }

    #[test]
    fn interesting_filter_suppresses_routine_exec_and_non_root_uid_changes() {
        let exec = RuntimeEvent::suspicious_syscall(
            EventType::ProcessExec,
            1,
            "uname".to_string(),
            "exec".to_string(),
            "process exec".to_string(),
            1,
        );
        let non_root_uid = RuntimeEvent::suspicious_syscall(
            EventType::PrivilegeTransition,
            2,
            "sshd".to_string(),
            "setuid".to_string(),
            "target_uid=-1".to_string(),
            2,
        );
        let root_uid = RuntimeEvent::suspicious_syscall(
            EventType::PrivilegeTransition,
            3,
            "worker".to_string(),
            "setuid".to_string(),
            "target_uid=0".to_string(),
            3,
        );

        assert!(!should_emit_event(&exec, EventFilter::Interesting));
        assert!(!should_emit_event(&non_root_uid, EventFilter::Interesting));
        assert!(should_emit_event(&root_uid, EventFilter::Interesting));
        assert!(should_emit_event(&exec, EventFilter::All));
    }

    fn untrusted(_: u32) -> Option<String> {
        None
    }

    fn event(event_type: EventType, pid: u32, comm: &str) -> RuntimeEvent {
        RuntimeEvent::suspicious_syscall(
            event_type,
            pid,
            comm.to_string(),
            "syscall".to_string(),
            "detail".to_string(),
            1,
        )
    }

    #[test]
    fn default_filter_suppresses_cornela_self_events_by_pid() {
        let own = event(EventType::BpfAttempt, 7, "anything");

        assert!(should_suppress_event(
            &own,
            EventFilter::Interesting,
            7,
            untrusted
        ));
        assert!(!should_suppress_event(&own, EventFilter::All, 7, untrusted));
    }

    #[test]
    fn process_named_cornela_is_not_suppressed() {
        let impostor = event(EventType::BpfAttempt, 8, "cornela");

        assert!(!should_suppress_event(
            &impostor,
            EventFilter::Interesting,
            7,
            untrusted
        ));
    }

    #[test]
    fn default_filter_suppresses_verified_runtime_setup_noise() {
        let mount = event(EventType::MountAttempt, 1, "runc");
        let runc = |pid: u32| (pid == 1).then(|| "runc".to_string());

        assert!(should_suppress_event(
            &mount,
            EventFilter::Interesting,
            7,
            runc
        ));
        assert!(!should_suppress_event(&mount, EventFilter::All, 7, runc));
    }

    #[test]
    fn process_named_runc_without_verified_identity_is_not_suppressed() {
        let mut mount = event(EventType::MountAttempt, 1, "runc");
        mount.command_line = Some("/usr/bin/runc init".to_string());
        let mut shim_named = event(EventType::NamespaceChange, 2, "containerd-shim");
        shim_named.command_line = Some("containerd-shim -namespace moby".to_string());
        let mut cmdline_only = event(EventType::MountAttempt, 3, "sh");
        cmdline_only.command_line = Some("/tmp/runc".to_string());

        for spoofed in [&mount, &shim_named, &cmdline_only] {
            assert!(!should_suppress_event(
                spoofed,
                EventFilter::Interesting,
                7,
                untrusted
            ));
        }
    }

    #[test]
    fn verified_executable_alone_does_not_suppress_non_runtime_comm() {
        let mount = event(EventType::MountAttempt, 1, "bash");
        let runc = |_: u32| Some("runc".to_string());

        assert!(!should_suppress_event(
            &mount,
            EventFilter::Interesting,
            7,
            runc
        ));
    }

    #[test]
    fn runc_init_child_is_trusted_only_through_verified_runc_parent() {
        let mut init = event(EventType::MountAttempt, 50, "runc:[2:INIT]");
        init.ppid = Some(10);
        let parent_is_runc = |pid: u32| (pid == 10).then(|| "runc".to_string());
        let parent_is_shim = |pid: u32| (pid == 10).then(|| "containerd-shim-runc-v2".to_string());

        assert!(should_suppress_event(
            &init,
            EventFilter::Interesting,
            7,
            parent_is_runc
        ));
        assert!(!should_suppress_event(
            &init,
            EventFilter::Interesting,
            7,
            parent_is_shim
        ));
        assert!(!should_suppress_event(
            &init,
            EventFilter::Interesting,
            7,
            untrusted
        ));
    }

    #[test]
    fn kernel_hints_flag_missing_ring_buffer_support() {
        let hints = kernel_support_hints(Some("5.4.0-150-generic\n"), None, true);

        assert_eq!(hints.len(), 1);
        assert!(hints[0].starts_with("kernel 5.4.0-150-generic is older than 5.8"));
        assert!(kernel_support_hints(Some("5.8.0"), None, true).is_empty());
        assert!(kernel_support_hints(Some("6.8.0-45-generic"), Some(65_536), true).is_empty());
    }

    #[test]
    fn kernel_hints_flag_low_memlock_only_before_memcg_accounting() {
        let low = Some(8 * 1024 * 1024);

        let hints = kernel_support_hints(Some("5.10.0-28-amd64"), low, true);
        assert_eq!(hints.len(), 1);
        assert!(hints[0].contains("8388608 byte limit"));
        assert!(kernel_support_hints(Some("5.10.0"), None, true).is_empty());
        assert!(kernel_support_hints(Some("5.10.0"), Some(EVENTS_RINGBUF_BYTES), true).is_empty());
        assert!(kernel_support_hints(Some("5.11.0"), low, true).is_empty());
    }

    #[test]
    fn kernel_hints_flag_unreadable_tracefs() {
        let hints = kernel_support_hints(None, None, false);

        assert_eq!(hints.len(), 1);
        assert!(hints[0].starts_with("tracefs was not found or is not readable"));
    }

    #[test]
    fn parses_memlock_soft_limit() {
        let limits =
            "Limit                     Soft Limit           Hard Limit           Units     \n\
Max locked memory         8388608              8388608              bytes     \n";
        let unlimited =
            "Max locked memory         unlimited            unlimited            bytes     \n";

        assert_eq!(parse_memlock_limit(limits), Some(8_388_608));
        assert_eq!(parse_memlock_limit(unlimited), None);
        assert_eq!(parse_memlock_limit(""), None);
    }
}
