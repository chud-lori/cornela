use std::collections::HashMap;

use crate::risk::RiskLevel;

#[allow(dead_code)]
const DEFAULT_SEQUENCE_WINDOW_NS: u64 = 30_000_000_000;

#[allow(dead_code)]
const SEQUENCE_EXPIRY_INTERVAL: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum EventType {
    AfAlgSocket,
    Splice,
    ProcessExec,
    PrivilegeTransition,
    GroupTransition,
    NamespaceChange,
    MountAttempt,
    BpfAttempt,
    CapabilityChange,
    ModuleLoad,
    KeyringAccess,
}

impl EventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AfAlgSocket => "af_alg_socket",
            Self::Splice => "splice",
            Self::ProcessExec => "process_exec",
            Self::PrivilegeTransition => "privilege_transition",
            Self::GroupTransition => "group_transition",
            Self::NamespaceChange => "namespace_change",
            Self::MountAttempt => "mount_attempt",
            Self::BpfAttempt => "bpf_attempt",
            Self::CapabilityChange => "capability_change",
            Self::ModuleLoad => "module_load",
            Self::KeyringAccess => "keyring_access",
        }
    }

    // Risk of the lone syscall; correlated verdicts live on SequenceFinding.
    pub fn severity(&self) -> RiskLevel {
        match self {
            Self::ProcessExec | Self::GroupTransition | Self::AfAlgSocket => RiskLevel::Low,
            Self::Splice
            | Self::PrivilegeTransition
            | Self::NamespaceChange
            | Self::MountAttempt
            | Self::KeyringAccess => RiskLevel::Medium,
            Self::BpfAttempt | Self::CapabilityChange | Self::ModuleLoad => RiskLevel::High,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeEvent {
    pub event_type: EventType,
    pub severity: RiskLevel,
    pub pid: u32,
    pub ppid: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub comm: String,
    pub command_line: Option<String>,
    pub container_id: Option<String>,
    pub cgroup_path: Option<String>,
    pub pid_namespace: Option<String>,
    pub mount_namespace: Option<String>,
    pub network_namespace: Option<String>,
    pub syscall: Option<String>,
    pub detail: String,
    pub timestamp_ns: u64,
}

impl RuntimeEvent {
    #[allow(dead_code)]
    pub fn suspicious_syscall(
        event_type: EventType,
        pid: u32,
        comm: String,
        syscall: String,
        detail: String,
        timestamp_ns: u64,
    ) -> Self {
        Self {
            severity: event_type.severity(),
            event_type,
            pid,
            ppid: None,
            uid: None,
            gid: None,
            comm,
            command_line: None,
            container_id: None,
            cgroup_path: None,
            pid_namespace: None,
            mount_namespace: None,
            network_namespace: None,
            syscall: Some(syscall),
            detail,
            timestamp_ns,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceFinding {
    pub severity: RiskLevel,
    pub pid: u32,
    pub container_id: Option<String>,
    pub first_timestamp_ns: u64,
    pub last_timestamp_ns: u64,
    pub event_types: Vec<EventType>,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct SequenceTracker {
    window_ns: u64,
    states: HashMap<(u32, Option<String>), SequenceState>,
    events_since_expiry: u64,
    host_mount_namespace: Option<String>,
}

#[derive(Debug, Clone)]
struct SequenceState {
    pid: u32,
    container_id: Option<String>,
    saw_af_alg: Option<u64>,
    saw_splice: Option<u64>,
    saw_setuid_exec: Option<u64>,
    saw_uid_transition_to_root: Option<u64>,
    saw_namespace_change: Option<u64>,
    saw_mount_attempt: Option<u64>,
    reported_copy_fail_pair: bool,
    reported_copy_fail_critical: bool,
    reported_namespace_mount: bool,
    reported_bpf_attempt: bool,
    reported_module_load: bool,
    reported_capability_change: bool,
    reported_keyring_access: bool,
}

impl SequenceTracker {
    #[allow(dead_code)]
    pub fn new(window_ns: u64) -> Self {
        Self {
            window_ns,
            states: HashMap::new(),
            events_since_expiry: 0,
            host_mount_namespace: None,
        }
    }

    // Mount namespace Cornela runs in; events from it outside any container count as host-side.
    #[allow(dead_code)]
    pub fn with_host_mount_namespace(mut self, namespace: Option<String>) -> Self {
        self.host_mount_namespace = namespace;
        self
    }

    #[allow(dead_code)]
    pub fn copy_fail_default() -> Self {
        Self::new(DEFAULT_SEQUENCE_WINDOW_NS)
    }

    #[allow(dead_code)]
    pub fn observe(&mut self, event: &RuntimeEvent) -> Vec<SequenceFinding> {
        self.events_since_expiry += 1;
        if self.events_since_expiry >= SEQUENCE_EXPIRY_INTERVAL {
            self.expire_old_states(event.timestamp_ns);
            self.events_since_expiry = 0;
        }

        let key = (event.pid, event.container_id.clone());
        let state = self
            .states
            .entry(key)
            .or_insert_with(|| SequenceState::new(event.pid, event.container_id.clone()));
        apply_event(state, event);

        let mut findings = Vec::new();
        if let Some(finding) = copy_fail_pair_finding(state, self.window_ns) {
            findings.push(finding);
        }
        if let Some(finding) = copy_fail_critical_finding(state, self.window_ns) {
            findings.push(finding);
        }
        if let Some(finding) = namespace_mount_finding(state, self.window_ns) {
            findings.push(finding);
        }
        let origin = event_origin(event, self.host_mount_namespace.as_deref());
        if let Some(finding) = immediate_high_signal_finding(state, event, origin) {
            findings.push(finding);
        }

        findings
    }

    #[allow(dead_code)]
    fn expire_old_states(&mut self, now_ns: u64) {
        let window_ns = self.window_ns;
        self.states.retain(|_, state| {
            let latest = [
                state.saw_af_alg,
                state.saw_splice,
                state.saw_setuid_exec,
                state.saw_uid_transition_to_root,
                state.saw_namespace_change,
                state.saw_mount_attempt,
            ]
            .into_iter()
            .flatten()
            .max()
            .unwrap_or(0);
            now_ns.saturating_sub(latest) <= window_ns
        });
    }
}

impl SequenceState {
    fn new(pid: u32, container_id: Option<String>) -> Self {
        Self {
            pid,
            container_id,
            saw_af_alg: None,
            saw_splice: None,
            saw_setuid_exec: None,
            saw_uid_transition_to_root: None,
            saw_namespace_change: None,
            saw_mount_attempt: None,
            reported_copy_fail_pair: false,
            reported_copy_fail_critical: false,
            reported_namespace_mount: false,
            reported_bpf_attempt: false,
            reported_module_load: false,
            reported_capability_change: false,
            reported_keyring_access: false,
        }
    }
}

impl Default for SequenceTracker {
    fn default() -> Self {
        Self::copy_fail_default()
    }
}

#[allow(dead_code)]
fn apply_event(state: &mut SequenceState, event: &RuntimeEvent) {
    match event.event_type {
        EventType::AfAlgSocket => state.saw_af_alg = Some(event.timestamp_ns),
        EventType::Splice => state.saw_splice = Some(event.timestamp_ns),
        EventType::ProcessExec if looks_like_setuid_target(event) => {
            state.saw_setuid_exec = Some(event.timestamp_ns)
        }
        EventType::PrivilegeTransition if targets_root(event) => {
            state.saw_uid_transition_to_root = Some(event.timestamp_ns)
        }
        EventType::NamespaceChange => state.saw_namespace_change = Some(event.timestamp_ns),
        EventType::MountAttempt => state.saw_mount_attempt = Some(event.timestamp_ns),
        EventType::GroupTransition => {}
        _ => {}
    }
}

#[allow(dead_code)]
fn copy_fail_pair_finding(state: &mut SequenceState, window_ns: u64) -> Option<SequenceFinding> {
    if state.reported_copy_fail_pair {
        return None;
    }

    let af_alg = state.saw_af_alg?;
    let splice = state.saw_splice?;
    let first = af_alg.min(splice);
    let last = af_alg.max(splice);

    if last.saturating_sub(first) > window_ns {
        return None;
    }

    state.reported_copy_fail_pair = true;

    // Any unprivileged process can produce this pair, so it is reported as reached, not exploited.
    Some(SequenceFinding {
        severity: RiskLevel::Medium,
        pid: state.pid,
        container_id: state.container_id.clone(),
        first_timestamp_ns: first,
        last_timestamp_ns: last,
        event_types: vec![EventType::AfAlgSocket, EventType::Splice],
        reason: "process reached the Copy Fail syscall shape (AF_ALG and splice) within the correlation window; exploitation not confirmed"
            .to_string(),
    })
}

#[allow(dead_code)]
fn copy_fail_critical_finding(
    state: &mut SequenceState,
    window_ns: u64,
) -> Option<SequenceFinding> {
    if state.reported_copy_fail_critical {
        return None;
    }

    let af_alg = state.saw_af_alg?;
    let splice = state.saw_splice?;
    let uid_transition = state.saw_uid_transition_to_root?;
    let first = af_alg.min(splice).min(uid_transition);
    let last = af_alg.max(splice).max(uid_transition);

    if last.saturating_sub(first) > window_ns {
        return None;
    }

    state.reported_copy_fail_critical = true;

    Some(SequenceFinding {
        severity: RiskLevel::Critical,
        pid: state.pid,
        container_id: state.container_id.clone(),
        first_timestamp_ns: first,
        last_timestamp_ns: last,
        event_types: vec![
            EventType::AfAlgSocket,
            EventType::Splice,
            EventType::PrivilegeTransition,
        ],
        reason: "process used AF_ALG and splice before a UID transition to root within the correlation window"
            .to_string(),
    })
}

#[allow(dead_code)]
fn namespace_mount_finding(state: &mut SequenceState, window_ns: u64) -> Option<SequenceFinding> {
    if state.reported_namespace_mount {
        return None;
    }

    let namespace = state.saw_namespace_change?;
    let mount = state.saw_mount_attempt?;
    let first = namespace.min(mount);
    let last = namespace.max(mount);

    if last.saturating_sub(first) > window_ns {
        return None;
    }

    state.reported_namespace_mount = true;

    Some(SequenceFinding {
        severity: RiskLevel::High,
        pid: state.pid,
        container_id: state.container_id.clone(),
        first_timestamp_ns: first,
        last_timestamp_ns: last,
        event_types: vec![EventType::NamespaceChange, EventType::MountAttempt],
        reason: "process changed namespace context and attempted mount-related activity within the correlation window".to_string(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventOrigin {
    Container,
    Host,
    Unresolved,
}

// Cgroup and mount namespace come from the kernel, so the process cannot pick its origin.
fn event_origin(event: &RuntimeEvent, host_mount_namespace: Option<&str>) -> EventOrigin {
    if event.container_id.is_some() {
        return EventOrigin::Container;
    }
    match (event.mount_namespace.as_deref(), host_mount_namespace) {
        (Some(event_ns), Some(host_ns)) if event_ns == host_ns => EventOrigin::Host,
        _ => EventOrigin::Unresolved,
    }
}

fn kernel_extension_finding(origin: EventOrigin, action: &str) -> (RiskLevel, String) {
    match origin {
        EventOrigin::Container => (
            RiskLevel::Critical,
            format!("process inside a container attempted {action}"),
        ),
        EventOrigin::Unresolved => (
            RiskLevel::High,
            format!("process outside any container attempted {action}; host origin not confirmed"),
        ),
        EventOrigin::Host => (
            RiskLevel::Low,
            format!("host process attempted {action}; informational without container origin"),
        ),
    }
}

#[allow(dead_code)]
fn immediate_high_signal_finding(
    state: &mut SequenceState,
    event: &RuntimeEvent,
    origin: EventOrigin,
) -> Option<SequenceFinding> {
    let (severity, reason) = match event.event_type {
        EventType::BpfAttempt if !state.reported_bpf_attempt => {
            state.reported_bpf_attempt = true;
            kernel_extension_finding(origin, "to use the bpf syscall")
        }
        EventType::ModuleLoad if !state.reported_module_load => {
            state.reported_module_load = true;
            kernel_extension_finding(origin, "kernel module load or unload activity")
        }
        EventType::CapabilityChange if !state.reported_capability_change => {
            state.reported_capability_change = true;
            (
                RiskLevel::High,
                "process attempted to change Linux capability sets".to_string(),
            )
        }
        EventType::KeyringAccess if !state.reported_keyring_access => {
            state.reported_keyring_access = true;
            (
                RiskLevel::Medium,
                "process used Linux keyring syscalls".to_string(),
            )
        }
        _ => return None,
    };

    Some(SequenceFinding {
        severity,
        pid: state.pid,
        container_id: state.container_id.clone(),
        first_timestamp_ns: event.timestamp_ns,
        last_timestamp_ns: event.timestamp_ns,
        event_types: vec![event.event_type.clone()],
        reason,
    })
}

// Match the binary by its argv[0] basename, not by substring. The previous
// `text.contains("/bin/su")` also matched "/bin/sudoku", "/usr/local/bin/su",
// and any path containing "/bin/sudo" as a substring — adding noise for
// process names that happen to share a prefix.
#[allow(dead_code)]
pub(crate) fn looks_like_setuid_target(event: &RuntimeEvent) -> bool {
    let text = event
        .command_line
        .as_deref()
        .unwrap_or(event.detail.as_str());
    is_setuid_basename(text)
}

#[allow(dead_code)]
pub(crate) fn is_setuid_basename(text: &str) -> bool {
    let Some(argv0) = text.split_whitespace().next() else {
        return false;
    };
    let basename = argv0.rsplit('/').next().unwrap_or(argv0);
    matches!(basename, "su" | "sudo")
}

// A real "transition to root" requires both:
// (a) the syscall asked for uid 0 (`target_uid=0` in detail), and
// (b) the caller was not already root.
//
// The previous implementation also returned true whenever the event's
// recorded uid was 0 — but `event.uid` is the caller's *current* uid at
// syscall entry (from BPF's get_current_uid_gid), so a routine setuid(0)
// invoked by an already-root process (sshd, systemd, cron) was being
// flagged as a privilege transition. Restrict to genuine 0-from-non-0.
fn targets_root(event: &RuntimeEvent) -> bool {
    if !event.detail.contains("target_uid=0") {
        return false;
    }
    !matches!(event.uid, Some(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_event_types() {
        assert_eq!(EventType::AfAlgSocket.as_str(), "af_alg_socket");
        assert_eq!(EventType::Splice.as_str(), "splice");
        assert_eq!(EventType::ProcessExec.as_str(), "process_exec");
        assert_eq!(EventType::GroupTransition.as_str(), "group_transition");
        assert_eq!(EventType::BpfAttempt.as_str(), "bpf_attempt");
        assert_eq!(EventType::ModuleLoad.as_str(), "module_load");
    }

    #[test]
    fn builds_suspicious_syscall_event() {
        let event = RuntimeEvent::suspicious_syscall(
            EventType::AfAlgSocket,
            42,
            "python3".to_string(),
            "socket".to_string(),
            "family=AF_ALG".to_string(),
            123,
        );

        assert_eq!(event.severity, RiskLevel::Low);
        assert_eq!(event.pid, 42);
        assert_eq!(event.syscall.as_deref(), Some("socket"));
    }

    #[test]
    fn correlates_af_alg_and_splice_for_same_process() {
        let mut tracker = SequenceTracker::new(30);
        let first = RuntimeEvent::suspicious_syscall(
            EventType::AfAlgSocket,
            42,
            "python3".to_string(),
            "socket".to_string(),
            "family=AF_ALG".to_string(),
            100,
        );
        let second = RuntimeEvent::suspicious_syscall(
            EventType::Splice,
            42,
            "python3".to_string(),
            "splice".to_string(),
            "splice".to_string(),
            120,
        );

        assert!(tracker.observe(&first).is_empty());
        let findings = tracker.observe(&second);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskLevel::Medium);
        assert!(findings[0].reason.contains("exploitation not confirmed"));
    }

    #[test]
    fn does_not_correlate_outside_window() {
        let mut tracker = SequenceTracker::new(10);
        let first = RuntimeEvent::suspicious_syscall(
            EventType::AfAlgSocket,
            42,
            "python3".to_string(),
            "socket".to_string(),
            "family=AF_ALG".to_string(),
            100,
        );
        let second = RuntimeEvent::suspicious_syscall(
            EventType::Splice,
            42,
            "python3".to_string(),
            "splice".to_string(),
            "splice".to_string(),
            120,
        );

        tracker.observe(&first);
        assert!(tracker.observe(&second).is_empty());
    }

    #[test]
    fn escalates_to_critical_after_root_uid_transition() {
        let mut tracker = SequenceTracker::new(50);
        let first = RuntimeEvent::suspicious_syscall(
            EventType::AfAlgSocket,
            42,
            "python3".to_string(),
            "socket".to_string(),
            "family=AF_ALG".to_string(),
            100,
        );
        let second = RuntimeEvent::suspicious_syscall(
            EventType::Splice,
            42,
            "python3".to_string(),
            "splice".to_string(),
            "splice".to_string(),
            120,
        );
        let third = RuntimeEvent::suspicious_syscall(
            EventType::PrivilegeTransition,
            42,
            "python3".to_string(),
            "setuid".to_string(),
            "target_uid=0".to_string(),
            130,
        );

        assert!(tracker.observe(&first).is_empty());
        let high = tracker.observe(&second);
        let critical = tracker.observe(&third);

        assert_eq!(high.len(), 1);
        assert_eq!(high[0].severity, RiskLevel::Medium);
        assert_eq!(critical.len(), 1);
        assert_eq!(critical[0].severity, RiskLevel::Critical);
    }

    #[test]
    fn correlates_namespace_change_and_mount_attempt() {
        let mut tracker = SequenceTracker::new(50);
        let first = RuntimeEvent::suspicious_syscall(
            EventType::NamespaceChange,
            42,
            "runc".to_string(),
            "unshare".to_string(),
            "namespace flags=0".to_string(),
            100,
        );
        let second = RuntimeEvent::suspicious_syscall(
            EventType::MountAttempt,
            42,
            "runc".to_string(),
            "mount".to_string(),
            "mount flags=0".to_string(),
            120,
        );

        assert!(tracker.observe(&first).is_empty());
        let findings = tracker.observe(&second);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskLevel::High);
    }

    #[test]
    fn setuid_basename_matches_only_real_targets() {
        assert!(is_setuid_basename("/usr/bin/sudo -i"));
        assert!(is_setuid_basename("/bin/su someuser"));
        assert!(is_setuid_basename("sudo apt update"));
        // No false positive on prefix-sharing binaries.
        assert!(!is_setuid_basename("/usr/games/sudoku"));
        assert!(!is_setuid_basename("/bin/superman --fly"));
        assert!(!is_setuid_basename("/usr/local/bin/sudoers-helper"));
        assert!(!is_setuid_basename(""));
    }

    #[test]
    fn root_setuid_zero_is_not_a_privilege_transition() {
        // setuid(0) called by a process that was already root (sshd,
        // systemd, cron) is a no-op, not a privilege transition. Make sure
        // the sequence tracker does not escalate Copy Fail to Critical from
        // routine root activity.
        let mut tracker = SequenceTracker::new(50);
        let mut af_alg = RuntimeEvent::suspicious_syscall(
            EventType::AfAlgSocket,
            42,
            "sshd".to_string(),
            "socket".to_string(),
            "family=AF_ALG".to_string(),
            100,
        );
        af_alg.uid = Some(0);
        let mut splice = RuntimeEvent::suspicious_syscall(
            EventType::Splice,
            42,
            "sshd".to_string(),
            "splice".to_string(),
            "splice".to_string(),
            120,
        );
        splice.uid = Some(0);
        let mut setuid = RuntimeEvent::suspicious_syscall(
            EventType::PrivilegeTransition,
            42,
            "sshd".to_string(),
            "setuid".to_string(),
            "target_uid=0".to_string(),
            130,
        );
        setuid.uid = Some(0);

        tracker.observe(&af_alg);
        tracker.observe(&splice);
        let critical = tracker.observe(&setuid);

        assert!(critical
            .iter()
            .all(|finding| finding.severity != RiskLevel::Critical));
    }

    fn kernel_extension_event(event_type: EventType, syscall: &str) -> RuntimeEvent {
        RuntimeEvent::suspicious_syscall(
            event_type,
            42,
            "worker".to_string(),
            syscall.to_string(),
            "detail".to_string(),
            100,
        )
    }

    #[test]
    fn container_bpf_attempt_is_critical() {
        let mut tracker =
            SequenceTracker::new(50).with_host_mount_namespace(Some("mnt:[1]".into()));
        let mut event = kernel_extension_event(EventType::BpfAttempt, "bpf");
        event.container_id = Some("abc123".to_string());
        event.mount_namespace = Some("mnt:[2]".to_string());

        let findings = tracker.observe(&event);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskLevel::Critical);
    }

    #[test]
    fn host_bpf_attempt_is_informational() {
        let mut tracker =
            SequenceTracker::new(50).with_host_mount_namespace(Some("mnt:[1]".into()));
        let mut event = kernel_extension_event(EventType::BpfAttempt, "bpf");
        event.mount_namespace = Some("mnt:[1]".to_string());

        let findings = tracker.observe(&event);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskLevel::Low);
        assert!(findings[0].reason.contains("informational"));
    }

    #[test]
    fn host_module_load_is_informational() {
        let mut tracker =
            SequenceTracker::new(50).with_host_mount_namespace(Some("mnt:[1]".into()));
        let mut event = kernel_extension_event(EventType::ModuleLoad, "module");
        event.mount_namespace = Some("mnt:[1]".to_string());

        let findings = tracker.observe(&event);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskLevel::Low);
    }

    #[test]
    fn unresolved_origin_bpf_attempt_is_high_not_critical() {
        let mut tracker =
            SequenceTracker::new(50).with_host_mount_namespace(Some("mnt:[1]".into()));
        let vanished = kernel_extension_event(EventType::BpfAttempt, "bpf");
        let mut other_namespace = kernel_extension_event(EventType::ModuleLoad, "module");
        other_namespace.pid = 43;
        other_namespace.mount_namespace = Some("mnt:[9]".to_string());

        let vanished_findings = tracker.observe(&vanished);
        let other_findings = tracker.observe(&other_namespace);

        assert_eq!(vanished_findings[0].severity, RiskLevel::High);
        assert_eq!(other_findings[0].severity, RiskLevel::High);
    }

    #[test]
    fn event_severity_follows_event_type() {
        assert_eq!(EventType::ProcessExec.severity(), RiskLevel::Low);
        assert_eq!(EventType::AfAlgSocket.severity(), RiskLevel::Low);
        assert_eq!(EventType::Splice.severity(), RiskLevel::Medium);
        assert_eq!(EventType::MountAttempt.severity(), RiskLevel::Medium);
        assert_eq!(EventType::BpfAttempt.severity(), RiskLevel::High);
        assert_eq!(EventType::ModuleLoad.severity(), RiskLevel::High);
    }
}
