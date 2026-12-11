use crate::container::{
    CapabilityInfo, ContainerInfo, MountRisk, NamespaceInfo, NamespaceRisk, ProcessInfo,
    RuntimeConfig, SecurityProfile,
};
use crate::cve::{CveScanResult, KernelAssessment};
use crate::event::{RuntimeEvent, SequenceFinding};
use crate::mapping::Mapping;
use crate::monitor::{MonitorRun, MonitorStatus};
use crate::report::AuditReport;
use crate::risk::RiskFinding;

pub fn report_to_json(report: &AuditReport) -> String {
    let mut json = String::new();
    json.push_str("{\n");
    field(&mut json, 1, "tool", "\"cornela\"", true);
    field(
        &mut json,
        1,
        "subtitle",
        "\"Container Kernel Auditor for eBPF-based escape risk detection\"",
        true,
    );
    field(&mut json, 1, "metadata", &metadata_json(report), true);
    field(
        &mut json,
        1,
        "risk",
        &format!("\"{}\"", report.risk.as_str()),
        true,
    );
    field(&mut json, 1, "summary", &summary_json(report), true);
    field(&mut json, 1, "host", &host_json(report), true);
    field(
        &mut json,
        1,
        "containers",
        &containers_to_json_inner(&report.containers, 1),
        true,
    );
    field(
        &mut json,
        1,
        "cve_profiles",
        &cve_profiles_to_json_inner(&report.cve_profiles, 1),
        true,
    );
    field(
        &mut json,
        1,
        "reasons",
        &string_array(&report.reasons, 1),
        true,
    );
    field(
        &mut json,
        1,
        "recommendations",
        &string_array(&report.recommendations, 1),
        false,
    );
    json.push_str("}\n");
    json
}

pub fn cve_scan_to_json(scan: &CveScanResult) -> String {
    let mut json = cve_scan_json(scan, 0);
    json.push('\n');
    json
}

pub fn containers_to_json(containers: &[ContainerInfo]) -> String {
    let mut json = containers_to_json_inner(containers, 0);
    json.push('\n');
    json
}

#[allow(dead_code)]
pub fn monitor_status_to_json(status: &MonitorStatus) -> String {
    let mut json = monitor_status_json(status);
    json.push('\n');
    json
}

fn monitor_status_json(status: &MonitorStatus) -> String {
    let mut json = String::new();
    json.push_str("{\n");
    field(&mut json, 1, "status", "\"preflight\"", true);
    field(
        &mut json,
        1,
        "operating_system",
        &quoted(&status.operating_system),
        true,
    );
    field(
        &mut json,
        1,
        "linux_supported",
        bool_json(status.linux_supported),
        true,
    );
    field(
        &mut json,
        1,
        "loader_ready",
        bool_json(status.loader_ready),
        true,
    );
    field(
        &mut json,
        1,
        "event_enrichment_ready",
        bool_json(status.event_enrichment_ready),
        true,
    );
    field(
        &mut json,
        1,
        "sequence_tracking_ready",
        bool_json(status.sequence_tracking_ready),
        true,
    );
    field(
        &mut json,
        1,
        "sequence_window_seconds",
        &status.sequence_window_seconds.to_string(),
        true,
    );
    field(
        &mut json,
        1,
        "duration_seconds",
        &option_u64(status.duration_seconds),
        true,
    );
    field(
        &mut json,
        1,
        "max_events",
        &option_u64(status.max_events),
        true,
    );
    field(
        &mut json,
        1,
        "planned_probes",
        &string_array(&status.planned_probes, 1),
        true,
    );
    field(
        &mut json,
        1,
        "reasons",
        &string_array(&status.reasons, 1),
        false,
    );
    json.push('}');
    json
}

pub fn monitor_run_to_json(run: &MonitorRun) -> String {
    let mut json = String::new();
    json.push_str("{\n");
    field(
        &mut json,
        1,
        "status",
        &monitor_status_json(&run.status),
        true,
    );
    field(
        &mut json,
        1,
        "events_seen",
        &run.events_seen.to_string(),
        true,
    );
    field(
        &mut json,
        1,
        "events_emitted",
        &run.events_emitted.to_string(),
        true,
    );
    field(
        &mut json,
        1,
        "events_dropped",
        &run.events_dropped.to_string(),
        true,
    );
    field(&mut json, 1, "simulated", bool_json(run.simulated), true);
    field(
        &mut json,
        1,
        "events",
        &runtime_events_json(&run.events, 1),
        true,
    );
    field(
        &mut json,
        1,
        "sequence_findings",
        &sequence_findings_json(run, 1),
        false,
    );
    json.push_str("}\n");
    json
}

pub fn runtime_event_to_jsonl(event: &RuntimeEvent) -> String {
    compact_json(&runtime_event_json(event, 0))
}

pub fn sequence_finding_to_jsonl(finding: &SequenceFinding) -> String {
    compact_json(&sequence_finding_json(finding, 0))
}

fn sequence_findings_json(run: &MonitorRun, indent: usize) -> String {
    if run.findings.is_empty() {
        return "[]".to_string();
    }

    let mut json = String::new();
    json.push_str("[\n");
    for (index, finding) in run.findings.iter().enumerate() {
        json.push_str(&indent_str(indent + 1));
        json.push_str(&sequence_finding_json(finding, indent + 1));
        if index + 1 != run.findings.len() {
            json.push(',');
        }
        json.push('\n');
    }
    json.push_str(&indent_str(indent));
    json.push(']');
    json
}

fn runtime_events_json(events: &[RuntimeEvent], indent: usize) -> String {
    if events.is_empty() {
        return "[]".to_string();
    }

    let mut json = String::new();
    json.push_str("[\n");
    for (index, event) in events.iter().enumerate() {
        json.push_str(&indent_str(indent + 1));
        json.push_str(&runtime_event_json(event, indent + 1));
        if index + 1 != events.len() {
            json.push(',');
        }
        json.push('\n');
    }
    json.push_str(&indent_str(indent));
    json.push(']');
    json
}

fn runtime_event_json(event: &RuntimeEvent, indent: usize) -> String {
    let mut json = String::new();
    json.push_str("{\n");
    field(
        &mut json,
        indent + 1,
        "type",
        &quoted(event.event_type.as_str()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "severity",
        &quoted(event.severity.as_str()),
        true,
    );
    field(&mut json, indent + 1, "pid", &event.pid.to_string(), true);
    field(&mut json, indent + 1, "ppid", &option_u32(event.ppid), true);
    field(&mut json, indent + 1, "uid", &option_u32(event.uid), true);
    field(&mut json, indent + 1, "gid", &option_u32(event.gid), true);
    field(&mut json, indent + 1, "comm", &quoted(&event.comm), true);
    field(
        &mut json,
        indent + 1,
        "command_line",
        &option_string(event.command_line.as_deref()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "container_id",
        &option_string(event.container_id.as_deref()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "cgroup_path",
        &option_string(event.cgroup_path.as_deref()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "pid_namespace",
        &option_string(event.pid_namespace.as_deref()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "mount_namespace",
        &option_string(event.mount_namespace.as_deref()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "network_namespace",
        &option_string(event.network_namespace.as_deref()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "syscall",
        &option_string(event.syscall.as_deref()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "detail",
        &quoted(&event.detail),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "timestamp_ns",
        &event.timestamp_ns.to_string(),
        false,
    );
    json.push_str(&indent_str(indent));
    json.push('}');
    json
}

fn sequence_finding_json(finding: &SequenceFinding, indent: usize) -> String {
    let event_types = finding
        .event_types
        .iter()
        .map(|event_type| event_type.as_str().to_string())
        .collect::<Vec<_>>();
    format!(
        "{{\"severity\":{},\"pid\":{},\"container_id\":{},\"first_timestamp_ns\":{},\"last_timestamp_ns\":{},\"event_types\":{},\"reason\":{},{}}}",
        quoted(finding.severity.as_str()),
        finding.pid,
        option_string(finding.container_id.as_deref()),
        finding.first_timestamp_ns,
        finding.last_timestamp_ns,
        string_array(&event_types, indent),
        quoted(&finding.reason),
        mapping_fields(Some(&finding.mapping))
    )
}

fn mapping_fields(mapping: Option<&Mapping>) -> String {
    format!(
        "\"mitre_attack\":{},\"cis\":{}",
        option_string(mapping.map(|mapping| mapping.mitre)),
        option_string(mapping.and_then(Mapping::cis_reference).as_deref())
    )
}

fn risk_findings_json(findings: &[RiskFinding], indent: usize) -> String {
    if findings.is_empty() {
        return "[]".to_string();
    }

    let mut json = String::new();
    json.push_str("[\n");
    for (index, finding) in findings.iter().enumerate() {
        json.push_str(&indent_str(indent + 1));
        json.push_str(&format!(
            "{{\"severity\":{},\"message\":{},{}}}",
            quoted(finding.level.as_str()),
            quoted(&finding.message),
            mapping_fields(finding.mapping.as_ref())
        ));
        if index + 1 != findings.len() {
            json.push(',');
        }
        json.push('\n');
    }
    json.push_str(&indent_str(indent));
    json.push(']');
    json
}

fn metadata_json(report: &AuditReport) -> String {
    format!(
        "{{\"schema_version\":{},\"generated_at_unix_seconds\":{}}}",
        report.metadata.schema_version, report.metadata.generated_at_unix_seconds
    )
}

fn summary_json(report: &AuditReport) -> String {
    format!(
        "{{\"total_containers\":{},\"low\":{},\"medium\":{},\"high\":{},\"critical\":{}}}",
        report.summary.total_containers,
        report.summary.low,
        report.summary.medium,
        report.summary.high,
        report.summary.critical
    )
}

fn host_json(report: &AuditReport) -> String {
    let host = &report.host;
    let mut json = String::new();
    json.push_str("{\n");
    field(
        &mut json,
        2,
        "operating_system",
        &quoted(&host.operating_system),
        true,
    );
    field(
        &mut json,
        2,
        "linux_supported",
        bool_json(host.linux_supported),
        true,
    );
    field(
        &mut json,
        2,
        "kernel_version",
        &option_string(host.kernel_version.as_deref()),
        true,
    );
    field(
        &mut json,
        2,
        "algif_aead_loaded",
        bool_json(host.algif_aead_loaded),
        true,
    );
    field(
        &mut json,
        2,
        "af_alg_available",
        bool_json(host.af_alg_available),
        true,
    );
    field(
        &mut json,
        2,
        "seccomp_available",
        bool_json(host.seccomp_available),
        true,
    );
    field(
        &mut json,
        2,
        "apparmor_enabled",
        bool_json(host.apparmor_enabled),
        true,
    );
    field(
        &mut json,
        2,
        "selinux_enabled",
        bool_json(host.selinux_enabled),
        true,
    );
    field(
        &mut json,
        2,
        "user_namespaces_enabled",
        &option_bool(host.user_namespaces_enabled),
        true,
    );
    field(
        &mut json,
        2,
        "unprivileged_userns_allowed",
        &option_bool(host.unprivileged_userns_allowed),
        true,
    );
    field(
        &mut json,
        2,
        "unprivileged_bpf_disabled",
        &option_u8(host.unprivileged_bpf_disabled),
        true,
    );
    field(
        &mut json,
        2,
        "io_uring_disabled",
        &option_u8(host.io_uring_disabled),
        true,
    );
    field(
        &mut json,
        2,
        "runc_version",
        &option_string(host.runc_version.as_deref()),
        true,
    );
    field(
        &mut json,
        2,
        "runtimes",
        &string_array(&host.runtimes, 2),
        true,
    );
    field(
        &mut json,
        2,
        "loaded_modules_count",
        &host.loaded_modules.len().to_string(),
        true,
    );
    field(
        &mut json,
        2,
        "risk",
        &format!("\"{}\"", host.risk.as_str()),
        true,
    );
    field(
        &mut json,
        2,
        "reasons",
        &string_array(&host.reasons, 2),
        true,
    );
    field(
        &mut json,
        2,
        "findings",
        &risk_findings_json(&host.findings, 2),
        false,
    );
    json.push_str("  }");
    json
}

fn containers_to_json_inner(containers: &[ContainerInfo], indent: usize) -> String {
    if containers.is_empty() {
        return "[]".to_string();
    }

    let mut json = String::new();
    json.push_str("[\n");
    for (index, container) in containers.iter().enumerate() {
        json.push_str(&indent_str(indent + 1));
        json.push_str(&container_json(container, indent + 1));
        if index + 1 != containers.len() {
            json.push(',');
        }
        json.push('\n');
    }
    json.push_str(&indent_str(indent));
    json.push(']');
    json
}

fn cve_profiles_to_json_inner(scans: &[CveScanResult], indent: usize) -> String {
    if scans.is_empty() {
        return "[]".to_string();
    }

    let mut json = String::new();
    json.push_str("[\n");
    for (index, scan) in scans.iter().enumerate() {
        json.push_str(&indent_str(indent + 1));
        json.push_str(&cve_scan_json(scan, indent + 1));
        if index + 1 != scans.len() {
            json.push(',');
        }
        json.push('\n');
    }
    json.push_str(&indent_str(indent));
    json.push(']');
    json
}

fn cve_scan_json(scan: &CveScanResult, indent: usize) -> String {
    let mut json = String::new();
    json.push_str("{\n");
    field(&mut json, indent + 1, "id", &quoted(&scan.id), true);
    field(&mut json, indent + 1, "name", &quoted(&scan.name), true);
    field(
        &mut json,
        indent + 1,
        "status",
        &quoted(scan.status.as_str()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "risk",
        &quoted(scan.risk.as_str()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "kernel",
        &kernel_assessment_json(&scan.kernel_assessment),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "signals",
        &cve_signals_json(scan, indent + 1),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "reasons",
        &string_array(&scan.reasons, indent + 1),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "findings",
        &risk_findings_json(&scan.findings, indent + 1),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "recommendations",
        &string_array(&scan.recommendations, indent + 1),
        false,
    );
    json.push_str(&indent_str(indent));
    json.push('}');
    json
}

fn kernel_assessment_json(kernel: &KernelAssessment) -> String {
    let parsed = kernel
        .parsed
        .map(|version| {
            format!(
                "{{\"major\":{},\"minor\":{},\"patch\":{},\"release_candidate\":{}}}",
                version.major,
                version.minor,
                version.patch,
                bool_json(version.release_candidate)
            )
        })
        .unwrap_or_else(|| "null".to_string());

    format!(
        "{{\"version\":{},\"parsed\":{},\"fixed_by_upstream_version\":{},\"note\":{}}}",
        option_string(kernel.version.as_deref()),
        parsed,
        option_bool(kernel.fixed_by_upstream_version),
        quoted(&kernel.note)
    )
}

fn cve_signals_json(scan: &CveScanResult, indent: usize) -> String {
    if scan.signals.is_empty() {
        return "[]".to_string();
    }

    let mut json = String::new();
    json.push_str("[\n");
    for (index, signal) in scan.signals.iter().enumerate() {
        json.push_str(&indent_str(indent + 1));
        json.push_str(&format!(
            "{{\"name\":{},\"present\":{},\"detail\":{}}}",
            quoted(&signal.name),
            bool_json(signal.present),
            quoted(&signal.detail)
        ));
        if index + 1 != scan.signals.len() {
            json.push(',');
        }
        json.push('\n');
    }
    json.push_str(&indent_str(indent));
    json.push(']');
    json
}

fn container_json(container: &ContainerInfo, indent: usize) -> String {
    let mut json = String::new();
    json.push_str("{\n");
    field(&mut json, indent + 1, "id", &quoted(&container.id), true);
    field(
        &mut json,
        indent + 1,
        "runtime",
        &option_string(container.runtime.as_deref()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "pids",
        &u32_array(&container.pids),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "process",
        &process_json(container.process.as_ref()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "cgroup_paths",
        &string_array(&container.cgroup_paths, indent + 1),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "namespaces",
        &namespace_json(&container.namespaces),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "namespace_risk",
        &namespace_risk_json(&container.namespace_risk),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "capabilities",
        &capability_json(&container.capabilities),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "security",
        &security_json(&container.security),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "mounts",
        &mount_risk_json(&container.mounts),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "runtime_config",
        &runtime_config_json(&container.runtime_config),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "host_mount_leaks",
        &string_array(&container.host_mount_leaks, indent + 1),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "risk",
        &format!("\"{}\"", container.risk.as_str()),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "reasons",
        &string_array(&container.reasons, indent + 1),
        true,
    );
    field(
        &mut json,
        indent + 1,
        "findings",
        &risk_findings_json(&container.findings, indent + 1),
        false,
    );
    json.push_str(&indent_str(indent));
    json.push('}');
    json
}

fn process_json(process: Option<&ProcessInfo>) -> String {
    let Some(process) = process else {
        return "null".to_string();
    };

    format!(
        "{{\"pid\":{},\"ppid\":{},\"uid\":{},\"gid\":{},\"name\":{},\"command_line\":{}}}",
        process.pid,
        option_u32(process.ppid),
        option_u32(process.uid),
        option_u32(process.gid),
        option_string(process.name.as_deref()),
        option_string(process.command_line.as_deref())
    )
}

fn namespace_json(namespace: &NamespaceInfo) -> String {
    format!(
        "{{\"pid\":{},\"mnt\":{},\"net\":{},\"user\":{}}}",
        option_string(namespace.pid.as_deref()),
        option_string(namespace.mnt.as_deref()),
        option_string(namespace.net.as_deref()),
        option_string(namespace.user.as_deref())
    )
}

fn namespace_risk_json(namespace: &NamespaceRisk) -> String {
    format!(
        "{{\"host_pid_namespace\":{},\"host_mount_namespace\":{},\"host_network_namespace\":{}}}",
        bool_json(namespace.host_pid_namespace),
        bool_json(namespace.host_mount_namespace),
        bool_json(namespace.host_network_namespace)
    )
}

fn capability_json(capability: &CapabilityInfo) -> String {
    format!(
        "{{\"effective_hex\":{},\"cap_sys_admin\":{},\"cap_sys_module\":{},\"cap_sys_ptrace\":{},\"cap_net_admin\":{},\"cap_bpf\":{},\"cap_dac_read_search\":{}}}",
        option_string(capability.effective_hex.as_deref()),
        bool_json(capability.has_cap_sys_admin),
        bool_json(capability.has_cap_sys_module),
        bool_json(capability.has_cap_sys_ptrace),
        bool_json(capability.has_cap_net_admin),
        bool_json(capability.has_cap_bpf),
        bool_json(capability.has_cap_dac_read_search)
    )
}

fn security_json(security: &SecurityProfile) -> String {
    format!(
        "{{\"seccomp_mode\":{},\"no_new_privs\":{}}}",
        security
            .seccomp_mode
            .map(|value| value.to_string())
            .unwrap_or_else(|| "null".to_string()),
        option_bool(security.no_new_privs)
    )
}

fn mount_risk_json(mounts: &MountRisk) -> String {
    format!(
        "{{\"host_root_mounted\":{},\"docker_socket_mounted\":{},\"proc_mounted_rw\":{},\"sys_mounted_rw\":{},\"proc_sys_writable\":{},\"sysrq_trigger_writable\":{},\"proc_entry_rebound\":{},\"pty_outside_dev\":{},\"cgroup_v1_writable\":{},\"suspicious_mounts\":{}}}",
        bool_json(mounts.host_root_mounted),
        bool_json(mounts.docker_socket_mounted),
        bool_json(mounts.proc_mounted_rw),
        bool_json(mounts.sys_mounted_rw),
        bool_json(mounts.proc_sys_writable),
        bool_json(mounts.sysrq_trigger_writable),
        bool_json(mounts.proc_entry_rebound),
        bool_json(mounts.pty_outside_dev),
        bool_json(mounts.cgroup_v1_writable),
        string_array(&mounts.suspicious_mounts, 0)
    )
}

fn runtime_config_json(config: &RuntimeConfig) -> String {
    format!(
        "{{\"privileged\":{},\"seccomp_profile\":{},\"configured_capabilities\":{},\"host_pid\":{},\"host_network\":{},\"host_ipc\":{},\"source\":{}}}",
        option_bool(config.privileged),
        option_string(config.seccomp_profile.as_deref()),
        string_array(&config.configured_capabilities, 0),
        option_bool(config.host_pid),
        option_bool(config.host_network),
        option_bool(config.host_ipc),
        option_string(config.source.as_deref())
    )
}

fn field(json: &mut String, indent: usize, key: &str, value: &str, comma: bool) {
    json.push_str(&indent_str(indent));
    json.push_str(&quoted(key));
    json.push_str(": ");
    json.push_str(value);
    if comma {
        json.push(',');
    }
    json.push('\n');
}

fn string_array(values: &[String], indent: usize) -> String {
    if values.is_empty() {
        return "[]".to_string();
    }

    let mut json = String::new();
    json.push_str("[\n");
    for (index, value) in values.iter().enumerate() {
        json.push_str(&indent_str(indent + 1));
        json.push_str(&quoted(value));
        if index + 1 != values.len() {
            json.push(',');
        }
        json.push('\n');
    }
    json.push_str(&indent_str(indent));
    json.push(']');
    json
}

fn u32_array(values: &[u32]) -> String {
    let values = values
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!("[{values}]")
}

fn option_string(value: Option<&str>) -> String {
    value.map(quoted).unwrap_or_else(|| "null".to_string())
}

fn option_bool(value: Option<bool>) -> String {
    value.map(bool_json).unwrap_or("null").to_string()
}

fn option_u32(value: Option<u32>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_string())
}

fn option_u8(value: Option<u8>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_string())
}

fn option_u64(value: Option<u64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "null".to_string())
}

fn bool_json(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

fn quoted(value: &str) -> String {
    // Per RFC 8259 §7, control characters U+0000..U+001F MUST be escaped.
    // The previous implementation only handled \n \r \t, leaving stray
    // bytes like \x01 (which can appear in /proc/<pid>/comm or in process
    // command lines from misbehaving programs) unescaped — producing
    // invalid JSON that downstream tools (jq, log shippers) reject.
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for char in value.chars() {
        match char {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            '\x08' => escaped.push_str("\\b"),
            '\x0c' => escaped.push_str("\\f"),
            char if (char as u32) < 0x20 => {
                escaped.push_str(&format!("\\u{:04x}", char as u32));
            }
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}

fn indent_str(indent: usize) -> String {
    "  ".repeat(indent)
}

fn compact_json(value: &str) -> String {
    let mut output = String::new();
    let mut in_string = false;
    let mut escaped = false;

    for char in value.chars() {
        if in_string {
            output.push(char);
            if escaped {
                escaped = false;
            } else if char == '\\' {
                escaped = true;
            } else if char == '"' {
                in_string = false;
            }
            continue;
        }

        match char {
            '"' => {
                in_string = true;
                output.push(char);
            }
            char if char.is_whitespace() => {}
            _ => output.push(char),
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_json_string_content() {
        assert_eq!(
            quoted("quote \" slash \\ newline\n tab\t"),
            "\"quote \\\" slash \\\\ newline\\n tab\\t\""
        );
    }

    #[test]
    fn escapes_control_characters_as_unicode_escapes() {
        // Bytes like \x01 can appear in /proc/<pid>/comm or in cmdline of
        // misbehaving programs. They must be escaped or downstream JSON
        // parsers will reject the document.
        assert_eq!(quoted("\x01\x02"), "\"\\u0001\\u0002\"");
        assert_eq!(quoted("\x08"), "\"\\b\"");
        assert_eq!(quoted("\x0c"), "\"\\f\"");
        assert_eq!(quoted("\x1f"), "\"\\u001f\"");
        // Non-control chars pass through.
        assert_eq!(quoted("hello"), "\"hello\"");
    }

    #[test]
    fn serializes_empty_containers_as_array() {
        assert_eq!(containers_to_json(&[]), "[]\n");
    }

    #[test]
    fn serializes_monitor_preflight() {
        let status = MonitorStatus {
            operating_system: "linux".to_string(),
            linux_supported: true,
            loader_ready: false,
            sequence_tracking_ready: true,
            event_enrichment_ready: true,
            sequence_window_seconds: 30,
            duration_seconds: Some(5),
            max_events: Some(10),
            planned_probes: vec!["tracepoint/syscalls/sys_enter_socket".to_string()],
            reasons: vec!["loader pending".to_string()],
        };

        let json = monitor_status_to_json(&status);

        assert!(json.contains("\"status\": \"preflight\""));
        assert!(json.contains("\"duration_seconds\": 5"));
        assert!(json.contains("\"max_events\": 10"));
        assert!(json.contains("\"sequence_tracking_ready\": true"));
        assert!(json.contains("tracepoint/syscalls/sys_enter_socket"));
    }

    #[test]
    fn serializes_attack_mapping_on_sequence_findings() {
        let finding = SequenceFinding {
            severity: crate::risk::RiskLevel::High,
            pid: 42,
            container_id: None,
            first_timestamp_ns: 1,
            last_timestamp_ns: 2,
            event_types: Vec::new(),
            reason: "reason".to_string(),
            mapping: Mapping::new(crate::mapping::INDICATOR_BLOCKING, Some("5.22")),
        };

        let line = sequence_finding_to_jsonl(&finding);

        assert!(line.contains("\"mitre_attack\":\"T1562.006\""));
        assert!(line.contains("\"cis\":\"CIS Docker Benchmark v1.6.0 5.22\""));
    }

    #[test]
    fn serializes_risk_findings_with_null_mapping_for_info() {
        let mut assessment = crate::risk::RiskAssessment::new();
        assessment.add(
            crate::risk::RiskLevel::High,
            "mapped",
            Mapping::new(crate::mapping::ESCAPE_TO_HOST, Some("5.5")),
        );
        assessment.add_info("informational");

        let json = compact_json(&risk_findings_json(&assessment.findings, 0));

        assert_eq!(
            json,
            "[{\"severity\":\"high\",\"message\":\"mapped\",\"mitre_attack\":\"T1611\",\"cis\":\"CIS Docker Benchmark v1.6.0 5.5\"},{\"severity\":\"low\",\"message\":\"informational\",\"mitre_attack\":null,\"cis\":null}]"
        );
    }

    #[test]
    fn serializes_monitor_run_dropped_events() {
        let run = MonitorRun {
            status: crate::monitor::preflight(None, None),
            simulated: false,
            events_seen: 4,
            events_emitted: 2,
            events_dropped: 17,
            events: Vec::new(),
            findings: Vec::new(),
        };

        let json = monitor_run_to_json(&run);

        assert!(json.contains("\"events_dropped\": 17"));
    }
}
