use std::env;
use std::fs;
use std::path::Path;

use crate::cve::{parse_kernel_version, KernelVersion};
use crate::mapping::{Mapping, ESCAPE_TO_HOST, EXPLOIT_FOR_PRIVILEGE, INDICATOR_BLOCKING};
use crate::risk::{RiskAssessment, RiskFinding, RiskLevel};

const KERNEL_EXPOSURE: Mapping = Mapping::new(EXPLOIT_FOR_PRIVILEGE, Some("1.2.1"));
const HOST_CONFINEMENT: Mapping = Mapping::new(ESCAPE_TO_HOST, Some("1.2.1"));
const RUNTIME_VERSION: Mapping = Mapping::new(ESCAPE_TO_HOST, Some("1.2.2"));

#[derive(Debug, Clone)]
pub struct HostAudit {
    pub operating_system: String,
    pub linux_supported: bool,
    pub kernel_version: Option<String>,
    pub loaded_modules: Vec<String>,
    pub algif_aead_loaded: bool,
    pub af_alg_available: bool,
    pub seccomp_available: bool,
    pub apparmor_enabled: bool,
    pub selinux_enabled: bool,
    pub user_namespaces_enabled: Option<bool>,
    pub unprivileged_userns_allowed: Option<bool>,
    pub unprivileged_bpf_disabled: Option<u8>,
    pub io_uring_disabled: Option<u8>,
    pub runc_version: Option<String>,
    pub runtimes: Vec<String>,
    pub risk: RiskLevel,
    pub reasons: Vec<String>,
    pub findings: Vec<RiskFinding>,
}

pub fn run_host_audit() -> HostAudit {
    let operating_system = env::consts::OS.to_string();
    let linux_supported = operating_system == "linux";
    let kernel_version =
        read_trimmed("/proc/sys/kernel/osrelease").or_else(|| command_output("uname", &["-r"]));

    if !linux_supported {
        return HostAudit {
            operating_system: operating_system.clone(),
            linux_supported,
            kernel_version,
            loaded_modules: Vec::new(),
            algif_aead_loaded: false,
            af_alg_available: false,
            seccomp_available: false,
            apparmor_enabled: false,
            selinux_enabled: false,
            user_namespaces_enabled: None,
            unprivileged_userns_allowed: None,
            unprivileged_bpf_disabled: None,
            io_uring_disabled: None,
            runc_version: None,
            runtimes: detect_runtimes(),
            risk: RiskLevel::Medium,
            reasons: vec![format!(
                "Cornela host audit is designed for Linux; current OS is {operating_system}"
            )],
            findings: Vec::new(),
        };
    }

    let loaded_modules = read_loaded_modules();
    let algif_aead_loaded = loaded_modules.iter().any(|module| module == "algif_aead");
    let af_alg_available = Path::new("/proc/crypto").exists();
    let seccomp_available =
        Path::new("/proc/sys/kernel/seccomp").exists() || read_status_seccomp().is_some();
    let apparmor_enabled = apparmor_active();
    let selinux_enabled = selinux_enforcing();
    let user_namespaces_enabled = read_trimmed("/proc/sys/user/max_user_namespaces")
        .and_then(|value| value.parse::<u64>().ok())
        .map(|value| value > 0);
    let unprivileged_userns_allowed = unprivileged_userns_allowed(
        read_sysctl_u8("/proc/sys/kernel/unprivileged_userns_clone"),
        read_sysctl_u8("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        user_namespaces_enabled,
    );
    let unprivileged_bpf_disabled = read_sysctl_u8("/proc/sys/kernel/unprivileged_bpf_disabled");
    let io_uring_disabled = read_sysctl_u8("/proc/sys/kernel/io_uring_disabled");
    let runc_version =
        command_output("runc", &["--version"]).and_then(|output| runc_version_token(&output));
    let runtimes = detect_runtimes();

    let mut assessment = RiskAssessment::new();

    if algif_aead_loaded {
        assessment.add(
            RiskLevel::Medium,
            "algif_aead kernel module is loaded",
            KERNEL_EXPOSURE,
        );
    }

    if af_alg_available {
        assessment.add(
            RiskLevel::Medium,
            "kernel crypto API is exposed through /proc/crypto",
            KERNEL_EXPOSURE,
        );
    }

    if !seccomp_available {
        assessment.add(
            RiskLevel::Medium,
            "seccomp support was not detected",
            HOST_CONFINEMENT,
        );
    }

    if !apparmor_enabled && !selinux_enabled {
        assessment.add(
            RiskLevel::Medium,
            "neither AppArmor nor SELinux appears active",
            HOST_CONFINEMENT,
        );
    }

    assess_kernel_attack_surface(
        &mut assessment,
        unprivileged_userns_allowed,
        unprivileged_bpf_disabled,
        io_uring_disabled,
    );
    assess_dirty_pipe(&mut assessment, kernel_version.as_deref());
    assess_runc(&mut assessment, runc_version.as_deref());

    if matches!(user_namespaces_enabled, Some(false)) {
        assessment.add_info("user namespaces appear disabled");
    }

    if runtimes.is_empty() {
        assessment.add_info("no common container runtime binary was found in PATH");
    }

    HostAudit {
        operating_system,
        linux_supported,
        kernel_version,
        loaded_modules,
        algif_aead_loaded,
        af_alg_available,
        seccomp_available,
        apparmor_enabled,
        selinux_enabled,
        user_namespaces_enabled,
        unprivileged_userns_allowed,
        unprivileged_bpf_disabled,
        io_uring_disabled,
        runc_version,
        runtimes,
        risk: assessment.level,
        reasons: assessment.reasons(),
        findings: assessment.findings,
    }
}

// The Debian knob decides when present; otherwise any non-zero user.max_user_namespaces allows it.
fn unprivileged_userns_allowed(
    userns_clone: Option<u8>,
    apparmor_restrict: Option<u8>,
    user_namespaces_enabled: Option<bool>,
) -> Option<bool> {
    if apparmor_restrict == Some(1) {
        return Some(false);
    }
    match userns_clone {
        Some(value) => Some(value != 0),
        None => user_namespaces_enabled,
    }
}

fn assess_kernel_attack_surface(
    assessment: &mut RiskAssessment,
    unprivileged_userns_allowed: Option<bool>,
    unprivileged_bpf_disabled: Option<u8>,
    io_uring_disabled: Option<u8>,
) {
    if unprivileged_userns_allowed == Some(true) {
        assessment.add(
            RiskLevel::Medium,
            "unprivileged processes can create user namespaces, which exposes namespaced kernel code to local exploits",
            KERNEL_EXPOSURE,
        );
    }

    if unprivileged_bpf_disabled == Some(0) {
        assessment.add(
            RiskLevel::Medium,
            "unprivileged eBPF is enabled (kernel.unprivileged_bpf_disabled=0)",
            KERNEL_EXPOSURE,
        );
    }

    match io_uring_disabled {
        Some(0) => assessment.add(
            RiskLevel::Medium,
            "io_uring is enabled for every process (kernel.io_uring_disabled=0); operations submitted through a ring bypass syscall tracepoints",
            Mapping::new(INDICATOR_BLOCKING, Some("1.2.1")),
        ),
        Some(1) => assessment.add_info("io_uring is limited to kernel.io_uring_group members"),
        Some(2) => assessment.add_info("io_uring is disabled"),
        _ => {}
    }
}

fn assess_dirty_pipe(assessment: &mut RiskAssessment, kernel_version: Option<&str>) {
    let Some(version) = kernel_version.and_then(parse_kernel_version) else {
        return;
    };
    if dirty_pipe_affected(version) {
        assessment.add(
            RiskLevel::High,
            "kernel version is in the upstream affected range for CVE-2022-0847 (Dirty Pipe); distro backports must be checked",
            KERNEL_EXPOSURE,
        );
    }
}

// Introduced in 5.8; fixed upstream in 5.16.11, 5.15.25 and 5.10.102.
fn dirty_pipe_affected(version: KernelVersion) -> bool {
    match (version.major, version.minor) {
        (5, 10) => version.patch < 102,
        (5, 15) => version.patch < 25,
        (5, 16) => version.patch < 11,
        (5, minor) => (8..16).contains(&minor),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuncVersion {
    major: u16,
    minor: u16,
    patch: u16,
    release_candidate: Option<u16>,
}

fn assess_runc(assessment: &mut RiskAssessment, runc_version: Option<&str>) {
    let Some(text) = runc_version else {
        return;
    };
    let Some(version) = parse_runc_version(text) else {
        assessment.add_info(format!("runc version {text} could not be parsed"));
        return;
    };
    if leaky_vessels_affected(version) {
        assessment.add(
            RiskLevel::High,
            format!("runc {text} is older than 1.1.12, the upstream fix for CVE-2024-21626 (Leaky Vessels); distro backports must be checked"),
            RUNTIME_VERSION,
        );
    }
    if runc_procfs_redirect_affected(version) {
        assessment.add(
            RiskLevel::High,
            format!("runc {text} predates the upstream fixes for CVE-2025-31133, CVE-2025-52565 and CVE-2025-52881 (1.2.8, 1.3.3, 1.4.0-rc.3); distro backports must be checked"),
            RUNTIME_VERSION,
        );
    }
}

fn runc_version_token(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(|line| line.strip_prefix("runc version "))
        .and_then(|rest| rest.split_whitespace().next())
        .map(str::to_string)
}

fn parse_runc_version(text: &str) -> Option<RuncVersion> {
    let (core, suffix) = text.split_once('-').unwrap_or((text, ""));
    let mut parts = core.split('.');
    let release_candidate = suffix
        .strip_prefix("rc")
        .map(|rc| rc.trim_start_matches('.'))
        .and_then(|rc| rc.parse().ok());

    Some(RuncVersion {
        major: parts.next()?.parse().ok()?,
        minor: parts.next()?.parse().ok()?,
        patch: parts.next().unwrap_or("0").parse().ok()?,
        release_candidate,
    })
}

fn leaky_vessels_affected(version: RuncVersion) -> bool {
    (version.major, version.minor, version.patch) < (1, 1, 12)
}

fn runc_procfs_redirect_affected(version: RuncVersion) -> bool {
    match (version.major, version.minor, version.patch) {
        (1, 3, patch) => patch < 3,
        (1, 4, 0) => version.release_candidate.is_some_and(|rc| rc < 3),
        core => core < (1, 2, 8),
    }
}

// AppArmor: the module-enabled flag alone is not enough — a kernel with
// AppArmor compiled in but no profiles loaded will still report enabled. Walk
// /sys/kernel/security/apparmor/profiles and require at least one entry in
// "enforce" mode to call AppArmor active. Falls back to the legacy
// module-enabled check if the profiles file is unreadable (e.g. monitor
// running without CAP_MAC_ADMIN).
fn apparmor_active() -> bool {
    if let Ok(profiles) = fs::read_to_string("/sys/kernel/security/apparmor/profiles") {
        return profiles.lines().any(|line| line.contains("(enforce)"));
    }
    read_trimmed("/sys/module/apparmor/parameters/enabled")
        .map(|value| matches!(value.as_str(), "Y" | "y" | "1"))
        .unwrap_or(false)
}

// SELinux: file existence proves the LSM is mounted, not that it's
// enforcing. Permissive mode (`enforce` contains "0") still creates the file
// but does not block anything. Treat only "1" as actively enforcing.
fn selinux_enforcing() -> bool {
    read_trimmed("/sys/fs/selinux/enforce")
        .map(|value| value == "1")
        .unwrap_or(false)
}

fn read_loaded_modules() -> Vec<String> {
    let Ok(modules) = fs::read_to_string("/proc/modules") else {
        return Vec::new();
    };

    modules
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

fn read_status_seccomp() -> Option<u8> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("Seccomp:")
            .and_then(|value| value.trim().parse::<u8>().ok())
    })
}

fn detect_runtimes() -> Vec<String> {
    ["docker", "containerd", "crictl", "podman", "kubectl"]
        .iter()
        .filter(|runtime| binary_in_path(runtime))
        .map(|runtime| (*runtime).to_string())
        .collect()
}

fn binary_in_path(binary: &str) -> bool {
    let Some(paths) = env::var_os("PATH") else {
        return false;
    };

    env::split_paths(&paths).any(|path| path.join(binary).is_file())
}

fn read_sysctl_u8(path: &str) -> Option<u8> {
    read_trimmed(path).and_then(|value| value.parse().ok())
}

fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_string())
}

fn command_output(command: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(command)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!value.is_empty()).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_module_names_from_proc_modules_format() {
        let modules = "algif_aead 16384 0 - Live 0xffffffffc0000000\nbridge 409600 0 - Live 0xffffffffc0010000\n";
        let parsed: Vec<String> = modules
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .map(str::to_string)
            .collect();

        assert!(parsed.iter().any(|module| module == "algif_aead"));
        assert!(parsed.iter().any(|module| module == "bridge"));
    }

    fn version(major: u16, minor: u16, patch: u16) -> KernelVersion {
        KernelVersion {
            major,
            minor,
            patch,
            release_candidate: false,
        }
    }

    #[test]
    fn dirty_pipe_range_follows_upstream_fixes() {
        for affected in [
            (5, 8, 0),
            (5, 10, 101),
            (5, 13, 9),
            (5, 15, 24),
            (5, 16, 10),
        ] {
            assert!(
                dirty_pipe_affected(version(affected.0, affected.1, affected.2)),
                "{affected:?} should be affected"
            );
        }
        for fixed in [
            (5, 7, 19),
            (5, 10, 102),
            (5, 15, 25),
            (5, 16, 11),
            (5, 17, 0),
            (6, 1, 0),
            (4, 19, 300),
        ] {
            assert!(
                !dirty_pipe_affected(version(fixed.0, fixed.1, fixed.2)),
                "{fixed:?} should not be affected"
            );
        }
    }

    #[test]
    fn dirty_pipe_kernel_is_a_mapped_high_finding() {
        let mut assessment = RiskAssessment::new();

        assess_dirty_pipe(&mut assessment, Some("5.15.0-25-generic"));

        assert_eq!(assessment.level, RiskLevel::High);
        assert!(assessment.findings[0].message.contains("CVE-2022-0847"));
        assert_eq!(assessment.findings[0].mapping, Some(KERNEL_EXPOSURE));
    }

    #[test]
    fn parses_runc_version_output() {
        let output = "runc version 1.1.11\ncommit: v1.1.11-0-g4bccb38\nspec: 1.0.2-dev\n";

        assert_eq!(runc_version_token(output), Some("1.1.11".to_string()));
        assert_eq!(
            parse_runc_version("1.4.0-rc.2"),
            Some(RuncVersion {
                major: 1,
                minor: 4,
                patch: 0,
                release_candidate: Some(2),
            })
        );
        assert_eq!(
            parse_runc_version("1.1.12-0ubuntu3").map(|v| v.release_candidate),
            Some(None)
        );
        assert_eq!(parse_runc_version("unknown"), None);
    }

    #[test]
    fn leaky_vessels_affects_runc_before_1_1_12() {
        assert!(leaky_vessels_affected(
            parse_runc_version("1.1.11").unwrap()
        ));
        assert!(leaky_vessels_affected(
            parse_runc_version("1.0.0-rc93").unwrap()
        ));
        assert!(!leaky_vessels_affected(
            parse_runc_version("1.1.12").unwrap()
        ));
        assert!(!leaky_vessels_affected(
            parse_runc_version("1.2.0").unwrap()
        ));
    }

    #[test]
    fn runc_2025_fixes_cover_each_release_line() {
        for affected in [
            "1.1.15",
            "1.2.7",
            "1.3.0",
            "1.3.2",
            "1.4.0-rc.1",
            "1.4.0-rc.2",
        ] {
            assert!(
                runc_procfs_redirect_affected(parse_runc_version(affected).unwrap()),
                "{affected} should be affected"
            );
        }
        for fixed in ["1.2.8", "1.2.9", "1.3.3", "1.4.0-rc.3", "1.4.0", "1.5.1"] {
            assert!(
                !runc_procfs_redirect_affected(parse_runc_version(fixed).unwrap()),
                "{fixed} should be fixed"
            );
        }
    }

    #[test]
    fn old_runc_raises_both_runtime_cves() {
        let mut assessment = RiskAssessment::new();

        assess_runc(&mut assessment, Some("1.1.5"));

        assert_eq!(assessment.level, RiskLevel::High);
        assert_eq!(assessment.findings.len(), 2);
        assert!(assessment.findings[0].message.contains("CVE-2024-21626"));
        assert!(assessment.findings[1].message.contains("CVE-2025-31133"));
        assert!(assessment
            .findings
            .iter()
            .all(|finding| finding.mapping == Some(RUNTIME_VERSION)));
    }

    #[test]
    fn kernel_attack_surface_flags_open_sysctls() {
        let mut open = RiskAssessment::new();
        let mut closed = RiskAssessment::new();

        assess_kernel_attack_surface(&mut open, Some(true), Some(0), Some(0));
        assess_kernel_attack_surface(&mut closed, Some(false), Some(2), Some(2));

        assert_eq!(open.findings.len(), 3);
        assert_eq!(open.level, RiskLevel::Medium);
        assert!(open.findings[2].message.contains("io_uring"));
        assert_eq!(
            open.findings[2].mapping.map(|m| m.mitre),
            Some(INDICATOR_BLOCKING)
        );
        assert_eq!(closed.level, RiskLevel::Low);
        assert!(closed
            .findings
            .iter()
            .all(|finding| finding.mapping.is_none()));
    }

    #[test]
    fn userns_restriction_overrides_the_clone_knob() {
        assert_eq!(
            unprivileged_userns_allowed(Some(1), Some(1), Some(true)),
            Some(false)
        );
        assert_eq!(
            unprivileged_userns_allowed(Some(0), None, Some(true)),
            Some(false)
        );
        assert_eq!(
            unprivileged_userns_allowed(Some(1), Some(0), Some(true)),
            Some(true)
        );
        assert_eq!(
            unprivileged_userns_allowed(None, None, Some(true)),
            Some(true)
        );
        assert_eq!(unprivileged_userns_allowed(None, None, None), None);
    }

    #[test]
    fn risk_level_order_supports_escalation() {
        assert!(RiskLevel::High > RiskLevel::Medium);
        assert_eq!(RiskLevel::Low.max(RiskLevel::Medium), RiskLevel::Medium);
    }
}
