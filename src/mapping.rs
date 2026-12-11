pub const CIS_BENCHMARK: &str = "CIS Docker Benchmark v1.6.0";

pub const ESCAPE_TO_HOST: &str = "T1611";
pub const EXPLOIT_FOR_PRIVILEGE: &str = "T1068";
pub const KERNEL_MODULES: &str = "T1547.006";
pub const ABUSE_ELEVATION_CONTROL: &str = "T1548";
pub const PTRACE_INJECTION: &str = "T1055.008";
pub const INDICATOR_BLOCKING: &str = "T1562.006";

// MITRE ATT&CK technique and, where one applies, the CIS Docker Benchmark control behind a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    pub mitre: &'static str,
    pub cis: Option<&'static str>,
}

impl Mapping {
    pub const fn new(mitre: &'static str, cis: Option<&'static str>) -> Self {
        Self { mitre, cis }
    }

    pub fn cis_reference(&self) -> Option<String> {
        self.cis.map(|control| format!("{CIS_BENCHMARK} {control}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_cis_reference_with_benchmark_version() {
        assert_eq!(
            Mapping::new(ESCAPE_TO_HOST, Some("5.5")).cis_reference(),
            Some("CIS Docker Benchmark v1.6.0 5.5".to_string())
        );
        assert_eq!(
            Mapping::new(EXPLOIT_FOR_PRIVILEGE, None).cis_reference(),
            None
        );
    }
}
