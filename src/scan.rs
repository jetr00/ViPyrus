use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use crate::capabilities::CapabilitySummary;
use crate::error::ScanError;
use crate::hash::hash_and_entropy;
use crate::pe::{MAX_PE_BYTES, PeAnomaly, SectionInfo, parse_pe, read_pe_prefix};
use crate::progress::ScanProgress;
use crate::yara::{YaraMatch, scan_yara};

const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

pub(crate) struct ScanReport {
    pub(crate) sha256: String,
    pub(crate) entropy: f64,
    pub(crate) file_size: u64,
    pub(crate) is_pe: bool,
    pub(crate) is_64bit: bool,
    pub(crate) machine: u16,
    pub(crate) subsystem: u16,
    pub(crate) timestamp: u32,
    pub(crate) entry_point: u64,
    pub(crate) image_base: u64,
    pub(crate) suspicious_imports: Vec<String>,
    pub(crate) capabilities: Vec<CapabilitySummary>,
    pub(crate) import_count: usize,
    pub(crate) sections: Vec<SectionInfo>,
    pub(crate) anomalies: Vec<PeAnomaly>,
    pub(crate) packed: bool,
    pub(crate) yara_matches: Vec<YaraMatch>,
    pub(crate) yara_rules: Vec<String>,
    pub(crate) yara_error: Option<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) pe_error: Option<String>,
}

pub(crate) fn scan_file(
    path: &Path,
    progress: Option<&ScanProgress>,
    rules_path: Option<&Path>,
) -> Result<ScanReport, ScanError> {
    let (sha256, entropy, file_size) = hash_and_entropy(path, progress)?;
    let prefix = read_pe_prefix(path, file_size)?;

    let mut warnings = Vec::new();
    if file_size > MAX_PE_BYTES as u64 {
        warnings.push(format!(
            "PE prefix truncated to {} MiB",
            MAX_PE_BYTES / (1024 * 1024)
        ));
    }

    if let Some(progress) = progress {
        if progress.is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        progress.set_phase("pe");
    }

    let parsed = catch_unwind(AssertUnwindSafe(|| parse_pe(&prefix)));
    let mut is_pe = false;
    let mut is_64bit = false;
    let mut machine = 0;
    let mut subsystem = 0;
    let mut timestamp = 0;
    let mut entry_point = 0;
    let mut image_base = 0;
    let mut suspicious_imports = Vec::new();
    let mut capabilities = Vec::new();
    let mut import_count = 0;
    let mut sections = Vec::new();
    let mut anomalies = Vec::new();
    let mut packed = false;
    let mut pe_error = None;

    match parsed {
        Ok(Ok(info)) => {
            warnings.extend(info.warnings);
            is_pe = true;
            is_64bit = info.is_64;
            machine = info.machine;
            subsystem = info.subsystem;
            timestamp = info.timestamp;
            entry_point = info.entry_point;
            image_base = info.image_base;
            suspicious_imports = info.suspicious_imports;
            capabilities = info.capabilities;
            import_count = info.import_count;
            sections = info.sections;
            anomalies = info.anomalies;
            packed = info.packed;
        }
        Ok(Err(error)) => pe_error = Some(error),
        Err(_) => pe_error = Some("PE parser panicked".to_string()),
    }

    if is_pe && entropy > HIGH_ENTROPY_THRESHOLD {
        packed = true;
        anomalies.push(PeAnomaly::new(
            "high_file_entropy",
            format!(
                "Whole-file entropy {entropy:.2} is above the {HIGH_ENTROPY_THRESHOLD:.1} threshold."
            ),
            8,
        ));
    }

    if let Some(progress) = progress {
        if progress.is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        progress.set_phase("yara");
    }

    let yara = scan_yara(path, rules_path);
    warnings.extend(yara.warnings);
    if let Some(error) = &yara.error {
        warnings.push(format!("YARA scan failed: {error}"));
    }

    if let Some(progress) = progress {
        if progress.is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        progress.add_done(file_size);
        progress.finish();
    }

    Ok(ScanReport {
        sha256,
        entropy,
        file_size,
        is_pe,
        is_64bit,
        machine,
        subsystem,
        timestamp,
        entry_point,
        image_base,
        suspicious_imports,
        capabilities,
        import_count,
        sections,
        anomalies,
        packed,
        yara_matches: yara.matches,
        yara_rules: yara.rules,
        yara_error: yara.error,
        warnings,
        pe_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::minimal_pe;
    use std::io::Write;

    #[test]
    fn scans_synthetic_pe_with_capability_imports() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&minimal_pe(false)).unwrap();

        let report = scan_file(file.path(), None, None).unwrap();

        assert!(report.is_pe);
        assert!(!report.is_64bit);
        assert_eq!(report.sections.len(), 1);
        assert_eq!(report.import_count, 2);
        assert_eq!(report.capabilities.len(), 1);
        assert_eq!(report.capabilities[0].category, "Process Injection");
        assert_eq!(report.capabilities[0].severity, 9);
        assert!(!report.packed);
        assert!(report.pe_error.is_none());
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn scans_non_pe_file() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"not a pe").unwrap();

        let report = scan_file(file.path(), None, None).unwrap();

        assert_eq!(report.file_size, 8);
        assert!(!report.is_pe);
        assert!(!report.is_64bit);
        assert!(report.suspicious_imports.is_empty());
        assert!(report.capabilities.is_empty());
        assert!(report.sections.is_empty());
        assert!(!report.packed);
        assert!(report.pe_error.is_some());
        assert!(report.yara_error.is_none());
        assert!(!report.yara_rules.is_empty());
    }

    #[test]
    fn high_entropy_non_pe_is_not_marked_packed() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let bytes: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        file.write_all(&bytes).unwrap();

        let report = scan_file(file.path(), None, None).unwrap();

        assert!((report.entropy - 8.0).abs() < 1e-9);
        assert!(!report.packed);
    }
}
