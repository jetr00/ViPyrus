use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use crate::error::ScanError;
use crate::hash::hash_and_entropy;
use crate::pe::{MAX_PE_BYTES, parse_pe, read_pe_prefix};
use crate::progress::ScanProgress;

pub(crate) struct ScanReport {
    pub(crate) sha256: String,
    pub(crate) entropy: f64,
    pub(crate) file_size: u64,
    pub(crate) is_pe: bool,
    pub(crate) is_64bit: bool,
    pub(crate) suspicious_imports: Vec<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) pe_error: Option<String>,
}

pub(crate) fn scan_file(
    path: &Path,
    progress: Option<&ScanProgress>,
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

    let parsed = catch_unwind(AssertUnwindSafe(|| parse_pe(&prefix)));
    let (is_pe, is_64bit, suspicious_imports, pe_error) = match parsed {
        Ok(Ok(info)) => {
            warnings.extend(info.warnings);
            (true, info.is_64, info.suspicious_imports, None)
        }
        Ok(Err(error)) => (false, false, Vec::new(), Some(error)),
        Err(_) => (
            false,
            false,
            Vec::new(),
            Some("PE parser panicked".to_string()),
        ),
    };

    if let Some(progress) = progress {
        progress.finish();
    }

    Ok(ScanReport {
        sha256,
        entropy,
        file_size,
        is_pe,
        is_64bit,
        suspicious_imports,
        warnings,
        pe_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn scans_non_pe_file() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"not a pe").unwrap();

        let report = scan_file(file.path(), None).unwrap();

        assert_eq!(report.file_size, 8);
        assert!(!report.is_pe);
        assert!(!report.is_64bit);
        assert!(report.suspicious_imports.is_empty());
        assert!(report.pe_error.is_some());
    }
}
