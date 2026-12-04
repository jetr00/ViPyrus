use pyo3::prelude::*;
use pyo3::types::PyDict;
use sha2::{Sha256, Digest};
use goblin::pe::PE;
use std::fs;

/// Shannon Entropy
fn calculate_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }

    let mut byte_counts = [0u64; 256];
    for &byte in bytes {
        byte_counts[byte as usize] += 1;
    }

    let total_bytes = bytes.len() as f64;
    let mut entropy = 0.0;

    for &count in &byte_counts {
        if count > 0 {
            let p = count as f64 / total_bytes;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Inspection exposed to Python
#[pyfunction]
fn inspect_file<'py>(py: Python<'py>, file_path: &str) -> PyResult<Bound<'py, PyDict>> {
    // Read file bytes
    let bytes = fs::read(file_path).map_err(|e| pyo3::exceptions::PyIOError::new_err(e.to_string()))?;

    // SHA-256 Hashing
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256_hash = format!("{:x}", hasher.finalize());

    // Shannon Entropy
    let entropy = calculate_entropy(&bytes);

    // PE Header Parsing & Import Dissection via Goblin
    let mut is_pe = false;
    let mut is_64bit = false;
    let mut suspicious_imports: Vec<String> = Vec::new();

    let dangerous_apis = [
        "VirtualAlloc",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "VirtualProtect",
        "InternetOpenA",
        "NtUnmapViewOfSection",
        "CryptAcquireContextW",
        "CryptEncrypt",
        "FindFirstFileW",
        "FindNextFileW",
        "DeleteFileW",
        "HttpSendRequestA",
        "GetClipboardData",
        "RegOpenKeyExA",
        "InternetConnectA",
    ];

    if let Ok(pe) = PE::parse(&bytes) {
        is_pe = true;
        is_64bit = pe.is_64;

        for import in &pe.imports {
            let func_name = import.name.to_string();
            if dangerous_apis.iter().any(|&api| api == func_name) {
                suspicious_imports.push(func_name);
            }
        }
    }

    let dict = PyDict::new(py);
    dict.set_item("sha256", sha256_hash)?;
    dict.set_item("entropy", entropy)?;
    dict.set_item("file_size", bytes.len())?;
    dict.set_item("is_pe", is_pe)?;
    dict.set_item("is_64bit", is_64bit)?;
    dict.set_item("suspicious_imports", suspicious_imports)?;

    Ok(dict)
}

#[pymodule]
fn vipyrus(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(inspect_file, m)?)?;
    Ok(())
}
