mod error;
mod hash;
mod pe;
mod progress;
mod scan;

use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::path::Path;

use error::ScanCancelled;
use progress::ScanProgress;
use scan::scan_file;

#[pyfunction]
#[pyo3(signature = (file_path, progress=None))]
fn inspect_file<'py>(
    py: Python<'py>,
    file_path: &str,
    progress: Option<Bound<'py, ScanProgress>>,
) -> PyResult<Bound<'py, PyDict>> {
    let progress_handle = progress.as_ref().map(|item| (*item.borrow()).clone());
    let report = py.detach(|| scan_file(Path::new(file_path), progress_handle.as_ref()))?;

    let result = PyDict::new(py);
    result.set_item("sha256", report.sha256)?;
    result.set_item("entropy", report.entropy)?;
    result.set_item("file_size", report.file_size)?;
    result.set_item("is_pe", report.is_pe)?;
    result.set_item("is_64bit", report.is_64bit)?;
    result.set_item("suspicious_imports", report.suspicious_imports)?;
    result.set_item("warnings", report.warnings)?;
    result.set_item("pe_error", report.pe_error)?;

    Ok(result)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(inspect_file, m)?)?;
    m.add_class::<ScanProgress>()?;
    m.add("ScanCancelled", m.py().get_type::<ScanCancelled>())?;
    Ok(())
}
