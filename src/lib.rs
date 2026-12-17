mod capabilities;
mod error;
mod hash;
mod pe;
mod progress;
mod scan;
mod yara;

#[cfg(test)]
mod test_fixtures;

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use std::path::PathBuf;

use capabilities::CapabilitySummary;
use error::ScanCancelled;
use pe::{PeAnomaly, SectionInfo};
use progress::ScanProgress;
use scan::{ScanReport, scan_file};
use yara::YaraMatch;

fn capability_to_dict<'py>(
    py: Python<'py>,
    capability: &CapabilitySummary,
) -> PyResult<Bound<'py, PyDict>> {
    let item = PyDict::new(py);
    item.set_item("category", capability.category)?;
    item.set_item("description", capability.description)?;
    item.set_item("severity", capability.severity)?;
    item.set_item("mitre", &capability.mitre)?;
    item.set_item("apis", &capability.apis)?;
    Ok(item)
}

fn anomaly_to_dict<'py>(py: Python<'py>, anomaly: &PeAnomaly) -> PyResult<Bound<'py, PyDict>> {
    let item = PyDict::new(py);
    item.set_item("code", anomaly.code)?;
    item.set_item("description", &anomaly.description)?;
    item.set_item("severity", anomaly.severity)?;
    Ok(item)
}

fn section_to_dict<'py>(py: Python<'py>, section: &SectionInfo) -> PyResult<Bound<'py, PyDict>> {
    let item = PyDict::new(py);
    item.set_item("name", &section.name)?;
    item.set_item("virtual_address", section.virtual_address)?;
    item.set_item("virtual_size", section.virtual_size)?;
    item.set_item("raw_size", section.raw_size)?;
    item.set_item("characteristics", section.characteristics)?;
    item.set_item("entropy", section.entropy)?;

    let anomalies = PyList::empty(py);
    for anomaly in &section.anomalies {
        anomalies.append(anomaly_to_dict(py, anomaly)?)?;
    }
    item.set_item("anomalies", anomalies)?;
    Ok(item)
}

fn yara_match_to_dict<'py>(py: Python<'py>, matched: &YaraMatch) -> PyResult<Bound<'py, PyDict>> {
    let item = PyDict::new(py);
    item.set_item("rule", &matched.rule)?;
    item.set_item("namespace", &matched.namespace)?;
    item.set_item("tags", &matched.tags)?;
    item.set_item("description", &matched.description)?;
    item.set_item("severity", &matched.severity)?;
    item.set_item("mitre", &matched.mitre)?;
    Ok(item)
}

fn report_to_dict<'py>(py: Python<'py>, report: &ScanReport) -> PyResult<Bound<'py, PyDict>> {
    let result = PyDict::new(py);
    result.set_item("sha256", &report.sha256)?;
    result.set_item("entropy", report.entropy)?;
    result.set_item("file_size", report.file_size)?;
    result.set_item("is_pe", report.is_pe)?;
    result.set_item("is_64bit", report.is_64bit)?;
    result.set_item("machine", report.machine)?;
    result.set_item("subsystem", report.subsystem)?;
    result.set_item("timestamp", report.timestamp)?;
    result.set_item("entry_point", report.entry_point)?;
    result.set_item("image_base", report.image_base)?;
    result.set_item("suspicious_imports", &report.suspicious_imports)?;
    result.set_item("import_count", report.import_count)?;
    result.set_item("packed", report.packed)?;
    result.set_item("yara_rules", &report.yara_rules)?;
    result.set_item("yara_error", report.yara_error.as_deref())?;
    result.set_item("warnings", &report.warnings)?;
    result.set_item("pe_error", report.pe_error.as_deref())?;

    let capabilities = PyList::empty(py);
    for capability in &report.capabilities {
        capabilities.append(capability_to_dict(py, capability)?)?;
    }
    result.set_item("capabilities", capabilities)?;

    let sections = PyList::empty(py);
    for section in &report.sections {
        sections.append(section_to_dict(py, section)?)?;
    }
    result.set_item("sections", sections)?;

    let anomalies = PyList::empty(py);
    for anomaly in &report.anomalies {
        anomalies.append(anomaly_to_dict(py, anomaly)?)?;
    }
    result.set_item("anomalies", anomalies)?;

    let yara_matches = PyList::empty(py);
    for matched in &report.yara_matches {
        yara_matches.append(yara_match_to_dict(py, matched)?)?;
    }
    result.set_item("yara_matches", yara_matches)?;

    Ok(result)
}

#[pyfunction]
#[pyo3(signature = (file_path, progress=None, rules_path=None))]
fn inspect_file<'py>(
    py: Python<'py>,
    file_path: PathBuf,
    progress: Option<Bound<'py, ScanProgress>>,
    rules_path: Option<PathBuf>,
) -> PyResult<Bound<'py, PyDict>> {
    let progress_handle = progress.as_ref().map(|item| (*item.borrow()).clone());
    let report =
        py.detach(|| scan_file(&file_path, progress_handle.as_ref(), rules_path.as_deref()))?;

    report_to_dict(py, &report)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(inspect_file, m)?)?;
    m.add_class::<ScanProgress>()?;
    m.add("ScanCancelled", m.py().get_type::<ScanCancelled>())?;
    Ok(())
}
