use std::io;

use pyo3::exceptions::PyIOError;
use pyo3::prelude::*;

#[derive(Debug)]
pub(crate) enum ScanError {
    Io(io::Error),
    Cancelled,
}

impl From<io::Error> for ScanError {
    fn from(e: io::Error) -> Self {
        ScanError::Io(e)
    }
}

impl From<ScanError> for PyErr {
    fn from(e: ScanError) -> Self {
        match e {
            ScanError::Io(e) => PyIOError::new_err(e.to_string()),
            ScanError::Cancelled => ScanCancelled::new_err("scan cancelled"),
        }
    }
}

pyo3::create_exception!(_native, ScanCancelled, pyo3::exceptions::PyException);
