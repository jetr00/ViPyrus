import struct
import sys

import pytest

from vipyrus import ScanCancelled, ScanProgress, inspect_file


def test_non_pe_report_and_progress(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"not a pe")

    progress = ScanProgress()
    report = inspect_file(str(sample), progress)

    assert report["sha256"] == "92c80097b13732024091ec3485c429327725539b2c230ebbf348712ef809e842"
    assert report["file_size"] == 8
    assert report["is_pe"] is False
    assert report["is_64bit"] is False
    assert report["suspicious_imports"] == []
    assert report["pe_error"]
    assert progress.percent == 100.0
    assert ScanCancelled is not None


@pytest.mark.skipif(sys.platform != "win32", reason="PE test uses the Windows interpreter")
def test_current_interpreter_is_a_pe():
    report = inspect_file(sys.executable)

    assert report["is_pe"] is True
    assert report["is_64bit"] == (struct.calcsize("P") == 8)
    assert report["pe_error"] is None
