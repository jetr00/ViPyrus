import pytest

from vipyrus import ScanCancelled, ScanProgress
from vipyrus import orchestrator


def static_report():
    return {
        "sha256": "a" * 64,
        "entropy": 0.0,
        "file_size": 4,
        "is_pe": False,
        "is_64bit": False,
        "suspicious_imports": [],
        "warnings": [],
        "pe_error": "not a PE",
    }


@pytest.mark.asyncio
async def test_progress_is_forwarded(monkeypatch):
    seen = {}
    progress = ScanProgress()

    def fake_inspect(path, passed_progress=None):
        seen["path"] = path
        seen["progress"] = passed_progress
        return static_report()

    async def fake_cloud(sha256):
        return {"found": False, "status": "No threat match in MalwareBazaar"}

    monkeypatch.setattr(orchestrator, "inspect_file", fake_inspect)
    monkeypatch.setattr(orchestrator, "check_malware_bazaar", fake_cloud)

    report = await orchestrator.analyze_target("C:\\sample.bin", progress)

    assert seen["progress"] is progress
    assert seen["path"] == "C:\\sample.bin"
    assert report["static_analysis"]["sha256"] == "a" * 64


@pytest.mark.asyncio
async def test_pre_cancelled_scan_does_not_call_native(monkeypatch):
    progress = ScanProgress()
    progress.cancel()

    def fail(*args, **kwargs):
        raise AssertionError("inspect_file should not be called")

    monkeypatch.setattr(orchestrator, "inspect_file", fail)

    with pytest.raises(ScanCancelled):
        await orchestrator.analyze_target("C:\\sample.bin", progress)


@pytest.mark.asyncio
async def test_cancel_after_static_skips_cloud(monkeypatch):
    progress = ScanProgress()

    def fake_inspect(path, passed_progress=None):
        passed_progress.cancel()
        return static_report()

    async def fail_cloud(sha256):
        raise AssertionError("MalwareBazaar should not be called")

    monkeypatch.setattr(orchestrator, "inspect_file", fake_inspect)
    monkeypatch.setattr(orchestrator, "check_malware_bazaar", fail_cloud)

    with pytest.raises(ScanCancelled):
        await orchestrator.analyze_target("C:\\sample.bin", progress)
