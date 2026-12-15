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
        "machine": 0,
        "subsystem": 0,
        "timestamp": 0,
        "entry_point": 0,
        "image_base": 0,
        "suspicious_imports": [],
        "capabilities": [],
        "import_count": 0,
        "sections": [],
        "anomalies": [],
        "packed": False,
        "yara_matches": [],
        "yara_rules": ["vipyrus_starter"],
        "yara_error": None,
        "warnings": [],
        "pe_error": "not a PE",
    }


@pytest.mark.asyncio
async def test_progress_and_rules_path_are_forwarded(monkeypatch, tmp_path):
    seen = {}
    progress = ScanProgress()
    rules = tmp_path / "rules.yar"
    rules.write_text("rule x { condition: true }", encoding="utf-8")

    def fake_inspect(path, passed_progress=None, rules_path=None):
        seen["path"] = path
        seen["progress"] = passed_progress
        seen["rules_path"] = rules_path
        return static_report()

    async def fake_cloud(sha256):
        return {"state": "not_found", "found": False, "status": "No match"}

    monkeypatch.setattr(orchestrator, "inspect_file", fake_inspect)
    monkeypatch.setattr(orchestrator, "check_malware_bazaar", fake_cloud)

    report = await orchestrator.analyze_target(
        "C:\\sample.bin",
        progress,
        str(rules),
    )

    assert seen["progress"] is progress
    assert seen["path"] == "C:\\sample.bin"
    assert seen["rules_path"] == str(rules)
    assert report["static_analysis"]["sha256"] == "a" * 64
    assert report["scoring"]["verdict"] == "CLEAN"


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

    def fake_inspect(path, passed_progress=None, rules_path=None):
        passed_progress.cancel()
        return static_report()

    async def fail_cloud(sha256):
        raise AssertionError("MalwareBazaar should not be called")

    monkeypatch.setattr(orchestrator, "inspect_file", fake_inspect)
    monkeypatch.setattr(orchestrator, "check_malware_bazaar", fail_cloud)

    with pytest.raises(ScanCancelled):
        await orchestrator.analyze_target("C:\\sample.bin", progress)
