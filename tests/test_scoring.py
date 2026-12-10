from vipyrus.bm25_engine import MALWARE_PROFILES
from vipyrus.orchestrator import calculate_threat_score


def test_cloud_hit_forces_malicious():
    scoring = calculate_threat_score(
        {"entropy": 0.0, "suspicious_imports": []},
        {"found": True, "signature": "AgentTesla"},
    )

    assert scoring["verdict"] == "MALICIOUS"
    assert scoring["final_score"] >= 85


def test_static_profile_can_reach_suspicious():
    scoring = calculate_threat_score(
        {"entropy": 7.3, "suspicious_imports": MALWARE_PROFILES[1]},
        {"found": False, "status": "No threat match in MalwareBazaar"},
    )

    assert 35 <= scoring["final_score"] < 70
    assert scoring["verdict"] == "SUSPICIOUS / PACKED"


def test_cloud_error_with_weak_static_evidence_is_unknown():
    scoring = calculate_threat_score(
        {"entropy": 0.0, "suspicious_imports": []},
        {"found": False, "error": "MalwareBazaar request timed out"},
    )

    assert scoring["verdict"] == "UNKNOWN"
    assert scoring["cloud_state"] == "error"


def test_weak_static_evidence_without_cloud_hit_is_clean():
    scoring = calculate_threat_score(
        {"entropy": 0.0, "suspicious_imports": []},
        {"found": False, "status": "No threat match in MalwareBazaar"},
    )

    assert scoring["verdict"] == "CLEAN"
    assert scoring["cloud_state"] == "not_found"
