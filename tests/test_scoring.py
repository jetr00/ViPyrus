from vipyrus.orchestrator import calculate_threat_score, fn_cloud_state


def static_data(**overrides):
    data = {
        "entropy": 0.0,
        "capabilities": [],
        "anomalies": [],
        "yara_matches": [],
        "sections": [],
        "packed": False,
    }
    data.update(overrides)
    return data


def cloud_not_found():
    return {"state": "not_found", "found": False, "status": "No match"}


def test_cloud_hit_forces_malicious_and_floor():
    scoring = calculate_threat_score(
        static_data(),
        {
            "state": "hit",
            "found": True,
            "signature": "AgentTesla",
            "reporter": "tester",
            "file_type": "exe",
        },
    )

    assert scoring["verdict"] == "MALICIOUS"
    assert scoring["final_score"] >= 85
    assert any(
        item["title"] == "Known-malware verdict floor" for item in scoring["evidence"]
    )


def test_yara_severity_contributes_and_is_capped():
    matches = [
        {"rule": "rule_a", "severity": "critical", "mitre": ["T1055"]},
        {"rule": "rule_b", "severity": "high", "mitre": ["T1486"]},
        {"rule": "rule_c", "severity": "high", "mitre": []},
    ]

    scoring = calculate_threat_score(
        static_data(yara_matches=matches),
        cloud_not_found(),
    )

    assert scoring["source_scores"]["yara"] == 45
    assert scoring["final_score"] == 45
    assert scoring["verdict"] == "SUSPICIOUS"
    yara_evidence = next(
        item for item in scoring["evidence"] if item["source"] == "yara"
    )
    assert "rule_a" in yara_evidence["detail"]
    assert "T1055" in yara_evidence["mitre"]


def test_pe_evidence_below_threshold_is_clean():
    scoring = calculate_threat_score(
        static_data(
            capabilities=[
                {
                    "category": "Process Injection",
                    "severity": 9,
                    "mitre": ["T1055"],
                    "apis": ["VirtualAllocEx", "WriteProcessMemory"],
                },
                {
                    "category": "Ransomware / File Crypto",
                    "severity": 8,
                    "mitre": ["T1486"],
                    "apis": ["CryptEncrypt"],
                },
            ],
            anomalies=[
                {
                    "code": "writable_executable_section",
                    "description": "A section is writable and executable.",
                    "severity": 8,
                }
            ],
        ),
        cloud_not_found(),
    )

    assert scoring["source_scores"]["capabilities"] == 17
    assert scoring["source_scores"]["pe"] == 8
    assert scoring["final_score"] == 25
    assert scoring["verdict"] == "CLEAN"


def test_static_evidence_above_threshold_is_suspicious():
    scoring = calculate_threat_score(
        static_data(
            capabilities=[
                {
                    "category": "Process Injection",
                    "severity": 9,
                    "mitre": ["T1055"],
                    "apis": ["VirtualAllocEx"],
                }
            ],
            anomalies=[
                {
                    "code": "high_entropy_section",
                    "description": "A section has high entropy.",
                    "severity": 8,
                }
            ],
            yara_matches=[
                {
                    "rule": "vipyrus_process_injection_apis",
                    "severity": "high",
                    "mitre": ["T1055"],
                }
            ],
        ),
        cloud_not_found(),
    )

    assert scoring["final_score"] == 39
    assert scoring["verdict"] == "SUSPICIOUS"


def test_cloud_error_with_weak_static_evidence_is_unknown():
    scoring = calculate_threat_score(
        static_data(),
        {"state": "error", "found": False, "error": "MalwareBazaar request timed out"},
    )

    assert scoring["verdict"] == "UNKNOWN"
    assert scoring["cloud_state"] == "error"
    assert "timed out" in scoring["evidence"][0]["detail"]


def test_offline_mode_with_weak_static_evidence_is_unknown():
    scoring = calculate_threat_score(
        static_data(),
        {"state": "offline", "found": False, "status": "Offline mode"},
    )

    assert scoring["verdict"] == "UNKNOWN"
    assert scoring["cloud_state"] == "offline"


def test_cloud_state_falls_back_for_legacy_payloads():
    assert fn_cloud_state({"found": True}) == "hit"
    assert fn_cloud_state({"error": "boom"}) == "error"
    assert fn_cloud_state({}) == "not_found"


def test_capability_and_anomaly_scores_are_capped():
    capabilities = [
        {
            "category": f"Category {index}",
            "severity": 10,
            "mitre": [],
            "apis": ["Api"],
        }
        for index in range(10)
    ]
    anomalies = [
        {"code": f"code_{index}", "description": "Anomaly", "severity": 10}
        for index in range(10)
    ]

    scoring = calculate_threat_score(
        static_data(capabilities=capabilities, anomalies=anomalies),
        cloud_not_found(),
    )

    assert scoring["source_scores"]["capabilities"] == 25
    assert scoring["source_scores"]["pe"] == 25
    assert scoring["final_score"] == 50
