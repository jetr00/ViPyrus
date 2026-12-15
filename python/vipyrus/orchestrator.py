import argparse
import asyncio
import sys

from ._native import ScanCancelled, ScanProgress, inspect_file
from .config import load_env
from .threat_intel import check_malware_bazaar

YARA_SEVERITY_POINTS = {
    "critical": 30,
    "high": 22,
    "medium": 12,
    "low": 5,
    "unknown": 8,
}
MAX_YARA_POINTS = 45
MAX_CAPABILITY_POINTS = 25
MAX_ANOMALY_POINTS = 25
MALICIOUS_THRESHOLD = 70
SUSPICIOUS_THRESHOLD = 35
CLOUD_HIT_FLOOR = 85


def _check_cancelled(progress: ScanProgress | None) -> None:
    if progress is not None and progress.cancelled:
        raise ScanCancelled("scan cancelled")


def fn_cloud_state(cloud_data: dict) -> str:
    state = cloud_data.get("state")
    if state in {"hit", "not_found", "error", "offline"}:
        return state
    if cloud_data.get("found"):
        return "hit"
    if cloud_data.get("error"):
        return "error"
    return "not_found"


def _evidence(source: str, title: str, detail: str, points: int, mitre=()) -> dict:
    return {
        "source": source,
        "title": title,
        "detail": detail,
        "points": points,
        "mitre": list(mitre),
    }


def _threat_intel_evidence(cloud_data: dict, cloud_state: str) -> dict:
    if cloud_state == "hit":
        signature = cloud_data.get("signature", "Known malware")
        reporter = cloud_data.get("reporter", "N/A")
        file_type = cloud_data.get("file_type", "N/A")
        return _evidence(
            "threat_intel",
            "MalwareBazaar hit",
            f"{signature} (reporter: {reporter}, type: {file_type})",
            70,
        )

    if cloud_state == "offline":
        return _evidence(
            "threat_intel",
            "Threat intelligence offline",
            cloud_data.get("status", "Offline mode: lookup skipped"),
            0,
        )

    if cloud_state == "error":
        return _evidence(
            "threat_intel",
            "Threat intelligence unavailable",
            cloud_data.get("error", "MalwareBazaar lookup failed"),
            0,
        )

    return _evidence(
        "threat_intel",
        "No MalwareBazaar match",
        cloud_data.get("status", "Hash was not found in MalwareBazaar"),
        0,
    )


def _yara_evidence(matches: list[dict]) -> tuple[int, dict | None]:
    if not matches:
        return 0, None

    total = 0
    mitre = []
    details = []
    for match in matches:
        severity = str(match.get("severity", "unknown")).lower()
        points = YARA_SEVERITY_POINTS.get(severity, YARA_SEVERITY_POINTS["unknown"])
        total += points
        details.append(f'{match.get("rule", "unknown rule")} ({severity})')
        for technique in match.get("mitre", []):
            if technique not in mitre:
                mitre.append(technique)

    score = min(total, MAX_YARA_POINTS)
    return score, _evidence(
        "yara",
        "YARA-X matches",
        "; ".join(details),
        score,
        mitre,
    )


def _capability_evidence(capabilities: list[dict]) -> tuple[int, dict | None]:
    if not capabilities:
        return 0, None

    total = 0
    mitre = []
    details = []
    for capability in capabilities:
        total += int(capability.get("severity", 0))
        category = capability.get("category", "Unknown capability")
        apis = ", ".join(capability.get("apis", [])) or "no API names"
        details.append(f"{category}: {apis}")
        for technique in capability.get("mitre", []):
            if technique not in mitre:
                mitre.append(technique)

    score = min(total, MAX_CAPABILITY_POINTS)
    return score, _evidence(
        "capabilities",
        "API capabilities",
        "; ".join(details),
        score,
        mitre,
    )


def _anomaly_evidence(anomalies: list[dict]) -> tuple[int, dict | None]:
    if not anomalies:
        return 0, None

    total = 0
    details = []
    for anomaly in anomalies:
        total += int(anomaly.get("severity", 0))
        details.append(anomaly.get("description", anomaly.get("code", "PE anomaly")))

    score = min(total, MAX_ANOMALY_POINTS)
    return score, _evidence(
        "pe",
        "PE anomalies",
        "; ".join(details),
        score,
    )


def calculate_threat_score(static_data: dict, cloud_data: dict) -> dict:
    cloud_state = fn_cloud_state(cloud_data)
    evidence = [_threat_intel_evidence(cloud_data, cloud_state)]

    yara_score, yara_item = _yara_evidence(static_data.get("yara_matches", []))
    if yara_item is not None:
        evidence.append(yara_item)

    capability_score, capability_item = _capability_evidence(
        static_data.get("capabilities", [])
    )
    if capability_item is not None:
        evidence.append(capability_item)

    anomaly_score, anomaly_item = _anomaly_evidence(
        static_data.get("anomalies", [])
    )
    if anomaly_item is not None:
        evidence.append(anomaly_item)

    final_score = min(
        sum(item["points"] for item in evidence),
        100,
    )

    if cloud_state == "hit" and final_score < CLOUD_HIT_FLOOR:
        floor_points = CLOUD_HIT_FLOOR - final_score
        evidence.append(
            _evidence(
                "threat_intel",
                "Known-malware verdict floor",
                "A MalwareBazaar hit forces at least 85.",
                floor_points,
            )
        )
        final_score = CLOUD_HIT_FLOOR

    if final_score >= MALICIOUS_THRESHOLD:
        verdict = "MALICIOUS"
        reason = f"Evidence score {final_score} is at or above {MALICIOUS_THRESHOLD}."
    elif final_score >= SUSPICIOUS_THRESHOLD:
        verdict = "SUSPICIOUS"
        reason = (
            f"Evidence score {final_score} is at or above {SUSPICIOUS_THRESHOLD}."
        )
    elif cloud_state in {"error", "offline"}:
        verdict = "UNKNOWN"
        reason = (
            "Static evidence is weak and threat intelligence was unavailable, "
            "so a clean verdict cannot be justified."
        )
    else:
        verdict = "CLEAN"
        reason = "No strong threat evidence was found."

    return {
        "final_score": final_score,
        "verdict": verdict,
        "verdict_reason": reason,
        "cloud_state": cloud_state,
        "evidence": evidence,
        "source_scores": {
            "threat_intel": 70 if cloud_state == "hit" else 0,
            "yara": yara_score,
            "capabilities": capability_score,
            "pe": anomaly_score,
        },
    }


async def analyze_target(
    file_path: str,
    progress: ScanProgress | None = None,
    rules_path: str | None = None,
) -> dict:
    load_env()
    _check_cancelled(progress)

    print(f"[1/3] Running Rust static inspection and YARA-X scan on: {file_path}...")
    static_report = inspect_file(file_path, progress, rules_path)
    _check_cancelled(progress)

    print(
        "[2/3] Querying threat intelligence for SHA256: "
        f"{static_report['sha256'][:16]}..."
    )
    cloud_report = await check_malware_bazaar(static_report["sha256"])
    _check_cancelled(progress)

    print("[3/3] Calculating explainable evidence score...")
    scoring = calculate_threat_score(static_report, cloud_report)

    return {
        "static_analysis": static_report,
        "cloud_intelligence": cloud_report,
        "scoring": scoring,
    }


def _format_cloud(cloud_data: dict) -> str:
    state = fn_cloud_state(cloud_data)
    if state == "hit":
        return f'{cloud_data.get("signature", "Known malware")} (hit)'
    if state == "offline":
        return cloud_data.get("status", "Offline mode: lookup skipped")
    if state == "error":
        return f'UNAVAILABLE - {cloud_data.get("error", "unknown error")}'
    return cloud_data.get("status", "No match")


def _format_sections(sections: list[dict]) -> list[str]:
    lines = []
    for section in sections:
        entropy = section.get("entropy")
        if entropy is None:
            value = "entropy unavailable"
        else:
            value = f"entropy {float(entropy):.2f}"
        flags = []
        for anomaly in section.get("anomalies", []):
            flags.append(anomaly.get("code", "anomaly"))
        suffix = f" [{', '.join(flags)}]" if flags else ""
        lines.append(f'{section.get("name", "?")}: {value}{suffix}')
    return lines


def _print_report(target: str, report: dict) -> None:
    static = report["static_analysis"]
    cloud = report["cloud_intelligence"]
    scoring = report["scoring"]

    print("VIPYRUS STATIC ANALYSIS VERDICT")
    print(f"Target:               {target}")
    print(f"SHA-256:              {static['sha256']}")
    print(f"Entropy:              {static['entropy']:.2f} / 8.0")
    print(f"PE file:              {'yes' if static.get('is_pe') else 'no'}")
    print(f"Packed/anomalous:     {'yes' if static.get('packed') else 'no'}")
    print(f"Threat intelligence:  {_format_cloud(cloud)}")

    sections = _format_sections(static.get("sections", []))
    if sections:
        print("Section entropy:")
        for line in sections:
            print(f"  {line}")

    capabilities = static.get("capabilities", [])
    if capabilities:
        print("API capabilities:")
        for capability in capabilities:
            mitre = ", ".join(capability.get("mitre", []))
            technique = f" [{mitre}]" if mitre else ""
            apis = ", ".join(capability.get("apis", []))
            print(f"  {capability.get('category', '?')}{technique}: {apis}")

    yara_matches = static.get("yara_matches", [])
    if yara_matches:
        print("YARA-X matches:")
        for match in yara_matches:
            print(
                f'  {match.get("rule", "?")} '
                f'({match.get("severity", "unknown")}): '
                f'{match.get("description", "")}'
            )

    print("Evidence:")
    for item in scoring["evidence"]:
        print(f'  +{item["points"]:>2}  {item["title"]}: {item["detail"]}')

    print(f"VERDICT:              {scoring['verdict']} ({scoring['final_score']}/100)")
    print(f"Reason:               {scoring['verdict_reason']}")

    warnings = static.get("warnings", [])
    if warnings:
        print("Warnings:")
        for warning in warnings:
            print(f"  - {warning}")


def main(argv: list[str] | None = None) -> int:
    load_env()
    parser = argparse.ArgumentParser(description="ViPyrus static malware analyzer")
    parser.add_argument(
        "target",
        nargs="?",
        default=sys.executable,
        help="file to inspect (default: the current Python interpreter)",
    )
    parser.add_argument(
        "--rules",
        metavar="PATH",
        help="optional YARA rule file or directory",
    )
    args = parser.parse_args(argv)

    try:
        report = asyncio.run(
            analyze_target(args.target, rules_path=args.rules)
        )
    except ScanCancelled:
        print("Analysis cancelled.", file=sys.stderr)
        raise SystemExit(130)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)

    _print_report(args.target, report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
