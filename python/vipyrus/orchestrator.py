import asyncio
import sys

from ._native import ScanCancelled, ScanProgress, inspect_file
from .bm25_engine import ThreatBM25Matcher
from .threat_intel import check_malware_bazaar

bm25_matcher = ThreatBM25Matcher()


def _check_cancelled(progress: ScanProgress | None) -> None:
    if progress is not None and progress.cancelled:
        raise ScanCancelled("scan cancelled")


def fn_cloud_state(cloud_data: dict) -> str:
    if cloud_data.get("found"):
        return "hit"
    if cloud_data.get("error"):
        return "error"
    return "not_found"


def calculate_threat_score(static_data: dict, cloud_data: dict) -> dict:
    det_score = 0
    cloud_state = fn_cloud_state(cloud_data)

    if cloud_data.get("found"):
        det_score += 70

    entropy = static_data.get("entropy", 0.0)
    if entropy > 7.2:
        det_score += 20
    elif entropy > 6.8:
        det_score += 10

    imports = static_data.get("suspicious_imports", [])
    det_score += min(len(imports) * 10, 20)

    det_score = min(det_score, 100)

    tokens = static_data.get("suspicious_imports", [])
    bm25_ratio = bm25_matcher.calculate_similarity_score(tokens)
    bm25_score = int(bm25_ratio * 100)

    final_score = int((det_score * 0.60) + (bm25_score * 0.40))

    if cloud_data.get("found"):
        final_score = max(final_score, 85)

    if final_score >= 70:
        verdict = "MALICIOUS"
    elif final_score >= 35:
        verdict = "SUSPICIOUS / PACKED"
    elif cloud_state == "error":
        verdict = "UNKNOWN"
    else:
        verdict = "CLEAN"

    return {
        "final_score": final_score,
        "deterministic_score": det_score,
        "bm25_score": bm25_score,
        "verdict": verdict,
        "cloud_state": cloud_state,
    }


async def analyze_target(
    file_path: str,
    progress: ScanProgress | None = None,
) -> dict:
    _check_cancelled(progress)

    print(f"[1/3] Running Rust Native Inspection on: {file_path}...")
    static_report = inspect_file(file_path, progress)
    _check_cancelled(progress)

    print(
        "[2/3] Querying Threat Intelligence APIs for SHA256: "
        f"{static_report['sha256'][:16]}..."
    )
    cloud_report = await check_malware_bazaar(static_report["sha256"])
    _check_cancelled(progress)

    print("[3/3] Calculating Hybrid Heuristic & BM25 Scores...")
    scoring = calculate_threat_score(static_report, cloud_report)

    return {
        "static_analysis": static_report,
        "cloud_intelligence": cloud_report,
        "scoring": scoring
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    target = sys.executable if not args else args[0]

    try:
        report = asyncio.run(analyze_target(target))
    except ScanCancelled:
        print("Analysis cancelled.", file=sys.stderr)
        raise SystemExit(130)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)

    s = report["scoring"]

    cloud = report["cloud_intelligence"]
    if cloud.get("found"):
        cloud_summary = f'{cloud.get("signature", "Known malware")} (hit)'
    elif cloud.get("error"):
        cloud_summary = f'ERROR - {cloud["error"]}'
    else:
        cloud_summary = cloud.get("status", "No match")

    print("VIPYRUS HYBRID ANALYSIS VERDICT")
    print(f"Target:               {target}")
    print(f"SHA-256:              {report['static_analysis']['sha256'][:24]}...")
    print(f"Entropy:              {report['static_analysis']['entropy']:.2f} / 8.0")
    print(f"Deterministic Score:  {s['deterministic_score']}/100")
    print(f"BM25 Matching Score:  {s['bm25_score']}/100")
    print(f"Cloud Intelligence:   {cloud_summary}")
    print(f"COMBINED THREAT:      {s['final_score']}% [{s['verdict']}]")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
