import asyncio
import pyrus
from threat_intel import check_malware_bazaar
from bm25_engine import ThreatBM25Matcher

bm25_matcher = ThreatBM25Matcher()

def calculate_threat_score(static_data: dict, cloud_data: dict) -> dict:
    # 1. Deterministic Score (0 - 100)
    det_score = 0

    # Cloud Intelligence Hit
    if cloud_data.get("found"):
        det_score += 70

    # High Entropy Check
    entropy = static_data.get("entropy", 0.0)
    if entropy > 7.2:
        det_score += 20
    elif entropy > 6.8:
        det_score += 10

    # Suspicious API Imports (Count length of array)
    imports = static_data.get("suspicious_imports", [])
    det_score += min(len(imports) * 10, 20)
    
    # Score Cap
    det_score = min(det_score, 100)

    # 2. BM25 Similarity Score (0 - 100)
    tokens = static_data.get("suspicious_imports", [])
    bm25_ratio = bm25_matcher.calculate_similarity_score(tokens)
    bm25_score = int(bm25_ratio * 100)

    # 3. Final Weight (60% Deterministic + 40% BM25)
    final_score = int((det_score * 0.60) + (bm25_score * 0.40))

    # Override: Direct cloud signature hit sets high confidence
    if cloud_data.get("found"):
        final_score = max(final_score, 85)

    if final_score >= 70:
        verdict = "MALICIOUS"
    elif final_score >= 35:
        verdict = "SUSPICIOUS / PACKED"
    else:
        verdict = "CLEAN"

    return {
        "final_score": final_score,
        "deterministic_score": det_score,
        "bm25_score": bm25_score,
        "verdict": verdict
    }

async def analyze_target(file_path: str) -> dict:
    print(f"[1/3] Running Rust Native Inspection on: {file_path}...")
    static_report = pyrus.inspect_file(file_path)

    print(f"[2/3] Querying Threat Intelligence APIs for SHA256: {static_report['sha256'][:16]}...")
    cloud_report = await check_malware_bazaar(static_report['sha256'])

    print("[3/3] Calculating Hybrid Heuristic & BM25 Scores...")
    scoring = calculate_threat_score(static_report, cloud_report)

    return {
        "static_analysis": static_report,
        "cloud_intelligence": cloud_report,
        "scoring": scoring
    }

if __name__ == "__main__":
    import sys
    target = sys.executable if len(sys.argv) < 2 else sys.argv[1]
    
    report = asyncio.run(analyze_target(target))
    s = report["scoring"]
    
    print("--- SENTINEL HYBRID ANALYSIS VERDICT ---")
    print(f"Target:               {target}")
    print(f"SHA-256:              {report['static_analysis']['sha256'][:24]}...")
    print(f"Entropy:              {report['static_analysis']['entropy']:.2f} / 8.0")
    print(f"Deterministic Score:  {s['deterministic_score']}/100")
    print(f"BM25 Matching Score:  {s['bm25_score']}/100")
    print(f"COMBINED THREAT:      {s['final_score']}% [{s['verdict']}]")