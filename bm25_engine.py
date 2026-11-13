from rank_bm25 import BM25Okapi

# Known malicious behavior profiles (Tokenized)
MALWARE_PROFILES = [
    # Profile 0: Memory Injector / Process Hollowing
    ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "VirtualProtect", "NtUnmapViewOfSection"],
    # Profile 1: Ransomware / File Crypto
    ["CryptAcquireContextW", "CryptEncrypt", "FindFirstFileW", "FindNextFileW", "DeleteFileW"],
    # Profile 2: Stealer / HTTP Exfiltrator
    ["InternetOpenA", "HttpSendRequestA", "GetClipboardData", "RegOpenKeyExA", "InternetConnectA"]
]

class ThreatBM25Matcher:
    def __init__(self):
        self.bm25 = BM25Okapi(MALWARE_PROFILES)

    def calculate_similarity_score(self, extracted_tokens: list[str]) -> float:
        if not extracted_tokens:
            return 0.0

        # Query index with targets binary extracted imports
        scores = self.bm25.get_scores(extracted_tokens)
        max_scores = max(scores) if len(scores) > 0 else 0.0

        # Normalize score
        normalized = min(max_scores / 5.0, 1.0)
        return round(normalized, 2)