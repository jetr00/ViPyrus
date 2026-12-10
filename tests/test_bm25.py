from vipyrus.bm25_engine import MALWARE_PROFILES, ThreatBM25Matcher


def test_empty_tokens_score_zero():
    matcher = ThreatBM25Matcher()
    assert matcher.calculate_similarity_score([]) == 0.0


def test_perfect_profile_is_normalized_below_one():
    matcher = ThreatBM25Matcher()

    for profile in MALWARE_PROFILES:
        score = matcher.calculate_similarity_score(profile)
        assert 0.0 < score < 1.0
