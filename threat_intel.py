import os
import httpx

MALWARE_BAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
API_KEY_ENV = "ABUSE_CH_API_KEY"

async def check_malware_bazaar(sha256_hash: str) -> dict:
    api_key = os.environ.get(API_KEY_ENV, "").strip()
    if not api_key:
        return {
            "found": False,
            "error": (
                f"{API_KEY_ENV} is not set. Get a free key at "
                "https://auth.abuse.ch/ and set the environment variable."
            ),
        }

    payload = {"query": "get_info", "hash": sha256_hash}

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            response = await client.post(
                MALWARE_BAZAAR_URL,
                data=payload,
                headers={"Auth-Key": api_key},
            )
    except httpx.TimeoutException:
        return {"found": False, "error": "MalwareBazaar request timed out"}
    except httpx.HTTPError as exc:
        return {"found": False, "error": f"MalwareBazaar request failed: {exc}"}

    try:
        data = response.json()
    except ValueError:
        return {
            "found": False,
            "error": (
                f"MalwareBazaar returned HTTP {response.status_code} "
                "with an invalid JSON response"
            ),
        }

    if not isinstance(data, dict):
        return {
            "found": False,
            "error": "MalwareBazaar returned an unexpected response format",
        }

    api_error = data.get("error")
    if api_error:
        return {"found": False, "error": f"MalwareBazaar: {api_error}"}

    if response.status_code >= 400:
        return {
            "found": False,
            "error": f"MalwareBazaar returned HTTP {response.status_code}",
        }

    query_status = data.get("query_status")

    if query_status == "ok":
        results = data.get("data") or []
        if not results:
            return {
                "found": False,
                "status": "No threat match in MalwareBazaar",
            }

        first_result = results[0]
        return {
            "found": True,
            "signature": first_result.get("signature") or "Unknown Malware",
            "reporter": first_result.get("reporter") or "N/A",
            "file_type": first_result.get("file_type") or "N/A",
        }

    if query_status == "hash_not_found":
        return {"found": False, "status": "No threat match in MalwareBazaar"}

    if query_status in {"no_api_key", "user_blacklisted"}:
        return {
            "found": False,
            "error": f"MalwareBazaar rejected the API key ({query_status})",
        }

    return {
        "found": False,
        "error": (
            "MalwareBazaar returned unexpected status: "
            f"{query_status or 'unknown'}"
        ),
    }