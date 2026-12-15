import asyncio
import os

import httpx

from .config import load_env

MALWARE_BAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
API_KEY_ENV = "ABUSE_CH_API_KEY"
OFFLINE_ENV = "VIPYRUS_OFFLINE"
MAX_ATTEMPTS = 3
RETRY_STATUSES = {429, 500, 502, 503, 504}
MAX_RETRY_DELAY = 5.0


def _offline_enabled() -> bool:
    value = os.environ.get(OFFLINE_ENV, "").strip().lower()
    return value in {"1", "true", "yes", "on"}


def _retry_delay(response: httpx.Response | None, attempt: int) -> float:
    if response is not None:
        retry_after = getattr(response, "headers", {}).get("Retry-After")
        if retry_after:
            try:
                return min(max(float(retry_after), 0.0), MAX_RETRY_DELAY)
            except (TypeError, ValueError):
                pass
    return min(0.5 * (2**attempt), MAX_RETRY_DELAY)


def _not_found() -> dict:
    return {
        "state": "not_found",
        "found": False,
        "status": "No threat match in MalwareBazaar",
    }


def _error(message: str) -> dict:
    return {"state": "error", "found": False, "error": message}


async def check_malware_bazaar(sha256_hash: str) -> dict:
    load_env()

    if _offline_enabled():
        return {
            "state": "offline",
            "found": False,
            "offline": True,
            "status": "Offline mode: threat intelligence was skipped",
        }

    api_key = os.environ.get(API_KEY_ENV, "").strip()
    if not api_key:
        return _error(
            f"{API_KEY_ENV} is not set. Get a free key at "
            "https://auth.abuse.ch/ and set it in .env or the environment."
        )

    payload = {"query": "get_info", "hash": sha256_hash}
    headers = {"Auth-Key": api_key}
    last_error = "MalwareBazaar request failed"

    for attempt in range(MAX_ATTEMPTS):
        response = None
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(10.0, connect=5.0),
                follow_redirects=True,
            ) as client:
                response = await client.post(
                    MALWARE_BAZAAR_URL,
                    data=payload,
                    headers=headers,
                )
        except httpx.TimeoutException:
            last_error = "MalwareBazaar request timed out"
        except httpx.HTTPError as exc:
            last_error = f"MalwareBazaar request failed: {exc}"
        else:
            if response.status_code in RETRY_STATUSES and attempt + 1 < MAX_ATTEMPTS:
                await asyncio.sleep(_retry_delay(response, attempt))
                continue
            return _parse_response(response)

        if attempt + 1 < MAX_ATTEMPTS:
            await asyncio.sleep(_retry_delay(response, attempt))

    return _error(f"{last_error} after {MAX_ATTEMPTS} attempts")


def _parse_response(response: httpx.Response) -> dict:
    if response.status_code in {401, 403}:
        return _error(
            f"MalwareBazaar rejected the API key (HTTP {response.status_code})"
        )
    if response.status_code == 429:
        return _error("MalwareBazaar rate limit exceeded; try again later")
    if response.status_code >= 400:
        return _error(f"MalwareBazaar returned HTTP {response.status_code}")

    try:
        data = response.json()
    except ValueError:
        return _error(
            f"MalwareBazaar returned HTTP {response.status_code} "
            "with an invalid JSON response"
        )

    if not isinstance(data, dict):
        return _error("MalwareBazaar returned an unexpected response format")

    api_error = data.get("error")
    if api_error:
        return _error(f"MalwareBazaar: {api_error}")

    query_status = data.get("query_status")

    if query_status == "ok":
        results = data.get("data")
        if not isinstance(results, list) or not results:
            return _not_found()

        first_result = results[0]
        if not isinstance(first_result, dict):
            return _not_found()

        return {
            "state": "hit",
            "found": True,
            "signature": str(first_result.get("signature") or "Unknown Malware"),
            "reporter": str(first_result.get("reporter") or "N/A"),
            "file_type": str(first_result.get("file_type") or "N/A"),
        }

    if query_status == "hash_not_found":
        return _not_found()

    if query_status in {"no_api_key", "user_blacklisted"}:
        return _error(f"MalwareBazaar rejected the API key ({query_status})")

    return _error(
        "MalwareBazaar returned unexpected status: "
        f"{query_status or 'unknown'}"
    )
