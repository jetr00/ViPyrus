import httpx
import asyncio

MALWARE_BAZAAR_URL = "https://mb-api.abuse.ch/api/v1"

async def check_malware_bazaar(sha256_hash: str) -> dict:
    """
    Asynchronously queries MalwareBazaar for a given SHA-256 hash.
    Returns intelligence details or a clean/not-found status.
    """
    payload = {
        'query': 'get_info',
        'hash': sha256_hash
    }

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(MALWARE_BAZAAR_URL, data=payload)
            data = response.json()

            if data.get("query_status") == "ok":
                first_result = data.get("data", [])[0]
                return {
                    "found": True,
                    "signature": first_result.get("signature", "Uknown Malware"),
                    "reporter": first_result.get("reporter", "N/A"),
                    "file_type": first_result.get("file_type", "N/A")
                }
            else:
                return {"found": False, "status": "No threat match in MalwareBazaar"}
    except Exception as e:
        return {"found": False, "error": f"API request failed: {str(e)}"}