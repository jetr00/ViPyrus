import pytest

from vipyrus import threat_intel


class FakeResponse:
    status_code = 200

    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


class FakeClient:
    response_data = {"query_status": "hash_not_found"}
    last_post = None

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def post(self, url, data=None, headers=None):
        FakeClient.last_post = {"url": url, "data": data, "headers": headers}
        return FakeResponse(FakeClient.response_data)


@pytest.fixture
def fake_client(monkeypatch):
    monkeypatch.setenv("ABUSE_CH_API_KEY", "test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", FakeClient)
    FakeClient.last_post = None
    return FakeClient


@pytest.mark.asyncio
async def test_missing_key_returns_configuration_error(monkeypatch):
    monkeypatch.delenv("ABUSE_CH_API_KEY", raising=False)

    result = await threat_intel.check_malware_bazaar("0" * 64)

    assert result["found"] is False
    assert "not set" in result["error"]


@pytest.mark.asyncio
async def test_cloud_hit_returns_signature(fake_client):
    fake_client.response_data = {
        "query_status": "ok",
        "data": [
            {
                "signature": "AgentTesla",
                "reporter": "tester",
                "file_type": "exe",
            }
        ],
    }

    result = await threat_intel.check_malware_bazaar("a" * 64)

    assert result["found"] is True
    assert result["signature"] == "AgentTesla"
    assert fake_client.last_post["headers"]["Auth-Key"] == "test-key"


@pytest.mark.asyncio
async def test_hash_not_found_is_not_an_error(fake_client):
    fake_client.response_data = {"query_status": "hash_not_found"}

    result = await threat_intel.check_malware_bazaar("b" * 64)

    assert result["found"] is False
    assert result["status"] == "No threat match in MalwareBazaar"
    assert "error" not in result


@pytest.mark.asyncio
async def test_rejected_key_is_an_error(fake_client):
    fake_client.response_data = {"query_status": "no_api_key"}

    result = await threat_intel.check_malware_bazaar("c" * 64)

    assert result["found"] is False
    assert "rejected" in result["error"]
