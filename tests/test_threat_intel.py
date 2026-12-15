import httpx
import pytest

from vipyrus import threat_intel


class FakeResponse:
    def __init__(self, data, status_code=200, headers=None, invalid_json=False):
        self._data = data
        self.status_code = status_code
        self.headers = headers or {}
        self._invalid_json = invalid_json

    def json(self):
        if self._invalid_json:
            raise ValueError("not JSON")
        return self._data


class FakeClient:
    response_data = {"query_status": "hash_not_found"}
    response_queue = []
    status_code = 200
    calls = 0
    last_post = None
    fail_timeouts = 0

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def post(self, url, data=None, headers=None):
        FakeClient.calls += 1
        FakeClient.last_post = {"url": url, "data": data, "headers": headers}

        if FakeClient.fail_timeouts > 0:
            FakeClient.fail_timeouts -= 1
            raise httpx.TimeoutException("timed out")

        if FakeClient.response_queue:
            return FakeClient.response_queue.pop(0)

        return FakeResponse(FakeClient.response_data, FakeClient.status_code)

    @classmethod
    def reset(cls):
        cls.response_data = {"query_status": "hash_not_found"}
        cls.response_queue = []
        cls.status_code = 200
        cls.calls = 0
        cls.last_post = None
        cls.fail_timeouts = 0


@pytest.fixture
def fake_client(monkeypatch):
    monkeypatch.setenv("ABUSE_CH_API_KEY", "test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(threat_intel, "_retry_delay", lambda *_: 0.0)
    FakeClient.reset()
    return FakeClient


@pytest.mark.asyncio
async def test_missing_key_returns_configuration_error(monkeypatch):
    monkeypatch.delenv("ABUSE_CH_API_KEY", raising=False)

    result = await threat_intel.check_malware_bazaar("0" * 64)

    assert result["found"] is False
    assert result["state"] == "error"
    assert "not set" in result["error"]


@pytest.mark.asyncio
async def test_api_key_can_be_loaded_from_dotenv(
    monkeypatch, tmp_path, fake_client
):
    monkeypatch.delenv("ABUSE_CH_API_KEY", raising=False)
    env_file = tmp_path / "dotenv.env"
    env_file.write_text("ABUSE_CH_API_KEY=dotenv-key\n", encoding="utf-8")
    monkeypatch.setenv("VIPYRUS_ENV_FILE", str(env_file))
    fake_client.response_data = {"query_status": "hash_not_found"}

    result = await threat_intel.check_malware_bazaar("4" * 64)

    assert result["state"] == "not_found"
    assert fake_client.last_post["headers"]["Auth-Key"] == "dotenv-key"


@pytest.mark.asyncio
async def test_cloud_hit_returns_signature_and_sends_auth_header(fake_client):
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
    assert result["state"] == "hit"
    assert result["signature"] == "AgentTesla"
    assert fake_client.last_post["headers"]["Auth-Key"] == "test-key"


@pytest.mark.asyncio
async def test_hash_not_found_is_not_an_error(fake_client):
    fake_client.response_data = {"query_status": "hash_not_found"}

    result = await threat_intel.check_malware_bazaar("b" * 64)

    assert result["found"] is False
    assert result["state"] == "not_found"
    assert result["status"] == "No threat match in MalwareBazaar"
    assert "error" not in result


@pytest.mark.asyncio
async def test_rejected_key_is_an_error(fake_client):
    fake_client.response_data = {"query_status": "no_api_key"}

    result = await threat_intel.check_malware_bazaar("c" * 64)

    assert result["found"] is False
    assert result["state"] == "error"
    assert "rejected" in result["error"]


@pytest.mark.asyncio
async def test_offline_mode_skips_network(monkeypatch, fake_client):
    monkeypatch.setenv("VIPYRUS_OFFLINE", "1")

    result = await threat_intel.check_malware_bazaar("d" * 64)

    assert result["state"] == "offline"
    assert result["found"] is False
    assert fake_client.calls == 0


@pytest.mark.asyncio
async def test_timeout_retries_then_reports_error(fake_client):
    fake_client.fail_timeouts = 3

    result = await threat_intel.check_malware_bazaar("e" * 64)

    assert result["state"] == "error"
    assert "after 3 attempts" in result["error"]
    assert fake_client.calls == 3


@pytest.mark.asyncio
async def test_rate_limit_retries_and_succeeds(fake_client):
    fake_client.response_queue = [
        FakeResponse({}, status_code=429, headers={"Retry-After": "0"}),
        FakeResponse({"query_status": "hash_not_found"}),
    ]

    result = await threat_intel.check_malware_bazaar("f" * 64)

    assert result["state"] == "not_found"
    assert fake_client.calls == 2


@pytest.mark.asyncio
async def test_rate_limit_after_retries_is_an_error(fake_client):
    fake_client.response_queue = [
        FakeResponse({}, status_code=429),
        FakeResponse({}, status_code=429),
        FakeResponse({}, status_code=429),
    ]

    result = await threat_intel.check_malware_bazaar("1" * 64)

    assert result["state"] == "error"
    assert "rate limit" in result["error"]
    assert fake_client.calls == 3


@pytest.mark.asyncio
async def test_ok_status_with_malformed_data_is_not_a_hit(fake_client):
    fake_client.response_data = {"query_status": "ok", "data": {"unexpected": True}}

    result = await threat_intel.check_malware_bazaar("5" * 64)

    assert result["state"] == "not_found"
    assert result["found"] is False


@pytest.mark.asyncio
async def test_invalid_json_is_an_error(fake_client):
    fake_client.response_queue = [FakeResponse(None, invalid_json=True)]

    result = await threat_intel.check_malware_bazaar("2" * 64)

    assert result["state"] == "error"
    assert "invalid JSON" in result["error"]


@pytest.mark.asyncio
async def test_unexpected_json_shape_is_an_error(fake_client):
    fake_client.response_data = ["not", "a", "dict"]

    result = await threat_intel.check_malware_bazaar("3" * 64)

    assert result["state"] == "error"
    assert "unexpected response format" in result["error"]
