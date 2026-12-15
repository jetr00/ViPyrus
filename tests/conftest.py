import pytest


@pytest.fixture(autouse=True)
def isolated_environment(tmp_path, monkeypatch):
    """Keep tests away from the developer's real .env and API key."""
    empty_env = tmp_path / "empty.env"
    empty_env.write_text("", encoding="utf-8")
    monkeypatch.setenv("VIPYRUS_ENV_FILE", str(empty_env))
    monkeypatch.setenv("VIPYRUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("ABUSE_CH_API_KEY", raising=False)
    monkeypatch.delenv("VIPYRUS_OFFLINE", raising=False)
