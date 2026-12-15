import os

from vipyrus import config


def test_data_dir_uses_localappdata(monkeypatch, tmp_path):
    monkeypatch.delenv("VIPYRUS_DATA_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    assert config.data_dir() == tmp_path / "ViPyrus"


def test_data_dir_uses_override(monkeypatch, tmp_path):
    monkeypatch.setenv("VIPYRUS_DATA_DIR", str(tmp_path))

    assert config.data_dir() == tmp_path


def test_load_env_precedence(monkeypatch, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    work = tmp_path / "work"
    work.mkdir()

    monkeypatch.delenv("VIPYRUS_ENV_FILE", raising=False)
    monkeypatch.setenv("VIPYRUS_DATA_DIR", str(data))
    monkeypatch.chdir(work)

    for name in ("FROM_OS", "FROM_APPDATA", "FROM_CWD"):
        monkeypatch.delenv(name, raising=False)

    monkeypatch.setenv("FROM_OS", "from-os")
    (data / ".env").write_text(
        "FROM_OS=from-appdata\nFROM_APPDATA=from-appdata\n",
        encoding="utf-8",
    )
    (work / ".env").write_text(
        "FROM_APPDATA=from-cwd\nFROM_CWD=from-cwd\n",
        encoding="utf-8",
    )

    loaded = config.load_env()

    assert data / ".env" in loaded
    assert work / ".env" in loaded
    assert os.environ["FROM_OS"] == "from-os"
    assert os.environ["FROM_APPDATA"] == "from-appdata"
    assert os.environ["FROM_CWD"] == "from-cwd"


def test_explicit_env_file_is_used(monkeypatch, tmp_path):
    explicit = tmp_path / "custom.env"
    explicit.write_text("ONLY_HERE=custom\n", encoding="utf-8")

    monkeypatch.setenv("VIPYRUS_ENV_FILE", str(explicit))
    monkeypatch.delenv("ONLY_HERE", raising=False)

    loaded = config.load_env()

    assert loaded == [explicit]
    assert os.environ["ONLY_HERE"] == "custom"