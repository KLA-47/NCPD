"""ทดสอบการโหลดค่าตั้งค่าและการจัดการ path รวมถึงโหมด dev/prod"""

from pathlib import Path
import pytest

from config import BASE_DIR, DEV_INSECURE_SECRET_KEY, load_config, resolve_db_path, resolve_key_path


def test_resolve_db_and_key_path(tmp_path: Path) -> None:
    assert resolve_db_path("data/custom.db", base_dir=BASE_DIR) == (
        BASE_DIR / "data" / "custom.db"
    ).resolve()
    abs_db = tmp_path / "ndcs_test.db"
    assert resolve_db_path(str(abs_db), base_dir=BASE_DIR) == abs_db

    assert resolve_key_path("data/custom.key", base_dir=BASE_DIR) == (
        BASE_DIR / "data" / "custom.key"
    ).resolve()
    abs_key = tmp_path / "custom.key"
    assert resolve_key_path(str(abs_key), base_dir=BASE_DIR) == abs_key


def test_load_config_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db_file = tmp_path / "sub" / "test.db"
    key_file = tmp_path / "sub" / "test.key"
    monkeypatch.setenv("NDCS_ENV", "production")
    monkeypatch.setenv("NDCS_HOST", "0.0.0.0")
    monkeypatch.setenv("NDCS_PORT", "8443")
    monkeypatch.setenv("NDCS_DB_PATH", str(db_file))
    monkeypatch.setenv("NDCS_KEY_PATH", str(key_file))
    monkeypatch.setenv("NDCS_SECRET_KEY", "super-secret-test-key")
    monkeypatch.setenv("NDCS_SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("NDCS_SSH_TIMEOUT", "20")

    cfg = load_config(env_file=tmp_path / "nonexistent.env")

    assert cfg.env == "production"
    assert cfg.host == "0.0.0.0"
    assert cfg.port == 8443
    assert cfg.db_path == db_file
    assert cfg.key_path == key_file
    assert db_file.parent.exists()
    assert cfg.secret_key == "super-secret-test-key"
    assert cfg.session_cookie_secure is False
    assert cfg.session_cookie_httponly is True
    assert cfg.session_cookie_samesite == "Lax"
    assert cfg.ssh_timeout == 20


def test_load_config_dev_vs_prod_defaults(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("NDCS_SESSION_COOKIE_SECURE", raising=False)
    monkeypatch.delenv("NDCS_SECRET_KEY", raising=False)

    # Development mode allows default secret key and disables Secure cookie for HTTP localhost
    monkeypatch.setenv("NDCS_ENV", "development")
    monkeypatch.setenv("NDCS_DB_PATH", str(tmp_path / "dev.db"))
    monkeypatch.setenv("NDCS_KEY_PATH", str(tmp_path / "dev.key"))
    dev_cfg = load_config(env_file=tmp_path / "nonexistent.env")
    assert dev_cfg.env == "development"
    assert dev_cfg.session_cookie_secure is False
    assert dev_cfg.secret_key == DEV_INSECURE_SECRET_KEY

    # Production mode requires explicit secret key and enables Secure cookie by default
    monkeypatch.setenv("NDCS_ENV", "production")
    with pytest.raises(ValueError, match="NDCS_SECRET_KEY"):
        load_config(env_file=tmp_path / "nonexistent.env")

    monkeypatch.setenv("NDCS_SECRET_KEY", "prod-strong-secret")
    prod_cfg = load_config(env_file=tmp_path / "nonexistent.env")
    assert prod_cfg.env == "production"
    assert prod_cfg.session_cookie_secure is True


def test_load_config_invalid_port_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("NDCS_ENV", "development")
    monkeypatch.setenv("NDCS_PORT", "not_a_number")
    with pytest.raises(ValueError):
        load_config(env_file=tmp_path / "nonexistent.env")
