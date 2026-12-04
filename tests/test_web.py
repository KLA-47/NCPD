"""ทดสอบ Flask Backend (auth, rate limit, CSRF, multi-tab, live log polling, timer, per-device lock)"""

from pathlib import Path
import threading
import time
from unittest.mock import MagicMock

from cryptography.fernet import Fernet
import pytest

from config import BASE_DIR, AppConfig
from core.netmiko_wrapper import ExecutionResult
from web.app import create_app
from web.session_manager import SSHSessionManager


def _make_test_config(
    tmp_path: Path,
    login_max_attempts: int = 5,
    login_lockout_seconds: int = 300,
) -> AppConfig:
    return AppConfig(
        base_dir=tmp_path,
        env="development",
        host="127.0.0.1",
        port=5000,
        debug=False,
        db_path=tmp_path / "test.db",
        key_path=tmp_path / "test.key",
        secret_key="test-secret-key-for-flask-sessions",
        fernet_key=Fernet.generate_key().decode("utf-8"),
        session_cookie_secure=False,
        session_cookie_httponly=True,
        session_cookie_samesite="Lax",
        session_lifetime_minutes=60,
        ssh_timeout=15,
        ssh_idle_timeout_minutes=30,
        login_max_attempts=login_max_attempts,
        login_lockout_seconds=login_lockout_seconds,
        ssh_strict_host_key=False,
    )


def _get_csrf(client) -> str:
    res = client.get("/api/auth/status")
    assert res.status_code == 200
    return res.get_json()["csrf_token"]


def _poll_until_done(client, job_id: str) -> tuple[list[dict], dict]:
    since = 0
    collected: list[dict] = []
    for _ in range(50):
        res = client.get(f"/api/log?job={job_id}&since={since}")
        assert res.status_code == 200
        payload = res.get_json()
        collected.extend(payload["lines"])
        since = payload["next_since"]
        if payload["done"]:
            return collected, payload
        time.sleep(0.02)
    raise AssertionError("Job did not finish in time")


class TestAuthSecurityAndRateLimit:
    def test_security_headers_and_unauth_blocked(self, tmp_path: Path) -> None:
        app = create_app(cfg=_make_test_config(tmp_path))
        client = app.test_client()

        res = client.get("/api/health")
        assert res.status_code == 200
        assert res.headers["X-Content-Type-Options"] == "nosniff"
        assert res.headers["X-Frame-Options"] == "DENY"
        assert res.headers["Cache-Control"] == "no-store"

        for endpoint in ("/api/actions", "/api/status", "/api/history", "/api/log?job=abc"):
            assert client.get(endpoint).status_code == 401

    def test_csrf_required_on_mutations(self, tmp_path: Path) -> None:
        app = create_app(cfg=_make_test_config(tmp_path))
        client = app.test_client()

        res = client.post(
            "/api/auth/register",
            json={
                "name": "Admin",
                "username": "admin1",
                "password": "Password123",
                "confirm_password": "Password123",
            },
        )
        assert res.status_code == 403

    def test_register_policy_first_and_authenticated_only(self, tmp_path: Path) -> None:
        app = create_app(cfg=_make_test_config(tmp_path))
        client = app.test_client()
        csrf = _get_csrf(client)

        # First admin allowed
        reg = client.post(
            "/api/auth/register",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Admin One",
                "username": "admin1",
                "password": "Password123",
                "confirm_password": "Password123",
            },
        )
        assert reg.status_code == 201
        csrf = reg.get_json()["csrf_token"]

        # Authenticated admin CAN create a second admin and stays logged in as admin1
        reg_second = client.post(
            "/api/auth/register",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Admin Two",
                "username": "admin2",
                "password": "Password123",
                "confirm_password": "Password123",
            },
        )
        assert reg_second.status_code == 201
        status = client.get("/api/auth/status").get_json()
        assert status["admin"]["username"] == "admin1"

        # Logout
        out = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
        assert out.status_code == 200
        csrf = out.get_json()["csrf_token"]

        # Unauthenticated registration must be rejected with 403
        reg_unauth = client.post(
            "/api/auth/register",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Hacker",
                "username": "hacker",
                "password": "Password123",
                "confirm_password": "Password123",
            },
        )
        assert reg_unauth.status_code == 403

    def test_login_brute_force_lockout(self, tmp_path: Path) -> None:
        app = create_app(
            cfg=_make_test_config(tmp_path, login_max_attempts=3, login_lockout_seconds=60)
        )
        client = app.test_client()
        csrf = _get_csrf(client)

        reg = client.post(
            "/api/auth/register",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Admin One",
                "username": "admin1",
                "password": "Password123",
                "confirm_password": "Password123",
            },
        )
        csrf = reg.get_json()["csrf_token"]
        out = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
        csrf = out.get_json()["csrf_token"]

        # 2 wrong attempts -> 401, 3rd wrong attempt -> 429 lockout
        for _ in range(2):
            res = client.post(
                "/api/auth/login",
                headers={"X-CSRF-Token": csrf},
                json={"username": "admin1", "password": "WrongPassword"},
            )
            assert res.status_code == 401

        locked = client.post(
            "/api/auth/login",
            headers={"X-CSRF-Token": csrf},
            json={"username": "admin1", "password": "WrongPassword"},
        )
        assert locked.status_code == 429
        assert "Retry-After" in locked.headers

        # Even valid password is blocked while locked out
        blocked_valid = client.post(
            "/api/auth/login",
            headers={"X-CSRF-Token": csrf},
            json={"username": "admin1", "password": "Password123"},
        )
        assert blocked_valid.status_code == 429


class TestMultiTabLiveLogAndHistory:
    def test_full_workflow_with_live_log_polling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_conn = MagicMock()
        fake_conn.check_enable_mode.return_value = True
        fake_conn.find_prompt.return_value = "CORE-SW1#"
        fake_conn.is_alive.return_value = True
        fake_conn.send_command.return_value = "Cisco IOS 15.2"
        fake_conn.send_config_set.return_value = "CORE-SW1(config)#vlan 10\nCORE-SW1(config-vlan)#name IT"
        monkeypatch.setattr("core.netmiko_wrapper.ConnectHandler", MagicMock(return_value=fake_conn))

        app = create_app(cfg=_make_test_config(tmp_path))
        client = app.test_client()
        csrf = _get_csrf(client)

        reg = client.post(
            "/api/auth/register",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Admin",
                "username": "admin1",
                "password": "Password123",
                "confirm_password": "Password123",
            },
        )
        csrf = reg.get_json()["csrf_token"]

        # Execute before connect -> 409
        pre_exec = client.post(
            "/api/execute",
            headers={"X-CSRF-Token": csrf, "X-Tab-Id": "tab-1"},
            json={"action": "Show Command", "values": {"command": "show version"}},
        )
        assert pre_exec.status_code == 409

        # Connect on tab-1
        conn_res = client.post(
            "/api/connect",
            headers={"X-CSRF-Token": csrf, "X-Tab-Id": "tab-1"},
            json={
                "host": "192.168.1.1",
                "port": 22,
                "username": "netops",
                "password": "SuperSecretSSHPassword",
                "device_type": "Cisco IOS",
            },
        )
        assert conn_res.status_code == 200
        assert "SuperSecretSSHPassword" not in str(conn_res.get_json())

        # Execute Show -> returns 202 + job_id, then poll /api/log
        show_res = client.post(
            "/api/execute",
            headers={"X-CSRF-Token": csrf, "X-Tab-Id": "tab-1"},
            json={"action": "Show Command", "values": {"command": "show version"}},
        )
        assert show_res.status_code == 202
        show_job = show_res.get_json()["job_id"]
        lines, final_payload = _poll_until_done(client, show_job)
        assert final_payload["status"] == "Success"
        assert any("Cisco IOS 15.2" in line["text"] for line in lines)

        # Execute Config -> returns 202 + job_id, then poll /api/log incrementally
        cfg_res = client.post(
            "/api/execute",
            headers={"X-CSRF-Token": csrf, "X-Tab-Id": "tab-1"},
            json={"action": "Create VLAN", "values": {"vlan_id": "10", "vlan_name": "IT"}},
        )
        assert cfg_res.status_code == 202
        cfg_job = cfg_res.get_json()["job_id"]
        cfg_lines, cfg_final = _poll_until_done(client, cfg_job)
        assert cfg_final["status"] == "Success"
        assert any("vlan 10" in line["text"] for line in cfg_lines)

        # Injection attempt -> 400 immediately
        fake_conn.send_config_set.reset_mock()
        inj_res = client.post(
            "/api/execute",
            headers={"X-CSRF-Token": csrf, "X-Tab-Id": "tab-1"},
            json={"action": "Set Hostname", "values": {"hostname": "SW1\nreload"}},
        )
        assert inj_res.status_code == 400
        fake_conn.send_config_set.assert_not_called()

        # History has both executed jobs
        logs = client.get("/api/history").get_json()["logs"]
        assert len(logs) == 2

        # Disconnect tab-1
        disc_res = client.post(
            "/api/disconnect",
            headers={"X-CSRF-Token": csrf, "X-Tab-Id": "tab-1"},
        )
        assert disc_res.status_code == 200
        assert disc_res.get_json()["connected"] is False

    def test_multi_tab_sessions_isolated_for_same_admin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        conn_a = MagicMock()
        conn_a.check_enable_mode.return_value = True
        conn_a.find_prompt.return_value = "SW-A#"
        conn_a.is_alive.return_value = True

        conn_b = MagicMock()
        conn_b.check_enable_mode.return_value = True
        conn_b.find_prompt.return_value = "SW-B#"
        conn_b.is_alive.return_value = True

        monkeypatch.setattr(
            "core.netmiko_wrapper.ConnectHandler",
            MagicMock(side_effect=[conn_a, conn_b]),
        )

        app = create_app(cfg=_make_test_config(tmp_path))
        client = app.test_client()
        csrf = _get_csrf(client)
        reg = client.post(
            "/api/auth/register",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "Admin",
                "username": "admin1",
                "password": "Password123",
                "confirm_password": "Password123",
            },
        )
        csrf = reg.get_json()["csrf_token"]

        # Same admin connects Tab A to 192.168.1.1 and Tab B to 192.168.1.2
        res_a = client.post(
            "/api/connect",
            headers={"X-CSRF-Token": csrf, "X-Tab-Id": "tab-a"},
            json={
                "host": "192.168.1.1",
                "port": 22,
                "username": "u",
                "password": "p",
                "device_type": "Cisco IOS",
            },
        )
        res_b = client.post(
            "/api/connect",
            headers={"X-CSRF-Token": csrf, "X-Tab-Id": "tab-b"},
            json={
                "host": "192.168.1.2",
                "port": 22,
                "username": "u",
                "password": "p",
                "device_type": "Cisco IOS",
            },
        )
        assert res_a.status_code == 200
        assert res_b.status_code == 200

        status_a = client.get("/api/status", headers={"X-Tab-Id": "tab-a"}).get_json()
        status_b = client.get("/api/status", headers={"X-Tab-Id": "tab-b"}).get_json()
        assert status_a["host"] == "192.168.1.1"
        assert status_b["host"] == "192.168.1.2"

        # Disconnecting tab-a leaves tab-b connected
        client.post("/api/disconnect", headers={"X-CSRF-Token": csrf, "X-Tab-Id": "tab-a"})
        assert client.get("/api/status", headers={"X-Tab-Id": "tab-a"}).get_json()["connected"] is False
        assert client.get("/api/status", headers={"X-Tab-Id": "tab-b"}).get_json()["connected"] is True


class TestSessionManagerConcurrencyAndTimer:
    def test_per_device_lock_serializes_concurrent_executes(self) -> None:
        overlap_detected = False
        active_count = 0
        count_lock = threading.Lock()

        fake_client = MagicMock()
        fake_client.vendor = "cisco"
        fake_client.is_connected.return_value = True
        fake_client.connect.return_value = "SW1"

        def slow_execute(action_name: str, values: dict, read_timeout: int = 60) -> ExecutionResult:
            nonlocal active_count, overlap_detected
            with count_lock:
                active_count += 1
                if active_count > 1:
                    overlap_detected = True
            time.sleep(0.05)
            with count_lock:
                active_count -= 1
            return ExecutionResult(
                success=True,
                status="Success",
                commands=["show version"],
                output="ok",
                errors=[],
                is_show=True,
            )

        fake_client.execute_action.side_effect = slow_execute
        manager = SSHSessionManager(
            cleanup_interval_seconds=0,
            client_factory=lambda _t: fake_client,
        )
        manager.connect(1, "192.168.1.1", 22, "admin", "pass", "Cisco IOS", tab_id="t1")

        errors: list[Exception] = []

        def worker() -> None:
            try:
                manager.execute(1, "t1", "Show Command", {"command": "show version"})
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        assert not errors
        assert overlap_detected is False

    def test_background_cleanup_timer_runs_and_stops_cleanly(self) -> None:
        fake_client = MagicMock()
        fake_client.vendor = "cisco"
        fake_client.is_connected.return_value = True
        fake_client.connect.return_value = "SW1"

        manager = SSHSessionManager(
            idle_timeout_minutes=0,
            cleanup_interval_seconds=0.05,
            client_factory=lambda _t: fake_client,
        )
        # Override idle_timeout_seconds for fast deterministic test
        manager.idle_timeout_seconds = 0.05
        manager.connect(1, "192.168.1.1", 22, "admin", "pass", "Cisco IOS", tab_id="t1")

        # Wait briefly for background timer to expire and disconnect the idle session
        for _ in range(20):
            if fake_client.disconnect.called:
                break
            time.sleep(0.03)

        assert fake_client.disconnect.called
        assert manager._cleanup_thread is not None
        assert manager._cleanup_thread.is_alive()

        manager.close_all()
        assert not manager._cleanup_thread.is_alive()


def test_frontend_index_and_static_assets(tmp_path: Path) -> None:
    cfg = AppConfig(
        base_dir=BASE_DIR,
        env="development",
        host="127.0.0.1",
        port=5000,
        debug=False,
        db_path=tmp_path / "ui.db",
        key_path=tmp_path / "ui.key",
        secret_key="test-secret-key",
        fernet_key=Fernet.generate_key().decode("utf-8"),
        session_cookie_secure=False,
        session_cookie_httponly=True,
        session_cookie_samesite="Lax",
        session_lifetime_minutes=60,
        ssh_timeout=15,
        ssh_idle_timeout_minutes=30,
    )
    app = create_app(cfg=cfg)
    client = app.test_client()

    index_res = client.get("/")
    assert index_res.status_code == 200
    html = index_res.get_data(as_text=True)
    assert "Network Device Configurator System" in html
    assert "/static/style.css" in html
    assert "/static/app.js" in html

    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/logo.png").status_code == 200


def test_content_security_policy_header(tmp_path: Path) -> None:
    client = create_app(cfg=_make_test_config(tmp_path)).test_client()
    csp = client.get("/api/health").headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp


def test_proxyfix_only_when_trust_proxy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from dataclasses import replace

    import wsgi

    base = _make_test_config(tmp_path)
    for trust, expected_ip in ((False, "127.0.0.1"), (True, "203.0.113.9")):
        monkeypatch.setattr(wsgi, "load_config", lambda b=base, t=trust: replace(b, trust_proxy=t))
        app, _cfg = wsgi.build_application()
        seen: dict[str, str] = {}

        @app.get("/_ip")
        def _ip() -> str:
            from flask import request

            seen["ip"] = request.remote_addr or ""
            return "ok"

        app.test_client().get(
            "/_ip",
            headers={"X-Forwarded-For": "203.0.113.9"},
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
        )
        assert seen["ip"] == expected_ip


def test_frontend_js_syntax() -> None:
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js not installed")
    proc = subprocess.run(
        [node, "--check", str(BASE_DIR / "static" / "app.js")],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
