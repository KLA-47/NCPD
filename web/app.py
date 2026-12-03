"""
Flask Backend สำหรับระบบ NDCS
จัดการ Authentication (Login/Register/Logout), Brute-Force Lockout, CSRF Protection,
Security Headers, Multi-Tab Stateful SSH, Live Log Polling (/api/log) และ History
"""

from __future__ import annotations

import atexit
from datetime import timedelta
from functools import wraps
import hmac
import math
import secrets
import threading
import time
from typing import Any, Callable

from flask import Flask, jsonify, render_template, request, session

from config import AppConfig, load_config
from core.builders import ACTIONS, DEVICE_TYPES, SHOW_COMMANDS
from core.netmiko_wrapper import (
    DeviceAuthError,
    DeviceConnectionError,
    DeviceTimeoutError,
)
from db.database import Database
from web.jobs import JobManager
from web.session_manager import SSHSessionManager, validate_tab_id


class LoginRateLimiter:
    """ป้องกัน Brute-Force บน Login ด้วยการล็อกชั่วคราวเมื่อกรอกผิดเกินกำหนด"""

    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 300) -> None:
        self.max_attempts = max(1, max_attempts)
        self.lockout_seconds = max(1, lockout_seconds)
        self._lock = threading.Lock()
        self._attempts: dict[tuple[str, str], list[float]] = {}
        self._locked_until: dict[tuple[str, str], float] = {}

    def check_allowed(self, key: tuple[str, str]) -> int:
        """คืนค่าจำนวนวินาทีที่เหลือหากถูกล็อก (0 = อนุญาต)"""
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(key)
            if until is not None:
                if now < until:
                    return max(1, math.ceil(until - now))
                self._locked_until.pop(key, None)
                self._attempts.pop(key, None)
            return 0

    def record_failure(self, key: tuple[str, str]) -> int:
        """บันทึกความพยายามผิดพลาด คืนค่าวินาทีที่ถูกล็อกหากครบโควตา (0 = ยังไม่ล็อก)"""
        now = time.monotonic()
        cutoff = now - self.lockout_seconds
        with self._lock:
            recent = [t for t in self._attempts.get(key, []) if t > cutoff]
            recent.append(now)
            self._attempts[key] = recent
            if len(recent) >= self.max_attempts:
                self._locked_until[key] = now + self.lockout_seconds
                return self.lockout_seconds
            return 0

    def reset(self, key: tuple[str, str]) -> None:
        with self._lock:
            self._attempts.pop(key, None)
            self._locked_until.pop(key, None)


def _get_or_create_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not isinstance(token, str) or not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _verify_csrf() -> bool:
    expected = session.get("_csrf_token")
    provided = request.headers.get("X-CSRF-Token", "")
    if not isinstance(expected, str) or not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


def _json_body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValueError("รูปแบบข้อมูล JSON ไม่ถูกต้อง")
    return data


def _extract_tab_id(data: dict[str, Any] | None = None) -> str:
    raw = request.headers.get("X-Tab-Id")
    if raw is None and data is not None:
        raw = data.get("tab_id")
    if raw is None:
        raw = request.args.get("tab_id")
    return validate_tab_id(raw)


def create_app(
    cfg: AppConfig | None = None,
    db: Database | None = None,
    ssh_manager: SSHSessionManager | None = None,
) -> Flask:
    """สร้างและตั้งค่า Flask Application สำหรับระบบ NDCS"""
    app_cfg = cfg or load_config()
    database = db or Database(
        db_path=app_cfg.db_path,
        fernet_key=app_cfg.fernet_key,
        key_path=app_cfg.key_path,
    )
    manager = ssh_manager or SSHSessionManager(
        ssh_timeout=app_cfg.ssh_timeout,
        idle_timeout_minutes=app_cfg.ssh_idle_timeout_minutes,
    )
    job_manager = JobManager(ssh_manager=manager, database=database)
    rate_limiter = LoginRateLimiter(
        max_attempts=app_cfg.login_max_attempts,
        lockout_seconds=app_cfg.login_lockout_seconds,
    )

    app = Flask(
        __name__,
        template_folder=str(app_cfg.base_dir / "templates"),
        static_folder=str(app_cfg.base_dir / "static"),
    )
    app.config.update(
        SECRET_KEY=app_cfg.secret_key,
        SESSION_COOKIE_SECURE=app_cfg.session_cookie_secure,
        SESSION_COOKIE_HTTPONLY=app_cfg.session_cookie_httponly,
        SESSION_COOKIE_SAMESITE=app_cfg.session_cookie_samesite,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=app_cfg.session_lifetime_minutes),
        JSON_AS_ASCII=False,
    )
    app.extensions["ndcs_db"] = database
    app.extensions["ndcs_ssh"] = manager
    app.extensions["ndcs_jobs"] = job_manager
    app.extensions["ndcs_rate_limiter"] = rate_limiter

    atexit.register(manager.close_all)

    @app.after_request
    def _apply_security_headers(response: Any) -> Any:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def require_auth(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            admin = session.get("admin")
            if not isinstance(admin, dict) or "admin_id" not in admin:
                return jsonify({"error": "กรุณาเข้าสู่ระบบก่อนใช้งาน"}), 401
            return fn(*args, **kwargs)

        return wrapper

    def require_csrf(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not _verify_csrf():
                return jsonify({"error": "CSRF token ไม่ถูกต้องหรือหมดอายุ"}), 403
            return fn(*args, **kwargs)

        return wrapper

    # ------------------------------------------------------------------ Pages
    @app.get("/")
    def index() -> Any:
        template_path = app_cfg.base_dir / "templates" / "index.html"
        if template_path.exists():
            return render_template("index.html")
        return jsonify({"service": "NDCS", "status": "running"})

    @app.get("/api/health")
    def health() -> Any:
        return jsonify({"status": "ok"})

    # ------------------------------------------------------------------ Auth
    @app.get("/api/auth/status")
    def auth_status() -> Any:
        admin = session.get("admin")
        csrf_token = _get_or_create_csrf_token()
        return jsonify(
            {
                "authenticated": isinstance(admin, dict) and "admin_id" in admin,
                "has_admin": database.has_admin(),
                "admin": admin if isinstance(admin, dict) else None,
                "csrf_token": csrf_token,
            }
        )

    @app.post("/api/auth/register")
    @require_csrf
    def register() -> Any:
        current_admin = session.get("admin")
        if database.has_admin() and not (
            isinstance(current_admin, dict) and "admin_id" in current_admin
        ):
            return jsonify({"error": "กรุณาเข้าสู่ระบบผู้ดูแลก่อนสร้างบัญชีเพิ่ม"}), 403
        try:
            data = _json_body()
            username = str(data.get("username", ""))
            password = str(data.get("password", ""))
            confirm = str(data.get("confirm_password", ""))
            name = str(data.get("name", ""))
            if password != confirm:
                raise ValueError("Password และ Confirm ไม่ตรงกัน")
            database.create_admin(username=username, password=password, admin_name=name)
            admin = database.login(username=username, password=password)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        if not isinstance(current_admin, dict):
            session.clear()
            session.permanent = True
            session["admin"] = admin
        csrf_token = _get_or_create_csrf_token()
        return jsonify({"admin": admin, "csrf_token": csrf_token}), 201

    @app.post("/api/auth/login")
    @require_csrf
    def login() -> Any:
        try:
            data = _json_body()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        username = str(data.get("username", ""))
        password = str(data.get("password", ""))
        client_ip = request.remote_addr or "unknown"
        limit_key = (client_ip, username.strip().lower())

        retry_after = rate_limiter.check_allowed(limit_key)
        if retry_after > 0:
            resp = jsonify(
                {
                    "error": f"พยายามเข้าสู่ระบบผิดเกินกำหนด กรุณารอ {retry_after} วินาที",
                    "retry_after": retry_after,
                }
            )
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp

        admin = database.login(username=username, password=password)
        if not admin:
            locked_for = rate_limiter.record_failure(limit_key)
            if locked_for > 0:
                resp = jsonify(
                    {
                        "error": f"พยายามเข้าสู่ระบบผิดเกินกำหนด กรุณารอ {locked_for} วินาที",
                        "retry_after": locked_for,
                    }
                )
                resp.status_code = 429
                resp.headers["Retry-After"] = str(locked_for)
                return resp
            return jsonify({"error": "Username หรือ Password ไม่ถูกต้อง"}), 401

        rate_limiter.reset(limit_key)
        # หมุนเวียน session เพื่อป้องกัน Session Fixation
        session.clear()
        session.permanent = True
        session["admin"] = admin
        csrf_token = _get_or_create_csrf_token()
        return jsonify({"admin": admin, "csrf_token": csrf_token})

    @app.post("/api/auth/logout")
    @require_auth
    @require_csrf
    def logout() -> Any:
        admin = session["admin"]
        manager.disconnect_admin_sessions(int(admin["admin_id"]))
        session.clear()
        csrf_token = _get_or_create_csrf_token()
        return jsonify({"logged_out": True, "csrf_token": csrf_token})

    # ------------------------------------------------------------------ Actions & Device
    @app.get("/api/actions")
    @require_auth
    def list_actions() -> Any:
        serialized_actions = {
            name: {
                "show": bool(spec["show"]),
                "fields": [
                    {
                        "key": key,
                        "label": label,
                        "kind": kind,
                        "default": default,
                        "hint": hint,
                    }
                    for key, label, kind, default, hint in spec["fields"]
                ],
            }
            for name, spec in ACTIONS.items()
        }
        return jsonify(
            {
                "device_types": list(DEVICE_TYPES.keys()),
                "actions": serialized_actions,
                "show_commands": list(SHOW_COMMANDS.keys()),
            }
        )

    @app.get("/api/status")
    @require_auth
    def connection_status() -> Any:
        admin_id = int(session["admin"]["admin_id"])
        try:
            tab_id = _extract_tab_id()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(manager.get_status(admin_id=admin_id, tab_id=tab_id))

    @app.post("/api/connect")
    @require_auth
    @require_csrf
    def connect_device() -> Any:
        admin_id = int(session["admin"]["admin_id"])
        try:
            data = _json_body()
            tab_id = _extract_tab_id(data)
            host = data.get("host", "")
            port = data.get("port", 22)
            username = data.get("username", "")
            password = data.get("password", "")
            device_type = data.get("device_type", "")
            secret = data.get("secret")

            entry = manager.connect(
                admin_id=admin_id,
                host=host,
                port=port,
                username=username,
                password=password,
                device_label=device_type,
                tab_id=tab_id,
                secret=secret,
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except DeviceAuthError as exc:
            return jsonify({"error": str(exc)}), 401
        except DeviceTimeoutError as exc:
            return jsonify({"error": str(exc)}), 504
        except DeviceConnectionError as exc:
            return jsonify({"error": str(exc)}), 502

        warning: str | None = None
        try:
            device_id = database.upsert_device(
                hostname=entry.hostname,
                ip_address=entry.host,
                device_type=entry.device_label,
                ssh_password=str(password),
            )
            manager.set_device_id(admin_id=admin_id, tab_id=tab_id, device_id=device_id)
        except Exception:
            warning = "เชื่อมต่อสำเร็จ แต่บันทึกข้อมูลอุปกรณ์ลงฐานข้อมูลไม่สำเร็จ"

        payload: dict[str, Any] = {
            "connected": True,
            "tab_id": entry.tab_id,
            "hostname": entry.hostname,
            "host": entry.host,
            "port": entry.port,
            "device_type": entry.device_label,
            "vendor": entry.client.vendor,
        }
        if warning:
            payload["warning"] = warning
        return jsonify(payload)

    @app.post("/api/disconnect")
    @require_auth
    @require_csrf
    def disconnect_device() -> Any:
        admin_id = int(session["admin"]["admin_id"])
        data = request.get_json(silent=True)
        try:
            tab_id = _extract_tab_id(data if isinstance(data, dict) else None)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        closed = manager.disconnect(admin_id=admin_id, tab_id=tab_id)
        if not closed:
            return jsonify(
                {
                    "connected": False,
                    "tab_id": tab_id,
                    "disconnected": False,
                    "message": "No active connection found",
                }
            )
        return jsonify({"connected": False, "tab_id": tab_id, "disconnected": True})

    @app.post("/api/execute")
    @require_auth
    @require_csrf
    def execute_action() -> Any:
        admin_id = int(session["admin"]["admin_id"])
        try:
            data = _json_body()
            tab_id = _extract_tab_id(data)
            action_name = data.get("action")
            values = data.get("values", {})
            if not isinstance(action_name, str) or not isinstance(values, dict):
                raise ValueError("กรุณาระบุ action และ values ให้ถูกต้อง")
            job = job_manager.start_job(
                admin_id=admin_id,
                tab_id=tab_id,
                action_name=action_name,
                values=values,
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except DeviceConnectionError as exc:
            return jsonify({"error": str(exc), "connected": False}), 409

        return (
            jsonify(
                {
                    "job_id": job.job_id,
                    "status": "Running",
                    "commands": job.commands,
                    "is_show": job.is_show,
                }
            ),
            202,
        )

    @app.get("/api/log")
    @require_auth
    def poll_log() -> Any:
        admin_id = int(session["admin"]["admin_id"])
        job_id = request.args.get("job", "").strip()
        if not job_id:
            return jsonify({"error": "กรุณาระบุ job"}), 400
        raw_since = request.args.get("since", "0")
        try:
            since = int(raw_since)
        except ValueError:
            return jsonify({"error": "since ต้องเป็นตัวเลข"}), 400

        try:
            payload = job_manager.get_log(job_id=job_id, admin_id=admin_id, since=since)
        except KeyError as exc:
            return jsonify({"error": str(exc)}), 404
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        return jsonify(payload)

    # ------------------------------------------------------------------ History
    @app.get("/api/history")
    @require_auth
    def history() -> Any:
        raw_limit = request.args.get("limit", "300")
        try:
            limit = int(raw_limit)
        except ValueError:
            return jsonify({"error": "limit ต้องเป็นตัวเลข"}), 400
        logs = database.get_logs(limit=limit)
        return jsonify({"logs": logs})

    return app
