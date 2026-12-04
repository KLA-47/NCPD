"""
จุดเริ่มต้นสำหรับรันระบบ NDCS บน Production ด้วย Waitress (Single-process, Multi-thread)
รองรับ Reverse Proxy (Nginx / IIS) ผ่าน ProxyFix เพื่ออ่าน X-Forwarded-For และ X-Forwarded-Proto
ProxyFix จะเปิดใช้เฉพาะเมื่อกำหนด NDCS_TRUST_PROXY=true (รันหลัง Proxy จริง) เท่านั้น
มิฉะนั้นผู้ใช้ภายนอกจะปลอม X-Forwarded-For เพื่อหลบการล็อก Login ได้
"""

from __future__ import annotations

from waitress import serve
from werkzeug.middleware.proxy_fix import ProxyFix

from config import load_config
from web.app import create_app


def build_application():
    """สร้าง Flask WSGI application พร้อม ProxyFix"""
    cfg = load_config()
    flask_app = create_app(cfg=cfg)
    if cfg.trust_proxy:
        flask_app.wsgi_app = ProxyFix(  # type: ignore[method-assign]
            flask_app.wsgi_app,
            x_for=1,
            x_proto=1,
            x_host=1,
        )
    return flask_app, cfg


if __name__ == "__main__":
    app, cfg = build_application()
    serve(app, host=cfg.host, port=cfg.port, threads=8)
