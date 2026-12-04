#!/usr/bin/env bash
set -euo pipefail

# สคริปต์สำรองฐานข้อมูล SQLite และไฟล์กุญแจสำคัญของระบบ NDCS (Ubuntu)
APP_DIR="${APP_DIR:-/opt/ndcs}"
BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/ndcs}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
STAMP="$(date +%Y%m%d_%H%M%S)"
DEST="${BACKUP_ROOT}/${STAMP}"

mkdir -p "${DEST}"
chmod 700 "${BACKUP_ROOT}" "${DEST}"

# สำรองฐานข้อมูลแบบ Online Backup (ปลอดภัยแม้ระบบกำลังทำงาน)
if [ -f "${APP_DIR}/data/ndcs.db" ]; then
    "${APP_DIR}/.venv/bin/python" -c "
import sqlite3
src = sqlite3.connect('${APP_DIR}/data/ndcs.db')
dst = sqlite3.connect('${DEST}/ndcs.db')
with dst:
    src.backup(dst)
dst.close()
src.close()
"
    chmod 600 "${DEST}/ndcs.db"
fi

# สำรองไฟล์กุญแจ Fernet และ .env (เก็บไว้ในที่ปลอดภัยเท่านั้น)
if [ -f "${APP_DIR}/data/ndcs.key" ]; then
    cp "${APP_DIR}/data/ndcs.key" "${DEST}/ndcs.key"
    chmod 600 "${DEST}/ndcs.key"
fi

# สำรอง SSH Host Key ที่ยืนยันแล้ว (known_hosts)
if [ -f "${APP_DIR}/data/known_hosts" ]; then
    cp "${APP_DIR}/data/known_hosts" "${DEST}/known_hosts"
    chmod 600 "${DEST}/known_hosts"
fi

if [ -f "${APP_DIR}/.env" ]; then
    cp "${APP_DIR}/.env" "${DEST}/.env"
    chmod 600 "${DEST}/.env"
fi

# ลบไฟล์สำรองที่เก่ากว่า RETENTION_DAYS
find "${BACKUP_ROOT}" -mindepth 1 -maxdepth 1 -type d -mtime +"${RETENTION_DAYS}" -exec rm -rf {} +

echo "[OK] Backup completed at ${DEST}"
