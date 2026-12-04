# คู่มือการติดตั้งและใช้งานระบบ NDCS บน Production (Ubuntu / Windows Server)

> **ข้อควรทราบด้านสถาปัตยกรรม:** ระบบ NDCS ใช้ Stateful SSH Session Pool (Option 1) จึงต้องรันด้วยเซิร์ฟเวอร์แบบ **Single-process, Multi-thread** ผ่าน [wsgi.py](../wsgi.py) (`Waitress`) เสมอ ห้ามรันแบบ multi-worker (เช่น Gunicorn หลาย workers) เพื่อไม่ให้ session และ `per-device lock` แยกออกจากกัน

---

## 1. การเตรียมค่าตั้งค่าและความปลอดภัย (.env และกุญแจ)

1. คัดลอก `.env.example` เป็น `.env`
2. สร้าง `NDCS_SECRET_KEY` และ `NDCS_FERNET_KEY` แบบสุ่ม:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```
3. ตั้งค่า `.env` สำหรับ Production (HTTPS):
   ```dotenv
   NDCS_ENV=production
   NDCS_HOST=127.0.0.1
   NDCS_PORT=5000
   NDCS_DEBUG=false
   NDCS_DB_PATH=data/ndcs.db
   NDCS_KEY_PATH=data/ndcs.key
   NDCS_SECRET_KEY=<ค่าที่สุ่มได้>
   NDCS_FERNET_KEY=<ค่าที่สุ่มได้>
   NDCS_SESSION_COOKIE_SECURE=true
   NDCS_TRUST_PROXY=true
   NDCS_SSH_TIMEOUT=15
   NDCS_SSH_IDLE_TIMEOUT_MINUTES=30
   NDCS_SSH_STRICT_HOST_KEY=true
   NDCS_KNOWN_HOSTS_PATH=data/known_hosts
   ```
   > `NDCS_TRUST_PROXY=true` ใช้ได้เฉพาะเมื่อ Waitress ผูกกับ `127.0.0.1` และรับ traffic ผ่าน Nginx/IIS เท่านั้น
4. สร้างบัญชี Owner คนแรกบนเครื่อง Server **ก่อน** เปิดให้เข้าถึงจากภายนอก:
   ```bash
   python scripts/create_admin.py --username owner --name "Network Owner"
   ```
   (หรือกำหนด `NDCS_SETUP_TOKEN` แล้วสร้างผ่านหน้าเว็บโดยกรอก Token)
   > **สำคัญ:** หากไม่กำหนด `NDCS_FERNET_KEY` ระบบจะสร้างไฟล์ `data/ndcs.key` อัตโนมัติ (สิทธิ์ `0600`) ห้ามนำ `.env`, `data/ndcs.db`, `data/ndcs.key` และ `data/known_hosts` ขึ้น Git โดยเด็ดขาด

---

## 2. การติดตั้งบน Ubuntu Server (22.04 / 24.04 LTS)

### 2.1 ติดตั้ง Python Environment และผู้ใช้ระบบ
```bash
sudo useradd --system --create-home --home-dir /opt/ndcs --shell /usr/sbin/nologin ndcs
sudo mkdir -p /opt/ndcs/data
# คัดลอกไฟล์โปรเจกต์ไปที่ /opt/ndcs
sudo chown -R ndcs:ndcs /opt/ndcs
sudo -u ndcs python3 -m venv /opt/ndcs/.venv
sudo -u ndcs /opt/ndcs/.venv/bin/pip install --upgrade pip
sudo -u ndcs /opt/ndcs/.venv/bin/pip install -r /opt/ndcs/requirements.txt
sudo chmod 600 /opt/ndcs/.env
```

### 2.2 รันเป็นบริการด้วย systemd
```bash
sudo cp /opt/ndcs/deploy/ubuntu/ndcs.service /etc/systemd/system/ndcs.service
sudo systemctl daemon-reload
sudo systemctl enable --now ndcs
sudo systemctl status ndcs
```

### 2.3 ตั้งค่า HTTPS ผ่าน Nginx Reverse Proxy
1. เตรียมใบรับรอง SSL (`/etc/ssl/ndcs/ndcs.crt` และ `/etc/ssl/ndcs/ndcs.key`) เช่น Let's Encrypt (`certbot`) หรือ Internal CA
2. ติดตั้งและเปิดใช้งาน config จาก [deploy/ubuntu/nginx-ndcs.conf](ubuntu/nginx-ndcs.conf):
   ```bash
   sudo apt update && sudo apt install -y nginx
   sudo cp /opt/ndcs/deploy/ubuntu/nginx-ndcs.conf /etc/nginx/sites-available/ndcs
   sudo ln -s /etc/nginx/sites-available/ndcs /etc/nginx/sites-enabled/ndcs
   sudo nginx -t && sudo systemctl reload nginx
   ```

### 2.4 ตั้งค่า Firewall (UFW)
เปิดเฉพาะ SSH (สำหรับผู้ดูแลเซิร์ฟเวอร์) และ HTTPS (443); ไม่เปิดพอร์ต 5000 ออกภายนอก (Waitress ผูกกับ `127.0.0.1` เท่านั้น):
```bash
sudo ufw allow OpenSSH
sudo ufw allow 443/tcp
sudo ufw allow 80/tcp   # สำหรับ redirect 80 -> 443 (เลือกเปิดตามต้องการ)
sudo ufw enable
sudo ufw status
```

### 2.5 การสำรองฐานข้อมูลและไฟล์ Key (Ubuntu)
ใช้สคริปต์ [deploy/ubuntu/backup_ndcs.sh](ubuntu/backup_ndcs.sh) ซึ่งสำรอง SQLite ด้วย `sqlite3.Connection.backup()` (Online Backup) พร้อม `ndcs.key` และ `.env`:
```bash
sudo chmod +x /opt/ndcs/deploy/ubuntu/backup_ndcs.sh
sudo /opt/ndcs/deploy/ubuntu/backup_ndcs.sh
```
ตั้ง Cron ให้สำรองอัตโนมัติทุกวันเวลา 02:00 น. (`sudo crontab -e`):
```cron
0 2 * * * /opt/ndcs/deploy/ubuntu/backup_ndcs.sh >> /var/log/ndcs_backup.log 2>&1
```

---

## 3. การติดตั้งบน Windows Server (2019 / 2022)

### 3.1 ติดตั้ง Python Environment
```powershell
New-Item -ItemType Directory -Path C:\opt\ndcs\data -Force | Out-Null
# คัดลอกไฟล์โปรเจกต์ไปที่ C:\opt\ndcs
cd C:\opt\ndcs
python -m venv .venv
.\.venv\Scripts\pip.exe install --upgrade pip
.\.venv\Scripts\pip.exe install -r requirements.txt
```
จำกัดสิทธิ์ไฟล์ `.env` และโฟลเดอร์ `data\` ให้เข้าถึงได้เฉพาะ Administrators / SYSTEM:
```powershell
icacls C:\opt\ndcs\.env /inheritance:r /grant "Administrators:(F)" "SYSTEM:(F)"
icacls C:\opt\ndcs\data /inheritance:r /grant "Administrators:(OI)(CI)(F)" "SYSTEM:(OI)(CI)(F)"
```

### 3.2 รันเป็นบริการและตั้งค่า Windows Defender Firewall
รัน PowerShell แบบ Administrator ด้วยสคริปต์ [deploy/windows/install_service.ps1](windows/install_service.ps1):
```powershell
Set-ExecutionPolicy -Scope Process Bypass
C:\opt\ndcs\deploy\windows\install_service.ps1 -AppDir "C:\opt\ndcs" -ConfigureFirewall
```
- หากติดตั้ง **NSSM** ไว้ที่ `C:\tools\nssm\nssm.exe` สคริปต์จะลงทะเบียนเป็น Windows Service ชื่อ `NDCS`
- หากไม่มี NSSM สคริปต์จะสร้าง Scheduled Task ที่ทำงานตอนเปิดเครื่องภายใต้ `NT AUTHORITY\SYSTEM`
- ตัวเลือก `-ConfigureFirewall` จะเปิดพอร์ต `443` (HTTPS) และบล็อกการเข้าพอร์ต `5000` จากภายนอก

### 3.3 ตั้งค่า HTTPS บน Windows Server (Nginx หรือ IIS)
- **ตัวเลือก A (Nginx for Windows):** ใช้ไฟล์ [deploy/windows/nginx-ndcs.conf](windows/nginx-ndcs.conf) วางใน `C:\nginx\conf\conf.d\` แล้วนำใบรับรอง SSL ไปไว้ที่ `C:\nginx\ssl\ndcs.crt` และ `ndcs.key`
- **ตัวเลือก B (IIS + ARR / URL Rewrite):** สร้าง Site บน IIS ผูก HTTPS Binding (443) แล้วตั้ง Reverse Proxy ส่งต่อที่ `http://127.0.0.1:5000` พร้อมส่ง header `X-Forwarded-Proto: https`

### 3.4 การสำรองฐานข้อมูลและไฟล์ Key (Windows Server)
ใช้สคริปต์ [deploy/windows/backup_ndcs.ps1](windows/backup_ndcs.ps1):
```powershell
C:\opt\ndcs\deploy\windows\backup_ndcs.ps1 -AppDir "C:\opt\ndcs" -BackupRoot "C:\backups\ndcs" -RetentionDays 14
```
สามารถลงทะเบียน Task Scheduler ให้รันทุกวันเวลา 02:00 น. และจำกัดสิทธิ์โฟลเดอร์ `C:\backups\ndcs` ด้วย `icacls` เช่นเดียวกับ `data\`

---

## 4. ขั้นตอนการกู้คืน (Restore)
1. หยุดบริการ `NDCS` (`sudo systemctl stop ndcs` หรือ `Stop-Service NDCS`)
2. คัดลอก `ndcs.db`, `ndcs.key` (หรือค่า `NDCS_FERNET_KEY` ใน `.env`) กลับไปยังตำแหน่งเดิม
   - **หมายเหตุ:** ต้องใช้ `ndcs.key` / `NDCS_FERNET_KEY` ชุดเดียวกับตอนสำรอง มิฉะนั้นจะถอดรหัส `ssh_password` เดิมในตาราง `DEVICE` ไม่ได้ (เวอร์ชันปัจจุบันไม่เก็บรหัสผ่าน SSH แล้ว)
   - คัดลอก `known_hosts` กลับไปที่ `data/` ด้วย มิฉะนั้นผู้ใช้ต้องยืนยัน Host Key ของทุกอุปกรณ์ใหม่
3. ตรวจสอบสิทธิ์ไฟล์ (`chmod 600` / `icacls`) แล้วเริ่มบริการ `NDCS` ใหม่
