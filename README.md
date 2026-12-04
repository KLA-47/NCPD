# NDCS – Network Device Configurator System

เว็บแอปสำหรับตั้งค่าอุปกรณ์เครือข่าย (Cisco IOS / IOS-XE, MikroTik RouterOS) ผ่านหน้าเว็บแทนการพิมพ์คำสั่ง CLI
ผู้ใช้กรอกค่าผ่าน Browser → ส่งผ่าน HTTPS ไปยัง Server → Server ตรวจสอบค่า สร้างคำสั่ง แล้วส่งไปยังอุปกรณ์ผ่าน SSH (Netmiko)

```
Browser ──HTTPS──> Nginx/IIS ──> Waitress + Flask ──SSH──> Router / Switch
                                  ├─ web/        Auth, สิทธิ์ (owner/admin), API, Job + Live Log
                                  ├─ core/       ตรวจค่า, สร้างคำสั่ง CLI, Netmiko, SSH Host Key
                                  └─ db/         SQLite (ADMIN, DEVICE, COMMAND_TEMPLATE, CONFIG_LOG)
```

## ความสามารถ

- Create / Delete VLAN, Assign Access Port, Interface IP, Shutdown / No Shutdown, Hostname, Description, Static Route
- Show Command (เฉพาะคำสั่งที่อนุญาต) และ **Save Config** (`write memory`)
- เปิดหลายหน้าต่าง (+ New Window) เชื่อมต่อได้หน้าต่างละ 1 อุปกรณ์
- **ส่งคำสั่งเดียวกันไปหลายอุปกรณ์พร้อมกัน**: ติ๊ก *Apply to multiple connected devices* แล้วเลือกอุปกรณ์ที่เชื่อมต่ออยู่
- ประวัติการตั้งค่า (History): Owner เห็นทั้งหมด, Admin เห็นเฉพาะของตัวเอง

## ความปลอดภัย

| เรื่อง | การทำงาน |
|---|---|
| บัญชีผู้ใช้ | รหัสผ่านเก็บแบบ bcrypt, ล็อกชั่วคราวเมื่อกรอกผิดเกินกำหนด, CSRF token, Session cookie HttpOnly |
| สิทธิ์ | `owner` (บัญชีแรก) สร้าง/ลบแอดมินได้และดูประวัติทั้งหมด, `admin` ใช้งานทั่วไป |
| แอดมินคนแรก | สร้างด้วย `scripts/create_admin.py` บน Server หรือผ่านเว็บโดยกรอก `NDCS_SETUP_TOKEN` |
| SSH Host Key | ครั้งแรกให้ผู้ใช้ยืนยัน fingerprint (TOFU) แล้วเก็บใน `data/known_hosts`; ถ้า Key เปลี่ยนจะปฏิเสธการเชื่อมต่อ (เฉพาะ Owner แทนที่ได้) |
| รหัสผ่าน SSH | ใช้ตอนเชื่อมต่อเท่านั้น ไม่บันทึกลงฐานข้อมูล |
| Input | ตรวจทุกช่อง (IP, VLAN, Interface ฯลฯ) และกันการแทรกคำสั่ง/ขึ้นบรรทัดใหม่ |
| HTTP Headers | CSP, X-Frame-Options, nosniff, no-store สำหรับ API |

## เริ่มใช้งาน (Development)

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
Copy-Item .env.example .env
python scripts/create_admin.py --username owner --name "Network Owner"
python wsgi.py
```

เปิด http://127.0.0.1:5000 แล้ว Login ด้วยบัญชีที่สร้าง

> ในโหมด development ถ้ายังไม่มีบัญชี สามารถสร้างบัญชีแรกผ่านหน้าเว็บได้เฉพาะเมื่อเปิดจากเครื่องเดียวกัน (localhost)

## ทดสอบ

```powershell
python -m pytest -q
```

ทดสอบการเชื่อมต่ออุปกรณ์จริง/GNS3 แบบรวดเร็ว:

```powershell
python scripts/test_ssh_show_version.py --help
```

## ติดตั้งบน Server (Production)

ดู [deploy/DEPLOYMENT.md](deploy/DEPLOYMENT.md) – ต้องรันแบบ process เดียว (Waitress) หลัง Nginx/IIS ที่เปิด HTTPS
และตั้ง `NDCS_ENV=production`, `NDCS_SESSION_COOKIE_SECURE=true`, `NDCS_TRUST_PROXY=true`

## โครงสร้างไฟล์

| Path | หน้าที่ |
|---|---|
| `wsgi.py` | จุดเริ่มรันเซิร์ฟเวอร์ (Waitress) |
| `config.py` | อ่านค่าจาก `.env` |
| `web/app.py` | Flask routes, Auth, สิทธิ์, API |
| `web/session_manager.py` | SSH Session ต่อ (ผู้ใช้, หน้าต่าง) + lock ต่ออุปกรณ์ |
| `web/jobs.py` | รันคำสั่งเบื้องหลังและ Live Log |
| `core/validation.py` | ตรวจสอบค่าที่ผู้ใช้กรอก |
| `core/builders.py` | แปลงค่าเป็นคำสั่ง CLI ตามยี่ห้อ |
| `core/netmiko_wrapper.py` | เชื่อมต่อและส่งคำสั่งผ่าน Netmiko |
| `core/host_keys.py` | ตรวจสอบ SSH Host Key |
| `db/database.py` | ฐานข้อมูล SQLite |
| `templates/`, `static/` | หน้าเว็บ (HTML/CSS/JS) |
| `scripts/create_admin.py` | สร้างบัญชีผู้ดูแลจาก Server |
| `legacy/ndcs_tkinter.py` | เวอร์ชัน Desktop (Tkinter) เดิม – เก็บไว้อ้างอิง ไม่ได้พัฒนาต่อ |
