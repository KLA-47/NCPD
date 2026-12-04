"""
โมดูลจัดการงานรันคำสั่งแบบ Asynchronous และ Live Log Polling (GET /api/log?job=...&since=...)
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import secrets
import threading
import time
from typing import Any

from core.builders import build_action_commands, is_save_action
from core.netmiko_wrapper import DeviceConnectionError
from db.database import Database
from web.session_manager import SSHSessionManager


@dataclass
class ExecutionJob:
    """สถานะและบรรทัด Log ของงาน Execute 1 งาน"""

    job_id: str
    admin_id: int
    tab_id: str
    action_name: str
    is_show: bool
    commands: list[str]
    lines: list[dict[str, Any]] = field(default_factory=list)
    done: bool = False
    success: bool | None = None
    status: str = "Running"
    output: str = ""
    errors: list[str] = field(default_factory=list)
    connected: bool = True
    created_at: float = field(default_factory=time.monotonic)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def append_line(self, text: str, tag: str | None = None) -> None:
        with self.lock:
            self.lines.append({"text": text, "tag": tag})


class JobManager:
    """จัดการคิวงาน Execute และให้ Frontend ดึง Log แบบ Incremental ทุก 0.5 วินาที"""

    def __init__(
        self,
        ssh_manager: SSHSessionManager,
        database: Database,
        max_jobs: int = 200,
    ) -> None:
        self.ssh_manager = ssh_manager
        self.database = database
        self.max_jobs = max_jobs
        self._jobs_lock = threading.Lock()
        self._jobs: dict[str, ExecutionJob] = {}

    def _prune_old_jobs(self) -> None:
        with self._jobs_lock:
            if len(self._jobs) <= self.max_jobs:
                return
            completed = sorted(
                (j for j in self._jobs.values() if j.done),
                key=lambda j: j.created_at,
            )
            for job in completed[: max(0, len(self._jobs) - self.max_jobs)]:
                self._jobs.pop(job.job_id, None)

    def start_job(
        self,
        admin_id: int,
        tab_id: str,
        action_name: str,
        values: Mapping[str, Any],
    ) -> ExecutionJob:
        """ตรวจสอบ input และสถานะเชื่อมต่อก่อน แล้วเริ่มรันคำสั่งใน background thread"""
        entry = self.ssh_manager.get_session(admin_id, tab_id)
        cmds, is_show = build_action_commands(action_name, values, entry.client.vendor)

        job = ExecutionJob(
            job_id=secrets.token_urlsafe(16),
            admin_id=admin_id,
            tab_id=tab_id,
            action_name=action_name,
            is_show=is_show,
            commands=cmds,
        )
        with self._jobs_lock:
            self._jobs[job.job_id] = job
        self._prune_old_jobs()

        worker = threading.Thread(
            target=self._run_job,
            args=(job, dict(values), entry.client.vendor, entry.device_id),
            name=f"ndcs-exec-{job.job_id[:8]}",
            daemon=True,
        )
        worker.start()
        return job

    def _run_job(
        self,
        job: ExecutionJob,
        values: dict[str, Any],
        vendor: str,
        device_id: int | None,
    ) -> None:
        status = "Fail"
        record = ""
        dev_id = device_id
        try:
            if job.is_show:
                job.append_line(f"> Sending command: {job.commands[0]}")
            elif is_save_action(job.action_name):
                job.append_line("> Saving running-config to startup-config...")
                job.append_line(f"   {job.commands[0]}")
            else:
                if vendor == "cisco":
                    job.append_line("> Entering configuration mode...")
                job.append_line("> Sending commands:")
                for cmd in job.commands:
                    job.append_line(f"   {cmd}")
                job.append_line("> Applying configuration...")

            entry, result = self.ssh_manager.execute(
                admin_id=job.admin_id,
                tab_id=job.tab_id,
                action_name=job.action_name,
                values=values,
            )
            dev_id = entry.device_id
            status = result.status

            if result.is_show:
                record = f"{result.commands[0]}\n{result.output}"
                job.append_line(result.output.strip() or "(no output)")
                job.append_line("> Done.", "ok")
            else:
                record = "\n".join(result.commands) + "\n--- device output ---\n" + result.output
                if result.errors:
                    for err_line in result.errors:
                        job.append_line(f"   {err_line}", "err")
                    job.append_line("> Configuration FAILED - อุปกรณ์ปฏิเสธบางคำสั่ง", "err")
                else:
                    job.append_line("> Configuration applied successfully.", "ok")
                    job.append_line("> Done.", "ok")

            with job.lock:
                job.success = result.success
                job.status = result.status
                job.output = result.output
                job.errors = result.errors
                job.connected = True
        except DeviceConnectionError as exc:
            status = "Fail"
            record = "\n".join(job.commands) + f"\n--- error ---\n{exc}"
            job.append_line(f"> Error: {exc}", "err")
            with job.lock:
                job.success = False
                job.status = "Fail"
                job.errors = [str(exc)]
                job.connected = False
        except Exception as exc:
            status = "Fail"
            record = "\n".join(job.commands) + f"\n--- error ---\n{type(exc).__name__}: {exc}"
            job.append_line("> Error: เกิดข้อผิดพลาดระหว่างส่งคำสั่งไปยังอุปกรณ์", "err")
            with job.lock:
                job.success = False
                job.status = "Fail"
                job.errors = ["เกิดข้อผิดพลาดระหว่างส่งคำสั่งไปยังอุปกรณ์"]
        finally:
            try:
                self.database.add_log(
                    admin_id=job.admin_id,
                    device_id=dev_id,
                    template_id=self.database.template_id(job.action_name),
                    status=status,
                    cli_output=record,
                )
            except Exception:
                job.append_line("> Warning: บันทึกประวัติไม่สำเร็จ", "err")
            with job.lock:
                job.done = True

    def get_log(self, job_id: str, admin_id: int, since: int = 0) -> dict[str, Any]:
        """ดึงบรรทัด Log ตั้งแต่ index `since` เป็นต้นไป"""
        with self._jobs_lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise KeyError("ไม่พบ Job ที่ระบุ")
        if job.admin_id != admin_id:
            raise PermissionError("ไม่มีสิทธิ์เข้าถึง Log ของ Job นี้")

        safe_since = max(0, since)
        with job.lock:
            new_lines = list(job.lines[safe_since:])
            next_since = len(job.lines)
            return {
                "job_id": job.job_id,
                "lines": new_lines,
                "next_since": next_since,
                "done": job.done,
                "success": job.success,
                "status": job.status,
                "commands": list(job.commands),
                "output": job.output,
                "errors": list(job.errors),
                "is_show": job.is_show,
                "connected": job.connected,
            }
