"""FastAPI web application wrapping NVIDIA SkillSpector for local and Render deployment."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import stat
import tempfile
import threading
import time
import zipfile
from collections import defaultdict, deque
from pathlib import Path, PurePosixPath
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from skillspector import graph
from skillspector.cleanup import TempDirTracker, cleanup_result
from skillspector.suppression import effective_findings

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

ALLOWED_EXTENSIONS = (".zip", ".md")
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MiB upload limit
UPLOAD_CHUNK_BYTES = 1024 * 1024  # 1 MiB streaming chunks

MAX_ZIP_FILES = 2000
MAX_ZIP_UNCOMPRESSED_BYTES = 500 * 1024 * 1024  # 500 MiB
MAX_ZIP_COMPRESSION_RATIO = 100.0

RATE_LIMIT_MAX_SCANS = 5
RATE_LIMIT_WINDOW_SECONDS = 60.0
MAX_CONCURRENT_SCANS = 2
SCAN_TIMEOUT_SECONDS = 120.0

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


class _SlidingWindowRateLimiter:
    """In-memory per-IP sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            if len(self._hits) > 1024:
                stale = [
                    ip for ip, stamps in self._hits.items()
                    if not stamps or stamps[-1] <= cutoff
                ]
                for ip in stale:
                    del self._hits[ip]

            timestamps = self._hits[client_ip]
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= self._max_requests:
                return False

            timestamps.append(now)
            return True


_rate_limiter = _SlidingWindowRateLimiter(RATE_LIMIT_MAX_SCANS, RATE_LIMIT_WINDOW_SECONDS)
_scan_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)

app = FastAPI(
    title="SkillSpector Web",
    description="Local-first security scanner for AI agent skills powered by NVIDIA SkillSpector.",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _get_client_ip(request: Request) -> str:
    """Resolve client IP, honoring X-Forwarded-For behind Render's proxy."""
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        first_ip = forwarded.split(",", 1)[0].strip()
        if first_ip:
            return first_ip
    return request.client.host if request.client and request.client.host else "unknown"


def _sanitize_filename(filename: str | None) -> str:
    """Extract a safe basename and enforce the allowed .zip/.md extension."""
    raw_name = (filename or "").replace("\\", "/")
    safe_name = os.path.basename(raw_name).strip()
    if (
        not safe_name
        or safe_name in {".", ".."}
        or not safe_name.lower().endswith(ALLOWED_EXTENSIONS)
    ):
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload a .zip archive or .md file.",
        )
    return safe_name


def _validate_zip_archive(zip_path: str) -> None:
    """Inspect ZIP headers for bombs, traversal, absolute paths, and symlinks before scanning."""
    try:
        archive_size = os.path.getsize(zip_path)
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_FILES:
                raise HTTPException(
                    status_code=400,
                    detail=f"ZIP archive exceeds maximum entry limit of {MAX_ZIP_FILES} files.",
                )

            total_uncompressed = 0
            total_compressed = 0

            for info in infos:
                member = info.filename
                if not member or "\x00" in member:
                    raise HTTPException(
                        status_code=400,
                        detail="ZIP archive contains an invalid entry path.",
                    )

                normalized = member.replace("\\", "/")
                if (
                    normalized.startswith("/")
                    or PurePosixPath(normalized).is_absolute()
                    or _DRIVE_PREFIX_RE.match(member)
                ):
                    raise HTTPException(
                        status_code=400,
                        detail="ZIP archive contains an unsafe absolute path.",
                    )

                if any(part == ".." for part in normalized.split("/")):
                    raise HTTPException(
                        status_code=400,
                        detail="ZIP archive contains path traversal ('..').",
                    )

                unix_mode = info.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    raise HTTPException(
                        status_code=400,
                        detail="ZIP archive contains symbolic links, which are not allowed.",
                    )

                if info.flag_bits & 0x1:
                    raise HTTPException(
                        status_code=400,
                        detail="Encrypted ZIP archives are not supported.",
                    )

                if info.file_size < 0 or info.compress_size < 0:
                    raise HTTPException(
                        status_code=400,
                        detail="ZIP archive contains invalid member sizes.",
                    )

                if info.file_size > 0 and (
                    info.compress_size == 0
                    or (info.file_size / info.compress_size) > MAX_ZIP_COMPRESSION_RATIO
                ):
                    raise HTTPException(
                        status_code=400,
                        detail="ZIP archive rejected: member compression ratio exceeds 100:1.",
                    )

                total_uncompressed += info.file_size
                total_compressed += info.compress_size
                if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise HTTPException(
                        status_code=400,
                        detail="ZIP archive exceeds maximum uncompressed size of 500 MiB.",
                    )

            if total_uncompressed > 0 and (
                total_compressed == 0
                or (total_uncompressed / total_compressed) > MAX_ZIP_COMPRESSION_RATIO
                or (total_uncompressed / max(archive_size, 1)) > MAX_ZIP_COMPRESSION_RATIO
            ):
                raise HTTPException(
                    status_code=400,
                    detail="ZIP archive rejected: overall compression ratio exceeds 100:1.",
                )
    except HTTPException:
        raise
    except (zipfile.BadZipFile, OSError) as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid or corrupted ZIP archive.",
        ) from exc


def _parse_raw_report(report_body: object) -> Any:
    """Decode SkillSpector's JSON report_body into structured JSON when possible."""
    if isinstance(report_body, dict):
        return report_body
    if isinstance(report_body, str) and report_body.strip():
        try:
            return json.loads(report_body)
        except json.JSONDecodeError:
            return {"raw_text": report_body}
    return {}


def _run_skillspector_scan(temp_path: str, use_llm: bool) -> dict[str, Any]:
    """Execute SkillSpector's LangGraph workflow and clean up temporary extraction directories."""
    temp_dir_tracker = TempDirTracker()
    result: dict[str, Any] | None = None
    try:
        result = graph.invoke(
            {
                "input_path": temp_path,
                "output_format": "json",
                "use_llm": use_llm,
            },
            config={"callbacks": [temp_dir_tracker]},
        )
        raw_report = _parse_raw_report(result.get("report_body"))
        if isinstance(raw_report, dict) and isinstance(raw_report.get("issues"), list):
            findings = raw_report["issues"]
        else:
            findings = [finding.to_dict() for finding in effective_findings(result)]

        return {
            "risk_score": int(result.get("risk_score") or 0),
            "risk_severity": str(result.get("risk_severity") or "LOW"),
            "findings": findings,
            "raw_report": raw_report,
        }
    finally:
        if result is not None:
            cleanup_result(result)
        else:
            temp_dir_tracker.remove()


@app.get("/")
async def index() -> FileResponse:
    """Serve the drag-and-drop SkillSpector frontend."""
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    """Lightweight health check endpoint."""
    return {"status": "ok"}


@app.post("/api/scan")
async def scan_skill(
    request: Request,
    file: UploadFile = File(...),
    use_llm: bool = Form(False),
) -> dict[str, Any]:
    """Accept a .zip archive or .md skill file and return SkillSpector scan results."""
    client_ip = _get_client_ip(request)
    if not _rate_limiter.allow(client_ip):
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Maximum 5 scans per minute.",
        )

    safe_filename = _sanitize_filename(file.filename)

    try:
        with tempfile.TemporaryDirectory(
            prefix="skillspector_upload_",
            ignore_cleanup_errors=True,
        ) as temp_dir:
            resolved_dir = os.path.realpath(temp_dir)
            temp_path = os.path.join(resolved_dir, safe_filename)

            total_bytes = 0
            with open(temp_path, "wb") as destination:
                while chunk := await file.read(UPLOAD_CHUNK_BYTES):
                    total_bytes += len(chunk)
                    if total_bytes > MAX_UPLOAD_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail="Uploaded file exceeds the 100 MiB size limit.",
                        )
                    destination.write(chunk)

            if safe_filename.lower().endswith(".zip"):
                await run_in_threadpool(_validate_zip_archive, temp_path)

            async with _scan_semaphore:
                try:
                    scan_output = await asyncio.wait_for(
                        run_in_threadpool(_run_skillspector_scan, temp_path, use_llm),
                        timeout=SCAN_TIMEOUT_SECONDS,
                    )
                except TimeoutError as exc:
                    logger.warning("SkillSpector scan timed out after %.0fs", SCAN_TIMEOUT_SECONDS)
                    raise HTTPException(
                        status_code=504,
                        detail="Scan timed out after 120 seconds.",
                    ) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("SkillSpector scan failed")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred while scanning the uploaded file.",
        ) from exc
    finally:
        await file.close()

    return {
        "filename": safe_filename,
        "risk_score": scan_output["risk_score"],
        "risk_severity": scan_output["risk_severity"],
        "findings": scan_output["findings"],
        "raw_report": scan_output["raw_report"],
    }
