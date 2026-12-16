"""FastAPI web application wrapping NVIDIA SkillSpector for local and Render deployment."""

from __future__ import annotations

import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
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
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # Matches SkillSpector's 100 MiB ingest cap.
UPLOAD_CHUNK_BYTES = 1024 * 1024

app = FastAPI(
    title="SkillSpector Web",
    description="Local-first security scanner for AI agent skills powered by NVIDIA SkillSpector.",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _sanitize_filename(filename: str | None) -> str:
    """Extract a safe basename and validate the allowed .zip/.md extension."""
    raw_name = (filename or "").replace("\\", "/")
    safe_name = os.path.basename(raw_name).strip()
    if (
        not safe_name
        or safe_name in {".", ".."}
        or not safe_name.lower().endswith(ALLOWED_EXTENSIONS)
    ):
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload a .zip archive or .md file (for example SKILL.md).",
        )
    return safe_name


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


@app.post("/api/scan")
async def scan_skill(
    file: UploadFile = File(...),
    use_llm: bool = Form(False),
) -> dict[str, Any]:
    """Accept a .zip archive or .md skill file and return SkillSpector scan results."""
    safe_filename = _sanitize_filename(file.filename)

    try:
        with tempfile.TemporaryDirectory(prefix="skillspector_upload_") as temp_dir:
            # Resolve symlinks on the temp root (e.g., macOS /var -> /private/var)
            # so SkillSpector's strict parent-symlink check accepts the saved file.
            resolved_dir = os.path.realpath(temp_dir)
            temp_path = os.path.join(resolved_dir, safe_filename)

            total_bytes = 0
            with open(temp_path, "wb") as destination:
                while chunk := await file.read(UPLOAD_CHUNK_BYTES):
                    total_bytes += len(chunk)
                    if total_bytes > MAX_UPLOAD_BYTES:
                        raise HTTPException(
                            status_code=400,
                            detail="File exceeds the 100 MiB upload limit.",
                        )
                    destination.write(chunk)

            scan_output = await run_in_threadpool(_run_skillspector_scan, temp_path, use_llm)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("SkillSpector scan failed for %s", safe_filename)
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc
    finally:
        await file.close()

    return {
        "filename": safe_filename,
        "risk_score": scan_output["risk_score"],
        "risk_severity": scan_output["risk_severity"],
        "findings": scan_output["findings"],
        "raw_report": scan_output["raw_report"],
    }
