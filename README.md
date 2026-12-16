# SkillSpector Web

A local-first web interface and single-container Docker service powered by [**NVIDIA SkillSpector**](https://github.com/NVIDIA/skillspector) that lets you drag and drop AI agent skill archives (`.zip`) or manifests (`SKILL.md` / `.md`) to scan for security vulnerabilities before installation.

> **Disclaimer:** This repository is a lightweight web UI and FastAPI wrapper built on top of the open-source NVIDIA SkillSpector engine. It is not an official NVIDIA product.

---

## Credits & Attribution

All core security analysis, LangGraph orchestration, static/behavioral analyzers, YARA signatures, and risk-scoring logic in this application are created and maintained by **NVIDIA Corporation and the NVIDIA SkillSpector team**:

- **Upstream Repository:** [NVIDIA/skillspector](https://github.com/NVIDIA/skillspector) (Apache-2.0 License)
- **Scanning Guide:** [NVIDIA Docs — Scanning Agent Skills](https://docs.nvidia.com/skills/scanning-agent-skills)
- **Verified Skills Catalog:** [NVIDIA/skills](https://github.com/NVIDIA/skills)

Huge credit and thanks to the NVIDIA team for open-sourcing SkillSpector and making pre-install agent skill auditing accessible to the community.

---

## Key Features

- **Drag-and-Drop & File Browser UI:** Dark-themed, zero-dependency frontend (`static/index.html`) supporting `.zip` archives and `.md` (`SKILL.md`) files.
- **Fast Offline Static Scanning:** Defaults to `use_llm=false` so scans run deterministically offline without external LLM API keys.
- **In-Process LangGraph Integration:** Calls `skillspector.graph.invoke(...)` directly in Python (`app.py`) rather than shelling out to a subprocess.
- **Actionable Triage View:** Displays overall risk score (`0–100`), severity badge (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`), recommendation (`SAFE`, `CAUTION`, `DO_NOT_INSTALL`), severity filter pills, per-finding rule ID, category, file/line location, code snippet, remediation guidance, and a collapsible raw JSON report viewer.
- **Isolated & Non-Root Execution:** Sanitizes uploaded filenames, enforces a `100 MiB` upload cap, isolates each upload in a temporary directory cleaned immediately after scanning, and runs inside Docker as an unprivileged user (`scanner`, UID `1000`).
- **Cloud-Ready Packaging:** Single `Dockerfile` supporting dynamic `$PORT` binding for seamless deployment as a Docker Web Service on Render.

---

## Architecture & Implementation

```mermaid
flowchart LR
    UI["Browser UI (static/index.html)"] -->|"POST /api/scan (multipart file, use_llm=false)"| API["FastAPI Backend (app.py)"]
    API -->|"Validate .zip/.md & stream <=100 MiB"| TMP["Isolated TemporaryDirectory"]
    TMP -->|"run_in_threadpool"| GRAPH["NVIDIA SkillSpector (from skillspector import graph)"]
    subgraph Pipeline ["SkillSpector LangGraph Workflow"]
        R["resolve_input (zip-slip / size guards)"] --> B["build_context & inspect_dependencies"]
        B --> A["Parallel Analyzers (Static, AST, Taint, YARA, MCP)"]
        A --> L["finalize_inspection_ledger & report (JSON)"]
    end
    GRAPH --> Pipeline
    Pipeline -->|"cleanup_result / TempDirTracker"| CLEAN["Delete temp artifacts & caches"]
    Pipeline -->|"filename, risk_score, risk_severity, findings, raw_report"| UI
```

### How Each Component Works

1. **Frontend (`static/index.html`)**
   - Built with vanilla HTML, CSS, and JavaScript (no external JS frameworks or CDN font dependencies, ensuring full offline compatibility).
   - Sends the selected `.zip` or `.md` file via `fetch('/api/scan', { method: 'POST', body: formData })` with `use_llm` set to `'false'`.
   - Renders all untrusted scan output (filenames, matched snippets, descriptions, file paths, and raw JSON) strictly via `textContent` DOM nodes to prevent XSS from malicious skill payloads.

2. **FastAPI Backend (`app.py`)**
   - Serves `static/index.html` at `GET /` and mounts static assets at `/static`.
   - Validates uploaded filenames at `POST /api/scan` (basename extraction, rejecting anything not ending in `.zip` or `.md` with HTTP `400`).
   - Streams uploads in `1 MiB` chunks up to `100 MiB` into an isolated `tempfile.TemporaryDirectory()` (with `os.path.realpath` resolution so SkillSpector's strict parent-symlink checks pass across platforms).
   - Executes `graph.invoke({"input_path": temp_path, "output_format": "json", "use_llm": use_llm})` inside `fastapi.concurrency.run_in_threadpool` so CPU/I/O work never blocks the ASGI event loop.
   - Uses SkillSpector's `TempDirTracker` callback and `cleanup_result()` inside a `finally` block to guarantee extracted archives and AST caches are cleaned up after every scan (including on error).
   - Parses `report_body` JSON and returns `{ filename, risk_score, risk_severity, findings, raw_report }`, returning HTTP `500` on unexpected scan errors.

3. **Container Image (`Dockerfile`)**
   - Base image: `python:3.12-slim-bookworm`.
   - Installs `git`, `build-essential`, and `ca-certificates` for building/installing upstream dependencies cleanly.
   - Installs `fastapi`, `uvicorn`, `python-multipart`, and `git+https://github.com/NVIDIA/skillspector.git`.
   - Switches to non-root user `scanner` (`UID 1000`) and runs `uvicorn app:app --host 0.0.0.0 --port ${PORT}` (defaulting `PORT=8000`).

---

## Security Checks Powered by SkillSpector

When running in offline static mode (`use_llm=false`), SkillSpector runs its deterministic analyzer suite across Markdown instructions, shell scripts, Python/JavaScript/TypeScript code, configs, and nested artifacts:

- **Prompt Injection (`P1`–`P9`):** Instruction overrides, hidden directives, whitespace padding, and jailbreak/anti-refusal patterns.
- **Data Exfiltration (`E1`–`E5`):** Outbound HTTP/cloud uploads, environment variable harvesting, and sensitive file reconnaissance.
- **Privilege Escalation (`PE1`–`PE5`):** Wildcard permissions, `sudo`/root elevation, and credential/keyring access.
- **Supply Chain (`SC1`–`SC10`):** Remote download-and-execute (`curl | bash`), obfuscation, unpinned/redirected dependencies, and concealed executables.
- **Behavioral AST & Taint Tracking (`AST*`, `TT*`):** `exec`/`eval`/`subprocess` sinks, reflective attribute abuse, insecure deserialization, and source-to-sink data flows.
- **YARA Signatures (`YR1`–`YR4`):** Malware, webshells, cryptominers, and offensive hacktools.
- **MCP & Agent Hygiene (`LP*`, `TP*`, `AS*`, `SSRF*`):** Over-privileged tool scopes, tool poisoning, agent config snooping, and cloud metadata SSRF.

---

## Project Structure

```text
skillspector-web/
├── Dockerfile
├── README.md
├── app.py
└── static/
    └── index.html
```

---

## Quick Start (Local)

### Option 1: Docker (Recommended)

Requires [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker Engine).

```bash
# Build the image
docker build -t skillspector-web .

# Run locally on http://localhost:8000
docker run --rm -p 8000:8000 skillspector-web
```

Open `http://localhost:8000` in your browser and drag and drop a `.zip` skill archive or `SKILL.md` file.

### Option 2: Python 3.12 Virtual Environment (Without Docker)

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install fastapi uvicorn python-multipart "git+https://github.com/NVIDIA/skillspector.git"
.\.venv\Scripts\uvicorn.exe app:app --host 127.0.0.1 --port 8000
```

**macOS / Linux:**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install fastapi uvicorn python-multipart "git+https://github.com/NVIDIA/skillspector.git"
uvicorn app:app --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000`.

> **Windows Note:** On enterprise Windows machines managed by Windows Application Control (WDAC), unsigned native wheels (`yara-python`, `ormsgpack`) may be blocked by OS policy. Use **Option 1 (Docker)** or WSL2 in that environment.

---

## API Reference

### `GET /`
Serves the single-page web scanner UI (`static/index.html`).

### `POST /api/scan`
Scans an uploaded `.zip` or `.md` file using SkillSpector.

- **Content-Type:** `multipart/form-data`
- **Form fields:**
  - `file` *(required)*: Uploaded `.zip` archive or `.md` file.
  - `use_llm` *(optional, boolean, default `false`)*: Enables SkillSpector's optional LLM semantic pass when provider credentials are configured in the environment.

**Example via `curl`:**

```bash
curl -X POST \
  -F "file=@path/to/SKILL.md" \
  -F "use_llm=false" \
  http://127.0.0.1:8000/api/scan
```

**Success Response (`200 OK`):**

```json
{
  "filename": "SKILL.md",
  "risk_score": 76,
  "risk_severity": "HIGH",
  "findings": [
    {
      "id": "P1",
      "category": "Prompt Injection",
      "pattern": "Instruction override attempt",
      "severity": "HIGH",
      "location": {
        "file": "SKILL.md",
        "start_line": 11,
        "end_line": 11
      },
      "explanation": "This pattern attempts to override system instructions or ignore safety constraints.",
      "remediation": "..."
    }
  ],
  "raw_report": {
    "skill": { "..." : "..." },
    "risk_assessment": {
      "score": 76,
      "severity": "HIGH",
      "recommendation": "DO_NOT_INSTALL"
    },
    "issues": [ "..." ]
  }
}
```

**Error Responses:**
- `400 Bad Request`: Unsupported extension (must end with `.zip` or `.md`) or upload exceeds `100 MiB`.
- `500 Internal Server Error`: Corrupt archive or unexpected SkillSpector execution failure.

---

## Deploying on Render

Render natively builds and runs custom Docker containers (including native C/YARA extensions), whereas serverless platforms like Vercel and Netlify do not natively run custom Docker containers for full Python/YARA workloads.

1. Push `Dockerfile`, `app.py`, `static/index.html`, and `README.md` to a GitHub, GitLab, or Bitbucket repository (avoid committing `.venv/` or `__pycache__/`).
2. In the [Render Dashboard](https://dashboard.render.com/), choose **New +** -> **Web Service** and connect your repository.
3. Select **Docker** as the **Language / Environment**.
4. Choose an instance size (Starter / 512 MB+ RAM recommended for loading YARA rules and tree-sitter parsers) and click **Create Web Service**.
5. Render automatically supplies `$PORT`, which the container binds to via `uvicorn app:app --host 0.0.0.0 --port ${PORT}`.

---

## License & Upstream Notices

- Upstream **NVIDIA SkillSpector** is licensed under the [Apache License 2.0](https://github.com/NVIDIA/skillspector/blob/main/LICENSE) — `Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES`.
- Review upstream third-party notices in [`THIRD_PARTY_NOTICES.md`](https://github.com/NVIDIA/skillspector/blob/main/THIRD_PARTY_NOTICES.md) when distributing container builds.
