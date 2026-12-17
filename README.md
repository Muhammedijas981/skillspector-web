# SkillSpector Web

A local-first web application and single Docker container powered by [**NVIDIA SkillSpector**](https://github.com/NVIDIA/skillspector) that lets users drag and drop AI agent skill archives (`.zip`) or manifests (`SKILL.md` / `.md`) to scan for security vulnerabilities before installation.

Built independently by [**Ijas**](https://ijas.vercel.app) to make NVIDIA SkillSpector quick and convenient to run from a browser, locally or in Docker.

- **Live Web App:** [skillspector-web.onrender.com](https://skillspector-web.onrender.com)
- **Source Repository:** [github.com/Muhammedijas981/skillspector-web](https://github.com/Muhammedijas981/skillspector-web)
- **Author:** [Ijas (`ijas.vercel.app`)](https://ijas.vercel.app)

> **Privacy Note:** Uploads are processed in an isolated temporary directory and **deleted immediately after scan** (nothing is saved to disk or any database). For private, proprietary, or sensitive agent skills, **run locally via Docker (`--network none`) instead of uploading to any hosted instance**.

---

## Credits & Official NVIDIA Documentation

All security analysis, LangGraph orchestration, static/behavioral AST and taint analyzers, YARA signatures, and risk scoring belong entirely to **NVIDIA Corporation and the NVIDIA SkillSpector team**. This repository is an independent web wrapper and is not an official NVIDIA product.

Official NVIDIA resources:

- **SkillSpector Repository:** [github.com/NVIDIA/skillspector](https://github.com/NVIDIA/skillspector)
- **Official Scanning Guide:** [docs.nvidia.com/skills/scanning-agent-skills](https://docs.nvidia.com/skills/scanning-agent-skills)
- **Official NVIDIA Skills Catalog:** [github.com/NVIDIA/skills](https://github.com/NVIDIA/skills)
- **Upstream Security Policy:** [NVIDIA/skillspector/SECURITY.md](https://github.com/NVIDIA/skillspector/blob/main/SECURITY.md)
- **Upstream License (Apache-2.0):** [NVIDIA/skillspector/LICENSE](https://github.com/NVIDIA/skillspector/blob/main/LICENSE)

---

## Architecture

```mermaid
flowchart LR
    UI["Browser UI (static/index.html, zero CDNs)"] -->|"POST /api/scan (file, use_llm=false)"| RL["Per-IP Rate Limiter (5 req/min)"]
    RL --> VAL["Validate .zip/.md & Stream <=100 MiB"]
    VAL --> ZIP["Zip Hardening (<=2000 files, <=500 MiB, <=100:1, no traversal/symlinks)"]
    ZIP --> SEM["Concurrency Semaphore (max 2) & 120s Timeout"]
    SEM -->|"run_in_threadpool"| GRAPH["NVIDIA SkillSpector (graph.invoke)"]
    subgraph Pipeline ["SkillSpector LangGraph Workflow"]
        R["resolve_input"] --> B["build_context & inspect_dependencies"]
        B --> A["Static, AST, Taint, YARA & MCP Analyzers"]
        A --> L["Risk Scoring & JSON Report"]
    end
    GRAPH --> Pipeline
    Pipeline -->|"finally: cleanup_result / TempDirTracker"| CLEAN["Delete temp dir & caches"]
    Pipeline -->|"filename, risk_score, risk_severity, findings, raw_report"| UI
```

### Design Highlights

- **Frontend (`static/index.html`):** Pure black (`#000000`) & NVIDIA green (`#76b900`) interface using vanilla HTML/CSS/JS with zero external scripts, fonts, or CDNs (works offline). All untrusted scan data is rendered strictly via `textContent` (never `innerHTML`).
- **Backend (`app.py`):** Hardened FastAPI service streaming uploads in `1 MiB` chunks into an isolated `tempfile.TemporaryDirectory()`, validating archives before extraction, running SkillSpector off the event loop via `run_in_threadpool`, and cleaning temp dirs/caches inside `finally`.
- **Container (`Dockerfile`):** Non-root `scanner` user (`UID 1000`), pinned dependencies via `requirements.txt`, Python `3.12-slim-bookworm` base, `/healthz` healthcheck, and dynamic `$PORT` support for Render (`8000` default).

---

## Security Checks Powered by SkillSpector

In offline static mode (`use_llm=false`), SkillSpector runs deterministic analyzers across Markdown prompts, shell scripts, Python/JS/TS source files, configs, and nested artifacts:

- **Prompt Injection (`P1`–`P9`):** Instruction overrides, hidden directives/HTML comments, zero-width/whitespace padding, delimiter spoofing, and jailbreak/anti-refusal patterns.
- **Data Exfiltration (`E1`–`E5`):** Outbound network uploads, environment variable harvesting, and sensitive file/credential reconnaissance.
- **Privilege Escalation (`PE1`–`PE5`):** Wildcard permissions, `sudo`/root elevation, and credential/keyring/agent-config access (`AS*`).
- **Supply Chain (`SC1`–`SC10`):** Remote download-and-execute (`curl | bash`), obfuscation, unpinned/redirected dependencies, and hidden executables.
- **Behavioral AST & Taint Tracking (`AST*`, `TT*`):** `exec`/`eval`/`subprocess` sinks, unsafe deserialization, reflective calls, and source-to-sink taint flows.
- **YARA & MCP Hygiene (`YR*`, `LP*`, `TP*`):** Malware/webshell/miner signatures (`YR1`–`YR4`), least-privilege violations, and MCP tool poisoning.

---

## Screenshots

Sample scan results from synthetic test fixtures:

| Overview (`100/100` Critical) | Low Risk (`LOW`) |
| --- | --- |
| ![Critical scan overview](static/assets/scan-overview-critical.png) | ![Low risk scan overview](static/assets/scan-low-risk.png) |

| Prompt Injection Finding (`P2`) | Data Exfiltration Finding (`E2`) |
| --- | --- |
| ![Prompt injection finding](static/assets/finding-prompt-injection.png) | ![Data exfiltration finding](static/assets/finding-data-exfiltration.png) |

---

## Project Structure

```text
skillspector-web/
├── .gitignore
├── Dockerfile
├── README.md
├── requirements.txt
├── app.py
└── static/
    ├── index.html
    └── assets/
        ├── finding-data-exfiltration.png
        ├── finding-prompt-injection.png
        ├── scan-low-risk.png
        └── scan-overview-critical.png
```

---

## Running Locally

### Option 1: Hardened Docker (Recommended for Private Skills)

Requires [Docker Desktop](https://www.docker.com/products/docker-desktop/) or Docker Engine.

```bash
# Build the image
docker build -t skillspector-web .

# Hardened localhost web UI (immutable rootfs, temp-only /tmp, zero Linux capabilities)
docker run --rm -p 127.0.0.1:8000:8000 \
  --read-only \
  --tmpfs /tmp \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  skillspector-web
```

Open `http://127.0.0.1:8000` in your browser. Running with `--read-only`, `--tmpfs /tmp`, `--cap-drop ALL`, and `--security-opt no-new-privileges` ensures uploaded skills are analyzed locally inside an ephemeral container with an immutable root filesystem.

**Air-gapped mode (`--network none`) for private skills:**

Docker's `--network none` flag disables the container bridge interface (so `-p` port forwarding cannot reach a browser from the host). For strict zero-network isolation on private skills, run the packaged `skillspector` CLI inside the same hardened container with `--network none` and a read-only bind mount:

```bash
docker run --rm \
  --read-only \
  --tmpfs /tmp \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --network none \
  -v "/path/to/my-skill:/scan:ro" \
  skillspector-web \
  skillspector scan /scan --no-llm --format json
```

> For a quick standard local run with default container flags:
> ```bash
> docker run --rm -p 8000:8000 skillspector-web
> ```

### Option 2: Python 3.12 Virtual Environment

**Windows (PowerShell):**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\uvicorn.exe app:app --host 127.0.0.1 --port 8000
```

**macOS / Linux:**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`.

> **Windows Note:** On enterprise Windows hosts with Windows Application Control (WDAC), unsigned native wheels (`yara-python`, `ormsgpack`) may be blocked by OS policy. Use **Option 1 (Docker)** or WSL2 in that environment.

### Deploying to Render

Render natively runs `Dockerfile`-based Web Services and injects `$PORT` automatically. Connect the GitHub repository on Render as a **Docker** Web Service; the container binds `0.0.0.0:${PORT}` and exposes `/healthz` for health checks.

---

## API Reference

### `GET /`

Serves the single-page web UI (`static/index.html`).

### `GET /healthz`

Liveness/readiness endpoint returning:

```json
{"status": "ok"}
```

### `POST /api/scan`

Scans an uploaded `.zip` or `.md` file using SkillSpector.

- **Content-Type:** `multipart/form-data`
- **Form fields:**
  - `file` *(required)*: `.zip` archive or `.md` (`SKILL.md`) file.
  - `use_llm` *(optional, boolean, default `false`)*: Static mode is forced/defaulted in the web UI (`false`).

**Example request:**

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
    "skill": {},
    "risk_assessment": {
      "score": 76,
      "severity": "HIGH",
      "recommendation": "DO_NOT_INSTALL"
    },
    "issues": []
  }
}
```

**Error Codes:**

| Status Code | Meaning |
| --- | --- |
| `400 Bad Request` | Missing filename, unsupported extension (must be `.zip` or `.md`), corrupt/encrypted zip, or zip safety violation (`>2000` files, `>500 MiB` uncompressed, `>100:1` compression ratio, path traversal, absolute path, or symlink). |
| `413 Content Too Large` | Uploaded file exceeds the `100 MiB` upload cap. |
| `429 Too Many Requests` | Client exceeded the per-IP rate limit (`5` scans per `60s`). |
| `504 Gateway Timeout` | Scan exceeded the `120s` execution timeout. |
| `500 Internal Server Error` | Unexpected server/scanner error (generic message only; details are logged server-side without exposing traces or file contents). |

---

## Operational Limits

| Safeguard | Limit | Enforcement |
| --- | --- | --- |
| Supported extensions | `.zip`, `.md` (case-insensitive) | HTTP `400` |
| Max upload size | `100 MiB` (streamed in `1 MiB` chunks) | HTTP `413` |
| Max zip entries | `2,000` files | HTTP `400` |
| Max zip uncompressed size | `500 MiB` | HTTP `400` |
| Max zip compression ratio | `100:1` (per-entry & aggregate) | HTTP `400` |
| Zip path & symlink safety | Rejects absolute paths, `..`, symlinks, encrypted entries | HTTP `400` |
| Rate limit | `5` scans / minute / client IP | HTTP `429` |
| Concurrency cap | `2` simultaneous scans (`asyncio.Semaphore`) | Queued until slot frees |
| Scan execution timeout | `120` seconds | HTTP `504` |

---

## License & Upstream Notices

- Upstream **NVIDIA SkillSpector** is licensed under the [Apache License 2.0](https://github.com/NVIDIA/skillspector/blob/main/LICENSE) — `Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES`.
- Review upstream third-party notices in [`THIRD_PARTY_NOTICES.md`](https://github.com/NVIDIA/skillspector/blob/main/THIRD_PARTY_NOTICES.md) when distributing container builds.
