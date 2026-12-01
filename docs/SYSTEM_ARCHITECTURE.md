# SYSTEM ARCHITECTURE & DATA FLOW SPECIFICATION
## Linux-Based SSH and Telnet Security Monitoring System
**Course:** CSET-213: Linux & Shell Programming | Bennett University  

---

## 1. High-Level Architecture Overview

The system utilizes a **decoupled, modular architecture** that cleanly separates raw log ingestion, standard normalization, mathematical threat detection, and dual presentation layers (Terminal CLI & Browser Web UI).

```
+---------------------------------------------------------------------------------------------------+
|                                      OPERATING SYSTEM LAYER                                       |
|  Linux System Authentication Daemons & Logs:                                                      |
|    - OpenSSH Daemon (`sshd`) -> `/var/log/auth.log` or `journalctl -u ssh`                        |
|    - Telnet Daemon (`in.telnetd`) & Linux PAM (`login`, `pam_unix`) -> `/var/log/auth.log`        |
|    - Controlled Test Datasets -> `data/sample_logs/*.log`                                         |
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+---------------------------------------------------------------------------------------------------+
|                                  INGESTION & PARSING ENGINE                                       |
|                                                                                                   |
|  +------------------------------+                 +-------------------------------+               |
|  |       lib/ssh_parser.sh      |                 |      lib/telnet_parser.sh     |               |
|  | - Regex pattern matching     |                 | - PAM failure extraction      |               |
|  | - Port 22 event extraction   |                 | - Root refusal identification |               |
|  | - Key vs Password separation |                 | - Port 23 session tracking    |               |
|  +------------------------------+                 +-------------------------------+               |
|                                                  |                                                |
|                                  +---------------+                                                |
|                                  v                                                                |
|                 +---------------------------------+                                               |
|                 |          lib/utils.sh           |                                               |
|                 | - Date/Time parsing to Epoch (s)|                                               |
|                 | - ISO-8601 formatting           |                                               |
|                 +---------------------------------+                                               |
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v
+---------------------------------------------------------------------------------------------------+
|                              CANONICAL NORMALIZED LOG DATABASE                                    |
|  File: `data/normalized_events.log`                                                               |
|  Schema: Epoch | Timestamp_ISO | Service | Status | Username | SourceIP | Port | Details          |
+---------------------------------------------------------------------------------------------------+
                                                  |
                   +------------------------------+------------------------------+
                   |                                                             |
                   v                                                             v
+-----------------------------------------+   +-----------------------------------------------------+
|        CORE BASH DETECTION ENGINE       |   |             FLASK SOC WEB BACKEND                   |
|                                         |   |  web_ui/app.py (Bound to 127.0.0.1:5000)            |
|  +-----------------------------------+  |   |                                                     |
|  | lib/detect.sh                     |  |   |  - /api/metrics   : Summary Counters                |
|  |  Sliding Window (60s) & Thr (>=2) |  |   |  - /api/events    : Filtered Log Stream             |
|  +-----------------------------------+  |   |  - /api/charts    : Datasets for Chart.js           |
|  | lib/timeline.sh                   |  |   |  - /api/suspicious: Bot Vector Evaluation           |
|  |  Delta_t = t_i - t_{i-1} & Stats  |  |   |  - /api/timeline  : Consecutive Inter-Arrival Math  |
|  +-----------------------------------+  |   |  - /api/risk      : Scored 3-Tier Risk Matrix       |
|  | lib/botcheck.sh                   |  |   |  - /api/reports   : Forensic Report Management      |
|  |  4-Vector Heuristic Bot Evaluator |  |   |  - /api/actions   : Subprocess Control Allowlist    |
|  +-----------------------------------+  |   +-----------------------------------------------------+
|  | lib/risk.sh                       |  |                              |
|  |  LOW / MEDIUM / HIGH Risk Scorer  |  |                              v
|  +-----------------------------------+  |   +-----------------------------------------------------+
|  | lib/stats.sh & lib/alert.sh       |  |   |             DARK SOC FRONTEND (Browser)             |
|  |  KPI Aggregation & Alert Badges   |  |   |  HTML5 + CSS3 + Vanilla ES6 + Local Chart.js        |
|  +-----------------------------------+  |   |  - templates/index.html      (Overview & 6 Charts)  |
|                  |                      |   |  - templates/monitoring.html (Live Filter Stream)   |
|                  v                      |   |  - templates/suspicious.html (4 Bot Cards)          |
|  +-----------------------------------+  |   |  - templates/timeline.html   (Faculty Gap Table)    |
|  | lib/report.sh                     |  |   |  - templates/risk.html       (Risk Matrix & Advice) |
|  |  TXT Audit & CSV Generation       |  |   |  - templates/reports.html    (In-Browser Viewer)    |
|  +-----------------------------------+  |   +-----------------------------------------------------+
+-----------------------------------------+                              |
                   |                                                     |
                   v                                                     v
+-----------------------------------------+   +-----------------------------------------------------+
|         INTERACTIVE TERMINAL UI         |   |                 DISPATCHED ACTIONS                  |
|  monitor.sh                             |   |  - monitor.sh --parse-all (Safe Sample Ingestion)   |
|  11-Choice ANSI CLI Menu                |   |  - monitor.sh --report    (Audit Report Generation) |
|  (Pure POSIX / Bash Execution)          |   |  - tests/test_all.sh      (15-Test Suite Execution) |
+-----------------------------------------+   +-----------------------------------------------------+
```

---

## 2. Ingestion Pipeline & Normalization Format

The system ingests raw lines from heterogeneous sources and converts them into a strictly structured 8-field pipe-delimited format stored in `data/normalized_events.log`.

### 2.1 The 8-Field Unified Format
| Field # | Field Name | Data Type | Example Value | Description |
| :---: | :--- | :--- | :--- | :--- |
| **1** | `Epoch` | Integer | `1794901502` | Unix epoch time in seconds for high-speed mathematical differences. |
| **2** | `Timestamp_ISO`| String | `2026-11-17 11:15:02`| Human-readable standard ISO datetime (`YYYY-MM-DD HH:MM:SS`). |
| **3** | `Service` | String | `SSH` or `TELNET` | Authentication protocol daemon. |
| **4** | `Status` | String | `SUCCESS` or `FAILED`| Authentication decision. |
| **5** | `Username` | String | `root`, `admin`, `deepa` | Targeted user account name. |
| **6** | `SourceIP` | String | `10.0.2.88` | Client IPv4 network address. |
| **7** | `Port` | String / Integer | `22`, `23`, `51234` | Source or destination connection port. |
| **8** | `Details` | String | `Failed password (invalid user)` | Extracted authentication context or PAM error string. |

---

## 3. Module Interaction Matrix

| Module | Consumes From | Produces / Exports | Primary Dependency |
| :--- | :--- | :--- | :--- |
| **`config/monitor.conf`** | User Configuration | Shell Variables (`FAILED_ATTEMPT_THRESHOLD`, `TIME_WINDOW_SECONDS`, etc.) | None |
| **`lib/colors.sh`** | None | ANSI escape variables (`C_CYAN`, `C_RED`, `C_BOLD`) | POSIX terminal |
| **`lib/utils.sh`** | Raw datetime strings | Epoch integers & formatted ISO strings | `date`, `awk` |
| **`lib/ssh_parser.sh`** | `/var/log/auth.log` or samples | Normalized lines appended to `data/normalized_events.log` | `grep`, `sed`, `cut`, `lib/utils.sh` |
| **`lib/telnet_parser.sh`**| PAM/login logs or samples | Normalized lines appended to `data/normalized_events.log` | `grep`, `sed`, `awk`, `lib/utils.sh` |
| **`lib/detect.sh`** | `data/normalized_events.log` | Grouped IP attempts exceeding threshold within 60s | `awk`, `sort`, `uniq` |
| **`lib/timeline.sh`** | `data/normalized_events.log` | Attempt-by-attempt timeline table, $\Delta t$, min/max/avg/jitter | `awk`, `sort` |
| **`lib/botcheck.sh`** | `data/normalized_events.log` | 4 heuristic triggers, confidence rating (High/Med/Low/Benign) | `awk`, `lib/timeline.sh` |
| **`lib/risk.sh`** | `data/normalized_events.log` | Risk classification (LOW/MEDIUM/HIGH) + threat scores (0-100) | `lib/detect.sh`, `lib/botcheck.sh` |
| **`lib/stats.sh`** | `data/normalized_events.log` | Visual KPI summary table on terminal | `awk`, `wc`, `grep` |
| **`lib/report.sh`** | Normalized log & analysis | `reports/security_report_*.txt` & `reports/security_events_*.csv` | Shell formatting, `date` |
| **`monitor.sh`** | User CLI inputs | Interactive loop or command-line dispatch | All `lib/*.sh` |
| **`web_ui/app.py`** | `data/normalized_events.log` | REST JSON APIs (`/api/*`) & rendered HTML templates | Python 3, Flask, `monitor.sh` allowlist |

---

## 4. End-to-End Data Flow Sequence

```mermaid
sequenceDiagram
    autonumber
    actor User as Analyst / Faculty
    participant UI as Web SOC / CLI Menu
    participant Core as monitor.sh / app.py
    participant Parser as ssh_parser / telnet_parser
    participant DB as normalized_events.log
    participant Engine as detect / timeline / botcheck
    participant Reports as report.sh (reports/)

    User->>UI: Request Sample Ingestion / Start Monitoring
    UI->>Core: Ingest Sample Logs (--parse-all)
    Core->>Parser: Read sample_logs/*.log
    Parser->>DB: Append normalized 8-field records
    User->>UI: Open Timeline / Bot Analysis View
    UI->>Core: Fetch Analysis for IP (e.g., 10.0.2.88)
    Core->>Engine: Run Sliding Window & Jitter Math
    Engine->>Core: Return Delta_t table, min/max/avg, bot score
    Core->>UI: Render Data Cards, Timeline & Charts
    User->>UI: Click "Generate Audit Report"
    UI->>Core: Execute Safe Subprocess (--report)
    Core->>Reports: Write security_report_*.txt & security_events_*.csv
    Reports->>UI: Display Report in Browser Modal & Provide CSV Download
```

---

## 5. Security & Boundary Architecture

1. **Localhost Binding Guarantee:**
   The Flask server is configured to bind strictly to `127.0.0.1` on TCP port 5000. It never binds to `0.0.0.0` or external network adapters.
2. **Subprocess Execution Allowlist:**
   Browser action triggers map strictly to three allowlisted commands:
   * `monitor.sh --parse-all`
   * `monitor.sh --report`
   * `tests/test_all.sh`  
   Arbitrary shell injection from browser query strings or POST payloads is rejected.
3. **Directory Traversal Protection:**
   File viewing and downloading endpoints (`/api/reports/view/<filename>` and `/api/reports/download/<filename>`) utilize `os.path.basename()` and restrict extensions strictly to `.txt` and `.csv`.
4. **Air-Gapped Local Operation:**
   The entire frontend relies on bundled local assets (`web_ui/static/js/chart.min.js`). No external HTTP requests to CDNs or cloud servers are made at runtime.
