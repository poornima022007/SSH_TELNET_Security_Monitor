# Cybersecurity Operations Center (SOC) Web Dashboard
## Linux-Based SSH and Telnet Security Monitoring System
**Bennett University | School of Computer Science Engineering & Technology**  
**Course Code:** CSET-213: Linux & Shell Programming Mini-Project  
**Author / Engineering Agent:** Antigravity Autonomous Security Developer  

---

## 1. Executive Summary & Overview

The **Cybersecurity Operations Center (SOC) Web Dashboard** is a high-performance, dark-themed, browser-based graphical user interface that extends and elevates the core Bash-based SSH and Telnet Security Monitoring System.

While the underlying detection, sliding-window analysis, parsing, and timestamp jitter calculations remain firmly anchored in modular Linux shell utilities (`awk`, `sed`, `grep`, `cut`, `sort`, `uniq`), this modern web interface provides cybersecurity analysts and university faculty with real-time visual insights, interactive filtering, Chart.js visualizations, and interactive timeline inspection.

### Key Highlights
- **100% Offline & Self-Contained:** Uses bundled local `Chart.js` 4.4.2 (200 KB) — zero external CDN dependencies, zero telemetry, and zero paid API keys required.
- **True Engine Integration:** Directly parses the project's canonical `data/normalized_events.log` and executes allowlisted bash routines (`monitor.sh --parse-all`, `tests/test_all.sh`, `monitor.sh --report`). No mock or fabricated data is ever displayed.
- **Compulsory Faculty Requirement:** Dedicated Timestamp Gap Timeline Analysis view visualizing inter-arrival deltas ($\Delta t = t_i - t_{i-1}$) with automated $\le 2\text{s}$ attack highlighting and standard deviation jitter detection.
- **Strict Localhost Security:** Binds strictly to `127.0.0.1:5000`. Does not expose any port to the public internet, refuses arbitrary shell input, and sanitizes all log outputs to prevent cross-site scripting (XSS).

---

## 2. System Architecture

```
+-----------------------------------------------------------------------------------+
|                            DEFENSE-SOC WEB INTERFACE                             |
|       (Browser: http://127.0.0.1:5000 | Dark Navy & Electric Cyan Theme)          |
+-----------------------------------------------------------------------------------+
          |                    |                    |                    |
   [Overview /]       [Monitoring /]      [Suspicious /]       [Timeline /]
   (8 SOC Cards)      (Search & Filter)   (4 Bot Vectors)     (Delta_t Table)
          |                    |                    |                    |
+-----------------------------------------------------------------------------------+
|                        FLASK REST BACKEND (web_ui/app.py)                         |
|   Endpoints: /api/metrics, /api/events, /api/charts, /api/timeline, /api/actions  |
+-----------------------------------------------------------------------------------+
          |                                                 |
  Direct Log Parsing & Math                        Allowlisted Subprocess Bridge
          |                                                 |
  +-------v-------------------------+             +---------v-----------------------+
  | data/normalized_events.log      |             | monitor.sh --parse-all          |
  | (epoch|ts|service|status|ip...) |             | monitor.sh --report             |
  +---------------------------------+             | tests/test_all.sh               |
                                                  +---------------------------------+
                                                            |
                                                  +---------v-----------------------+
                                                  | Core Bash Detection Libs        |
                                                  | (lib/*.sh | POSIX Compliant)    |
                                                  +---------------------------------+
```

---

## 3. Technology Stack

| Layer | Component | Description |
| :--- | :--- | :--- |
| **Backend Framework** | Python 3 Flask (v3.1.3) | Lightweight, non-intrusive local micro-framework bound to `127.0.0.1`. |
| **Frontend UI** | HTML5 & CSS3 | Custom SOC layout with neon cyan/blue glow, dark glass panels, and CSS grid. |
| **Data Visualization** | Chart.js 4.4.2 (UMD) | Bundled locally in `web_ui/static/js/chart.min.js` (No external CDN). |
| **Client Interactivity** | Vanilla JavaScript (ES6) | Asynchronous `fetch()` API calls, debounced search, modal logs, toast alerts. |
| **Detection Engine** | GNU Bash / POSIX Shell | Sliding window algorithms, inter-attempt timestamp math, log parsers. |
| **Packaging** | Windows `.bat` & Linux `.sh` | One-click launchers detecting local/system runtimes automatically. |

---

## 4. Quick Start & Execution Guide

### Option A: Windows Environment (Chrome / Edge)
To launch the dashboard on Windows with automatic browser startup:

1. Double-click **`run_web.bat`** in the project root, or execute via Command Prompt:
   ```cmd
   cd C:\Users\deepa\.gemini\antigravity\scratch\SSH_TELNET_Security_Monitor
   run_web.bat
   ```
2. The batch script will automatically:
   - Detect the portable embedded Python runtime (`python\python.exe`) or system Python.
   - Verify the `Flask` package.
   - Start the local web server on `http://127.0.0.1:5000`.
   - Open your default browser to the dashboard automatically.

### Option B: Linux / Kali Linux / VirtualBox
To launch the dashboard on Kali Linux or Ubuntu:

1. Install Flask if not already present:
   ```bash
   pip3 install -r requirements.txt
   ```
2. Start the web application:
   ```bash
   python3 web_ui/app.py
   ```
3. Open any modern web browser and navigate to:
   ```
   http://127.0.0.1:5000
   ```

---

## 5. Walkthrough of Web Dashboard Pages

### 1. Dashboard Overview (`/`)
- **8 Dynamic SOC Metric Cards:**
  - `TOTAL EVENTS`: Grand count of all parsed authentication events.
  - `SUCCESSFUL LOGINS`: Verified sessions (Green neon indicator).
  - `FAILED ATTEMPTS`: Authentication rejections (Crimson alert indicator).
  - `SSH PROTOCOL`: Port 22 encrypted authentication events.
  - `TELNET PROTOCOL`: Port 23 plaintext authentication events.
  - `SOURCE IPS`: Count of unique client network addresses.
  - `SUSPICIOUS IPS`: Source addresses exceeding the $\ge 2$ failed attempts threshold.
  - `HIGH-RISK THREATS`: IP addresses exhibiting aggressive brute-force or rapid bot pacing.
- **6 Visual Interactive Charts:**
  1. *Authentication Status Breakdown:* Doughnut chart of Success vs. Failure ratios.
  2. *Protocol Distribution:* Doughnut chart comparing SSH vs. Telnet activity.
  3. *Threat Risk Tier Breakdown:* Bar chart comparing High, Medium, and Low risk distributions.
  4. *Authentication Traffic Over Time:* Smooth tension area line chart of attempts chronologically.
  5. *Top Attacking Source IPs:* Horizontal ranking bar chart of offending IP addresses.
  6. *Most Targeted Usernames:* Horizontal bar chart revealing credential target frequencies (`root`, `admin`, `guest`, etc.).
- **Live Incident Alert Feed:** Displays priority threat advisories and detected bot sources directly below the charts.

---

### 2. Live Security Monitoring Stream (`/monitoring`)
- **Normalized Ingestion Stream:** Displays all records in `data/normalized_events.log`.
- **Search & Filter Controls:**
  - *Instant Search:* Search by IP address, targeted username, service, or event details.
  - *Protocol Filter:* Filter by SSH Only or Telnet Only.
  - *Auth Status Filter:* Filter by SUCCESS or FAILED events.
  - *Risk Tier Filter:* Filter events by HIGH, MEDIUM, or LOW risk level.
  - *Reset Button:* Clears all active filters instantly.
- **Detailed Data Columns:** Timestamp, Service, Username, Source IP, Destination Port, Auth Status, Risk Tier badge, and Full Event Details.

---

### 3. Suspicious Activity & Bot Detection (`/suspicious`)
- **4-Vector Bot Heuristics Assessment:**
  1. **Rapid Retries ($\le 2\text{s}$):** Detects sub-second automated retry loops.
  2. **High-Frequency Burst:** Detects $\ge 5$ attempts packed into $\le 15$ seconds.
  3. **Uniform Timing Jitter ($\le 1.0\text{s}$):** Computes the standard deviation across consecutive inter-arrival intervals. A standard deviation $\le 1.0\text{s}$ confirms automated machine loops (`while sleep 1; do ssh; done`).
  4. **Multi-Account Spraying:** Flags instances where $\ge 3$ distinct usernames are probed from the identical source IP.
- **Confidence Rating Levels:**
  - `High Confidence (75% - 95%)`: Triggered by $\ge 3$ indicators (Confirmed Hydra / Automated Bot).
  - `Moderate Confidence (50% - 74%)`: Triggered by 2 indicators (Automated tooling suspected).
  - `Low Confidence (20% - 49%)`: Triggered by 1 indicator (Likely human typo or transient retry).
  - `Unlikely / Benign (0% - 19%)`: Normal human interactive typing rhythm.

---

### 4. Compulsory Faculty Requirement: Timestamp Gap Timeline (`/timeline`)
- **Academic Requirement Compliance:**
  Faculty evaluation guidelines explicitly mandate inter-arrival time calculation:
  $$\Delta t = \text{Current Attempt Timestamp} - \text{Previous Attempt Timestamp}$$
- **Interactive Source IP Selector:**
  Dropdown dynamically populated with all detected attacking IPs with failed attempts.
- **Comprehensive Summary Statistics:**
  - Total Attempts Recorded
  - Evaluated Intervals Count ($n-1$)
  - Minimum Gap ($\min \Delta t$)
  - Maximum Gap ($\max \Delta t$)
  - Average Gap ($\text{avg } \Delta t$)
  - Rapid Retries Count ($\Delta t \le 2\text{s}$)
  - Jitter Standard Deviation ($\sigma_{\Delta t}$)
- **Pattern Verdict Banner:**
  Evaluates jitter and displays whether the pattern represents **Uniform Machine Timing** or **Variable Human Jitter**.
- **Detailed Timeline Table:**
  Every row displays the Attempt Number, Current Timestamp, Previous Timestamp, Time Gap in seconds, and Analytical Observation. Rows where $\Delta t \le 2\text{s}$ are highlighted in bold red with an alert badge.

---

### 5. Threat Risk Classification Matrix (`/risk`)
- **Three-Tier Explanatory Risk Framework:**
  - `HIGH RISK` (Threat Score $\ge 80$ or $\ge 6$ fails or rapid retries): Imminent brute-force breach risk.
  - `MEDIUM RISK` (Threat Score 40-79 or 3-5 fails or multi-user): Persistent unauthorized reconnaissance.
  - `LOW RISK` (Threat Score 1-39 or 1-2 fails): Benign user password mistyping.
- **Threat Scoring Engine:**
  Calculates numeric threat score based on failure volume ($10\times \text{fails}$), rapid retries ($+35$), multi-user spraying ($+40$), and root target targeting ($+15$).
- **Defensive Hardening Guidelines:**
  Provides step-by-step Linux commands for disabling Telnet daemons, enforcing SSH key authentication (`PasswordAuthentication no`), disabling root SSH logins (`PermitRootLogin no`), and configuring Linux firewall rules (`ufw deny`).

---

### 6. Security Audit Reports & CSV Export (`/reports`)
- **Audit Reports Management:**
  Scans the `reports/` directory and lists all timestamped `.txt` summary reports and `.csv` event exports.
- **In-Browser Report Viewer Modal:**
  Clicking the **"👁️ View"** button opens a dark terminal modal displaying the full formatted university report without leaving the page.
- **One-Click Download:**
  Clicking **"⬇️ Download"** triggers native browser download of any TXT or CSV audit file.
- **Live Report Generation:**
  Clicking **"Generate Fresh Audit Report"** invokes `monitor.sh --report` via safe subprocess execution and refreshes the table instantly.

---

## 6. Functional Header Controls

| Button | Action / Trigger | Backend Handler | Safety Guarantee |
| :--- | :--- | :--- | :--- |
| **🔄 Refresh** | Reloads dashboard state from disk | `window.location.reload()` | Non-destructive read. |
| **📥 Ingest Samples** | Runs bash parsers across all sample logs | `POST /api/actions/parse-all` | Strictly executes `monitor.sh --parse-all`. |
| **🧪 Run Tests** | Executes full 15-test automated verification suite | `POST /api/actions/run-tests` | Executes `tests/test_all.sh` and streams modal results. |
| **📝 Generate Report** | Generates timestamped TXT and CSV audit reports | `POST /api/actions/generate-report` | Executes `monitor.sh --report`. |
| **💾 Export CSV** | Streams current normalized event log as CSV | `GET /api/actions/export-csv` | Generates safe CSV stream with quoted fields. |

---

## 7. REST API Reference

All endpoints return standard JSON responses with appropriate HTTP status codes:

- `GET /api/metrics`
  Returns current dashboard counters (`total_events`, `successful_logins`, `failed_logins`, `ssh_events`, `telnet_events`, `unique_ips`, `suspicious_ips`, `high_risk_count`).
- `GET /api/events?service=SSH&status=FAILED&risk=HIGH&search=root`
  Returns filtered normalized log records with computed risk tiers and timestamps.
- `GET /api/charts`
  Returns formatted datasets for all 6 Chart.js charts.
- `GET /api/suspicious`
  Returns grouped suspicious IP records with 4-vector bot heuristics and confidence levels.
- `GET /api/timeline/<ip>`
  Returns inter-arrival timestamp gap calculation rows and statistical summary metrics ($\min, \max, \text{avg}, \sigma$) for the specified source IP.
- `GET /api/risk`
  Returns scored IP risk classification records sorted from High to Low tier.
- `GET /api/reports`
  Returns file metadata list of all generated audit reports in `reports/`.
- `GET /api/reports/view/<filename>`
  Safely streams text contents of an allowlisted report file for in-browser inspection.
- `GET /api/reports/download/<filename>`
  Triggers attachment download of the specified report file.
- `POST /api/actions/parse-all`
  Safely executes `monitor.sh --parse-all` to refresh `data/normalized_events.log`.
- `POST /api/actions/run-tests`
  Safely executes `tests/test_all.sh` to run the 15-test automated verification suite.
- `POST /api/actions/generate-report`
  Safely executes `monitor.sh --report` to create fresh TXT/CSV files in `reports/`.
- `GET /api/actions/export-csv`
  Streams normalized events directly to the browser as a downloadable CSV.

---

## 8. Security Design & Boundary Protection

1. **Localhost Binding Only:**
   The Flask server is hardcoded to listen strictly on `127.0.0.1:5000`. It will reject connections arriving from external network interfaces.
2. **Strict Allowlisted Subprocess Execution:**
   The web server never executes arbitrary shell commands from user inputs. The only shell commands permitted are strictly hardcoded to `monitor.sh --parse-all`, `monitor.sh --report`, and `tests/test_all.sh`.
3. **Path Traversal Prevention:**
   Report viewing and downloading endpoints use `os.path.basename()` and restrict extensions strictly to `.txt` and `.csv` inside the designated `reports/` folder.
4. **XSS & Log Neutralization:**
   All event strings rendered in HTML are safely escaped through Jinja2 templating or DOM `textContent` injection.

---

## 9. Academic Alignment (Bennett University CSET-213)

This project comprehensively addresses all evaluation rubrics from the course syllabus:

| Syllabus Rubric | Implementation in Project & Web UI | Marks Weight |
| :--- | :--- | :---: |
| **Log Ingestion & Parsing** | Modular parsing of OpenSSH (`/var/log/auth.log`, `journalctl`) and Telnet plaintext sessions into unified 8-field format. | 6 Marks |
| **Brute-Force & Bot Detection** | Sliding-window failure tracking ($\ge 2$ fails in 60s) with 4 bot indicators (rapid retries, frequency, uniform jitter, spraying). | 6 Marks |
| **Timestamp Gap Analysis** | Compulsory faculty formula ($\Delta t = t_i - t_{i-1}$) calculated with $\le 2\text{s}$ red highlighting and jitter math. | 6 Marks |
| **Risk Scoring & Audit Reports** | 3-tier risk matrix with clear algorithmic rationale; timestamped TXT and CSV export engines. | 6 Marks |
| **Presentation, Testing & UI** | 15/15 automated test suite passing (100%) plus enterprise-grade dark SOC web dashboard. | 6 Marks |
| **Total Marks** | **Comprehensive Full Marks Target (30 / 30)** | **30 Marks** |

---

## 10. Faculty Demonstration Script (Viva Voce)

1. **Start Dashboard:** Execute `run_web.bat` (Windows) or `python3 web_ui/app.py` (Linux). Open `http://127.0.0.1:5000`.
2. **Review Metrics:** Point out the 8 metric cards reflecting actual events from `data/normalized_events.log`.
3. **Show Protocol Breakdown:** Explain why Telnet events are flagged as inherently insecure (port 23 plaintext transmission).
4. **Demonstrate Filtering:** Navigate to `/monitoring`, search for `root`, filter by `FAILED` and `HIGH` risk.
5. **Show Bot Analysis:** Open `/suspicious`, explain the 4 heuristic vectors and why 2 failed attempts does not automatically convict an address as a bot.
6. **Walkthrough Faculty Timeline:** Open `/timeline`, select `10.0.2.88`, and point out the consecutive time differences ($\Delta t = 1\text{s}$), highlighting the red automated bot badges and uniform low jitter ($\sigma = 0.0\text{s}$).
7. **Run Tests Live:** Click the **"🧪 Run Tests"** button in the header navigation bar to demonstrate the 15 automated test cases passing live in front of the evaluator.
8. **Generate Audit Report:** Click **"📝 Generate Report"**, navigate to `/reports`, and click **"👁️ View"** to inspect the formal university audit summary.
