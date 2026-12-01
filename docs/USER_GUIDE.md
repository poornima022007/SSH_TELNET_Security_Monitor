# DEFENSE-SOC USER MANUAL & OPERATIONS GUIDE
## Linux-Based SSH and Telnet Security Monitoring System
**Course:** CSET-213: Linux & Shell Programming | Bennett University  

---

## 1. System Requirements & Prerequisites

The software can be operated in two modes:
1. **Interactive Terminal CLI (`monitor.sh`):** Requires any Linux distribution (Kali Linux, Ubuntu, Debian, CentOS) or Windows with WSL, BusyBox, or Git Bash.
2. **Cybersecurity SOC Web Dashboard (`web_ui/`):** Requires Python 3.8+ with `Flask>=3.0.0` and any modern web browser (Chrome, Edge, Firefox).

---

## 2. Installation & Quick Start

### 2.1 On Windows Workstations (Host Machine)
1. Navigate to the project root directory:
   ```cmd
   cd C:\Users\<Username>\...\SSH_TELNET_Security_Monitor
   ```
2. **Start the Web Dashboard:**
   Double-click **`run_web.bat`** or run:
   ```cmd
   run_web.bat
   ```
   *The launcher will detect the portable Python runtime or system Python, verify dependencies, bind to `http://127.0.0.1:5000`, and open your default web browser automatically.*

3. **Start the Terminal CLI (Windows):**
   Double-click **`run_on_windows.bat`** or run:
   ```cmd
   run_on_windows.bat
   ```

---

### 2.2 On Linux / Kali Linux / VirtualBox
1. Open a terminal in the project directory:
   ```bash
   cd SSH_TELNET_Security_Monitor
   ```
2. Make scripts executable:
   ```bash
   chmod +x monitor.sh tests/test_all.sh run_demo.sh
   ```
3. Install Python dependencies (for Web Dashboard):
   ```bash
   pip3 install -r requirements.txt
   ```
4. **Launch Web SOC Dashboard:**
   ```bash
   python3 web_ui/app.py
   ```
   *Open your browser and navigate to `http://127.0.0.1:5000`.*

5. **Launch Terminal CLI:**
   ```bash
   ./monitor.sh
   ```

---

## 3. Web Dashboard Navigation Guide

### Page 1: Dashboard Overview (`/`)
* **8 Top KPI Cards:** View real-time counters for Total Events, Successful Logins (Green), Failed Attempts (Red), SSH Sessions (Blue), Telnet Logins (Yellow), Unique IPs, Suspicious IPs, and High-Risk Threats.
* **6 Interactive Visual Charts:**
  * *Status Breakdown:* Success vs. Failure ratio.
  * *Protocol Distribution:* SSH vs. Telnet activity.
  * *Risk Tiers:* High / Medium / Low risk counts.
  * *Traffic Over Time:* Chronological line graph of login frequency.
  * *Top Attacking IPs:* Bar chart ranking repeat offending addresses.
  * *Top Targeted Accounts:* Bar chart showing attacked usernames.
* **Incident Alert Feed:** Immediate notification cards for high-risk IPs.

### Page 2: Live Monitoring Feed (`/monitoring`)
* **Real-Time Stream:** Displays all records from `data/normalized_events.log`.
* **Multi-Filter Controls:**
  * *Search Box:* Instant text search across IP, username, protocol, or error details.
  * *Protocol Filter:* Filter by `SSH Only` or `Telnet Only`.
  * *Auth Status Filter:* Filter by `Success Only` or `Failed Only`.
  * *Risk Tier Filter:* Filter by `High Risk`, `Medium Risk`, or `Low Risk`.
  * *Reset Button:* Clears all active filters.

### Page 3: Suspicious Activity & Bot Detection (`/suspicious`)
* Displays source IPs exceeding the detection threshold ($\ge 2$ failed attempts in 60s).
* Shows the **4 Heuristic Attack Vectors** for each IP:
  1. *Rapid Retries ($\le 2\text{s}$)*: Automated bot pacing.
  2. *High-Frequency Burst*: Burst of $\ge 5$ attempts within 15 seconds.
  3. *Uniform Timing Jitter*: Machine loop indicator ($\sigma \le 1.0\text{s}$).
  4. *Username Spraying*: Multi-account dictionary sweep ($\ge 3$ usernames).
* Displays calibrated **Bot Confidence Rating** (High / Moderate / Low / Benign).
* Provides a direct button to inspect the **Faculty Timestamp Timeline**.

### Page 4: Timestamp Gap Analysis (`/timeline`) — Faculty Requirement
* **IP Dropdown Selector:** Choose any offending IP address (e.g., `10.0.2.88`).
* **Summary Stats Cards:** Evaluated Intervals, Minimum Gap ($\min \Delta t$), Maximum Gap ($\max \Delta t$), Average Gap ($\text{avg } \Delta t$), Rapid Retries Count, and Standard Deviation Jitter ($\sigma$).
* **Pattern Verdict Banner:** Declares whether timing indicates a **Uniform Machine Loop** or **Variable Human Jitter**.
* **Attempt-by-Attempt Table:**
  * Displays: Attempt #, Current Timestamp, Previous Timestamp, Time Gap ($\Delta t$), and Observation.
  * Rows with $\Delta t \le 2\text{s}$ are highlighted in **bold red** with an alert badge.

### Page 5: Risk Classification Matrix (`/risk`)
* Explains the three risk tiers:
  * **HIGH RISK:** $\ge 6$ fails, threat score $\ge 80$, or rapid retries.
  * **MEDIUM RISK:** 3–5 fails, threat score $\ge 40$, or multiple targeted accounts.
  * **LOW RISK:** 1–2 fails, isolated typos.
* Lists all offending IPs with calculated Threat Score (0–100) and targeted usernames.
* **Defensive Hardening Guidelines:** Step-by-step Linux commands to disable Telnet, enforce SSH keys, disallow root logins, and apply firewall drop rules.

### Page 6: Audit Reports Manager (`/reports`)
* Displays all generated audit reports in the `reports/` folder.
* **👁️ View Button:** Opens an in-browser modal displaying the full formatted university report.
* **⬇️ Download Button:** Triggers direct browser download of the TXT or CSV file.
* **Generate Fresh Audit Report:** Runs `monitor.sh --report` and updates the table.

---

## 4. Header Action Controls

Located on the top-right of every dashboard page:
* **🔄 Refresh:** Reloads current metrics from disk.
* **📥 Ingest Samples:** Invokes `monitor.sh --parse-all` to re-parse all sample logs into the database.
* **🧪 Run Tests:** Runs the 15-test automated verification suite and streams terminal results into a modal.
* **📝 Generate Report:** Generates timestamped TXT and CSV audit files in `reports/`.
* **💾 Export CSV:** Streams the active normalized event database directly as an RFC 4180 CSV file download.

---

## 5. Troubleshooting & FAQ

### Q1: The browser shows "This site can’t be reached" (Connection Refused).
* **Cause:** The Flask server is not running.
* **Fix:** Run `run_web.bat` (Windows) or `python3 web_ui/app.py` (Linux). Ensure the terminal displays: `Access URL : http://127.0.0.1:5000`.

### Q2: Port 5000 is already in use by another service.
* **Cause:** Another local development server or AirPlay receiver is utilizing port 5000.
* **Fix:** Open `web_ui/app.py` and change line 757: `port = 5000` to `port = 5050`. Save and restart.

### Q3: How do I run the project without opening the Web UI?
* **Answer:** Use the interactive Bash CLI:
  ```bash
  ./monitor.sh
  ```
  Or run non-interactive command-line flags:
  ```bash
  ./monitor.sh --demo
  ./monitor.sh --timeline 10.0.2.88
  ./monitor.sh --stats
  ./monitor.sh --report
  ```

### Q4: Are my real server authentication logs modified?
* **Answer:** **No.** The system operates in strict read-only mode. It reads `/var/log/auth.log` or controlled sample files and outputs normalized records exclusively into `data/normalized_events.log`.
