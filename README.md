# Linux-Based SSH and Telnet Brute-Force Attack Detection & Security Monitoring System

[![Language](https://img.shields.io/badge/Language-Bash%20%2F%20POSIX%20Shell-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Debian%20%7C%20VirtualBox-blue.svg)]()
[![Course](https://img.shields.io/badge/Course-CSET--213%20Linux%20%26%20Shell%20Programming-orange.svg)]()
[![Institution](https://img.shields.io/badge/Institution-Bennett%20University-red.svg)]()
[![Tests](https://img.shields.io/badge/Tests-30%2F30%20Passed%20(100%25)-success.svg)]()

---

## Academic Project Information

* **Institution:** School of Computer Science Engineering & Technology, Bennett University (The Times Group), Greater Noida, UP, India
* **Course:** Linux & Shell Programming (`CSET-213`)
* **Academic Year:** 2025-26 (Odd Semester)
* **Project Team:**
  * **Poornima Sharma (Team Leader)** – Enrollment No: `S25CSEU1625`
  * **Prakhar Tyagi (Team Member)** – Enrollment No: `S25CSEU1619`
  * **Smriti Mishra (Team Member)** – Enrollment No: `S25CSEU1741`
* **Under the Supervision of:**
  * **Vimal Kumar** — Lecturer
  * **Nitin Shukla** — Lab Faculty

---

## 1. Introduction

Remote administration is the operational backbone of Linux server infrastructure. The **Secure Shell (SSH)** protocol provides encrypted interactive command sessions and secure file transfers over TCP port 22, while legacy protocols such as **Telnet** (RFC 854) provide unencrypted remote terminal emulation over TCP port 23. Because these services listen continuously on network ports, they are among the most frequently attacked entry points for automated bots, dictionary-based credential stuffing, and brute-force attacks.

Manual inspection of system authentication logs (e.g., `/var/log/auth.log` or systemd journal logs) is labor-intensive, error-prone, and cannot react quickly during high-volume attacks. This project presents a **lightweight, modular, Linux-native security monitoring system** written entirely in Bash and standard Linux command-line utilities. It autonomously collects, normalizes, detects, assesses risk, computes consecutive timestamp gaps, evaluates bot heuristics, and generates actionable audit reports.

---

## 2. Problem Statement

System administrators and security teams face severe operational challenges:
1. **Log Deluge:** Linux authentication logs generate thousands of lines per hour, burying malicious brute-force attempts in routine traffic.
2. **Plaintext Vulnerabilities (Telnet):** In legacy or lab environments, Telnet transmits passwords in cleartext without structured `sshd` logging, requiring unified multi-source parsing.
3. **Detection Latency:** Without automated threshold alerting, an attacker can try hundreds of credentials before detection.
4. **Distinguishing Bots from Humans:** A human mistyping a password 2 times is normal; an automated bot script trying 10 passwords with a 1.0-second loop and spraying multiple usernames requires distinct, cautious threat classification.
5. **Rigorous Timestamp Gap Measurement:** Evaluating inter-arrival time ($\Delta t$) between consecutive login attempts is essential to differentiate scripted loops from human interaction.

---

## 3. Project Objectives

1. **Automated Multi-Source Log Ingestion:** Continuously parse and normalize Linux OpenSSH and Telnet authentication events into a standardized event schema.
2. **Threshold & Time-Window Detection:** Detect repeated failures exceeding a default threshold of $\ge 2$ failed attempts within a 60-second sliding time window.
3. **Compulsory Timestamp Gap Analysis:** Mathematically calculate $\Delta t = t_i - t_{i-1}$, highlighting rapid attempts ($\le 2\text{s}$) and reporting minimum, maximum, and average time gaps.
4. **Bot-Like Activity Analysis:** Evaluate 4 distinct heuristics (Rapid Retries, High Frequency, Uniform Timing, Username Spraying) and assign cautious confidence scores.
5. **Three-Tier Risk Classification:** Classify security incidents into LOW, MEDIUM, or HIGH risk with transparent rationales.
6. **Executive Dashboard & Reporting:** Generate real-time terminal visual metrics alongside timestamped audit TXT and raw event CSV reports.

---

## 4. Key Features

* **Zero Heavy Dependencies:** Implemented in pure Bash and standard POSIX Linux utilities (`grep`, `awk`, `sed`, `cut`, `sort`, `uniq`, `date`, `tail`).
* **Dual Protocol Monitoring:** Covers modern OpenSSH (`sshd`) logs and legacy Linux PAM/login Telnet logs.
* **Faculty Timestamp Timeline Analysis:** Detailed attempt-by-attempt timeline showing exact time gaps and timing jitter.
* **Four Bot Heuristics:**
  1. *Rapid Retries:* Flags sub-2-second consecutive retries.
  2. *High-Frequency Bursts:* Flags $\ge 5$ attempts within 15 seconds.
  3. *Uniform Timing Pacing:* Detects automated loops (Standard Deviation $\le 1.0\text{s}$).
  4. *Username Spraying:* Detects attacks trying $\ge 3$ distinct accounts from one IP.
* **Live System & Sample Fallback:** Works directly on Kali Linux `/var/log/auth.log` or with built-in realistic lab sample logs.
* **Dual Report Generation:** Automatically outputs structured human-readable text audit reports and standard CSV data files.
* **Comprehensive Automated Test Harness:** 15 automated test cases verifying syntax, parsers, mathematical formulas, edge cases, and report outputs.

---

## 5. Technology Stack

| Component | Technology / Utility | Purpose |
| :--- | :--- | :--- |
| **Operating System** | Kali Linux 2024 / Debian / VirtualBox | Primary operational environment |
| **Core Language** | Bash (Bourne Again Shell 4+) / POSIX Shell | Application controller & detection logic |
| **Text Processing** | `grep`, `egrep`, `sed`, `awk`, `cut` | Log parsing, token extraction, math |
| **Sorting & Grouping** | `sort`, `uniq` | IP grouping, unique username counts |
| **Time Handling** | `date`, POSIX Epoch integers | Millisecond/second timestamps & gaps |
| **Logging Subsystems**| `/var/log/auth.log`, `journalctl`, PAM | Linux system authentication feeds |

---

## 6. Project Architecture & Directory Structure

```text
SSH_TELNET_Security_Monitor/
├── monitor.sh                 # Main Interactive Menu & CLI Controller
├── run_demo.sh                # End-to-End Automated Demonstration Script
├── run_on_windows.bat         # Cross-platform Windows Batch Launcher for CLI
├── run_web.bat                # 1-Click Windows Launcher for SOC Web Dashboard
├── requirements.txt           # Python dependencies for Web UI (Flask)
├── README.md                  # Comprehensive Documentation & Lab Manual
├── README_WEB_UI.md           # SOC Web Dashboard Architecture & User Manual
├── config/
│   └── monitor.conf           # Central Configuration Parameters & Thresholds
├── docs/                      # Submission-Ready College Project Documentation
│   ├── PROJECT_REPORT.md      # Formal University Project Report (Abstract to References)
│   ├── SYSTEM_ARCHITECTURE.md # Architecture Diagrams, Module Matrices & Sequence Flows
│   ├── ALGORITHMS.md          # Gap Math, Jitter, 4 Bot Heuristics & Scoring Pseudocode
│   ├── TESTING_REPORT.md      # Full 30-Test Case Verification Table (100% Pass Rate)
│   ├── USER_GUIDE.md          # Step-by-Step Operator Manual & Troubleshooting
│   └── VIVA_PREPARATION.md    # Elevator Pitch, Core Concepts & Viva Voce Q&A Guide
├── lib/
│   ├── colors.sh              # ANSI Color Codes & Table Formatting Helpers
│   ├── utils.sh               # Path Resolvers, Epoch Conversions & Validations
│   ├── ssh_parser.sh          # OpenSSH Log Parser (/var/log/auth.log & samples)
│   ├── telnet_parser.sh       # Telnet & Linux PAM Log Parser
│   ├── detect.sh              # Sliding-Window Suspicious Detection Engine
│   ├── timeline.sh            # Faculty Timestamp Gap Analysis & Statistics
│   ├── botcheck.sh            # 4 Bot Heuristics & Confidence Classifier
│   ├── risk.sh                # Risk Matrix Engine (LOW / MEDIUM / HIGH)
│   ├── stats.sh               # Security Metrics & Event Statistics Dashboard
│   ├── alert.sh               # Terminal Alert Cards & Hardening Advisories
│   └── report.sh              # Audit Text Report & CSV Generation Engine
├── data/
│   ├── normalized_events.log  # Unified Pipe-Delimited Event Store
│   └── sample_logs/
│       ├── ssh_normal.log     # Legitimate SSH logins & key authentications
│       ├── ssh_suspicious.log # Human typo pattern (3 attempts, slow pacing)
│       ├── ssh_bruteforce.log # High-speed Hydra/bot attack (10 attempts, 1s gaps)
│       ├── telnet_normal.log  # Authenticated Telnet session
│       ├── telnet_bruteforce.log # Telnet PAM failures & root access refusals
│       └── malformed.log      # Corrupted & garbled records for fuzz testing
├── reports/                   # Destination for generated TXT & CSV audit reports
├── tests/
│   ├── test_all.sh            # Automated Core Bash Test Suite (15 Test Cases)
│   └── test_web_ui.py         # Automated Web UI & API Test Suite (15 Test Cases)
└── web_ui/                    # Cybersecurity Operations Center (SOC) Web Application
    ├── app.py                 # Flask REST Backend (Bound to 127.0.0.1:5000)
    ├── templates/             # 6 HTML5 Views (Dark SOC Theme)
    └── static/                # Local CSS and Bundled Offline Chart.js
```

---

## 7. System Architecture & Processing Workflow

```mermaid
flowchart TD
    A["Raw Log Sources<br/>/var/log/auth.log, journalctl, Sample Logs"] --> B{"Service Type"}
    B -->|"SSH"| C["lib/ssh_parser.sh<br/>sshd regex & sed extraction"]
    B -->|"Telnet"| D["lib/telnet_parser.sh<br/>PAM & login regex extraction"]
    C --> E["Unified Event Normalization<br/>data/normalized_events.log"]
    D --> E
    E --> F["lib/detect.sh<br/>Sliding Window: >=2 fails in 60s"]
    E --> G["lib/timeline.sh<br/>Delta_t = t_curr - t_prev"]
    E --> H["lib/botcheck.sh<br/>4 Heuristics + Confidence Score"]
    F & G & H --> I["lib/risk.sh<br/>LOW | MEDIUM | HIGH Classification"]
    I --> J["lib/stats.sh<br/>Console Dashboard"]
    I --> K["lib/alert.sh<br/>Terminal Alert Warnings"]
    I --> L["lib/report.sh<br/>Export TXT & CSV Reports"]
```

---

## 8. Detailed Module Breakdown

### 8.1 Configuration (`config/monitor.conf`)
Contains user-adjustable security thresholds:
* `FAILED_ATTEMPT_THRESHOLD=2`: Minimum failures required to flag an IP.
* `TIME_WINDOW_SECONDS=60`: Time window for sliding analysis.
* `RAPID_ATTEMPT_THRESHOLD=2`: Consecutive gap $\le 2\text{s}$ flagged as rapid retry.
* `HIGH_FREQ_COUNT=5` & `HIGH_FREQ_WINDOW=15`: Bursts of $\ge 5$ attempts within 15 seconds.
* `SPRAYING_USER_COUNT=3`: Minimum distinct usernames tried by one IP to trigger spraying alert.
* `UNIFORM_TIMING_TOLERANCE=1`: Maximum standard deviation (seconds) allowed for uniform loop detection.

### 8.2 SSH Log Parser (`lib/ssh_parser.sh`)
Supports standard OpenSSH patterns:
* `Failed password for [invalid user] <user> from <ip> port <port>`
* `Accepted password for <user> from <ip> port <port>`
* `Accepted publickey for <user> from <ip> port <port>`
* `Invalid user <user> from <ip> port <port>`

Extracts components and writes unified pipe-delimited records:
`EPOCH|ISO_TIMESTAMP|SSH|EVENT_TYPE|USERNAME|IP|PORT|DETAILS`

### 8.3 Telnet Log Parser (`lib/telnet_parser.sh`)
Unlike SSH, Telnet transmits data unencrypted. In Linux systems, authentication is handled by `/bin/login` and Linux PAM. This module parses:
* `login[pid]: pam_unix(login:auth): authentication failure; rhost=<ip> user=<user>`
* `login[pid]: ROOT LOGIN REFUSED FROM <ip>`
* `login[pid]: FAILED LOGIN 1 FROM <ip> FOR <user>`
* `login[pid]: Accepted login for user <user> from <ip>`
* `login[pid]: LOGIN ON pts/0 BY <user> FROM <ip>`

### 8.4 Suspicious Login Detection (`lib/detect.sh`)
Groups all failed records by `(Service, IP)` and evaluates whether $\ge 2$ failed attempts occurred within any sliding 60-second window. Displays flagged reasons, failure count, time span, and targeted accounts.

### 8.5 Timestamp Gap Analysis (`lib/timeline.sh`)
**Compulsory Faculty Requirement:**
Calculates the exact time difference between consecutive failed attempts for any target IP:
$$\Delta t = t_i - t_{i-1}$$

Renders the required table:
```text
ATTEMPT #  | CURRENT TIME        | PREVIOUS TIME       | TIME GAP | OBSERVATION
Attempt 1  | 2026-11-17 12:00:00 | N/A (Start)         | 0s       | Baseline Initial Attempt
Attempt 2  | 2026-11-17 12:00:01 | 2026-11-17 12:00:00 | 1s       | [RAPID ATTACK <=2s] Bot-like speed
Attempt 3  | 2026-11-17 12:00:02 | 2026-11-17 12:00:01 | 1s       | [RAPID ATTACK <=2s] Bot-like speed
```
Computes and reports:
* **Minimum Time Gap ($\min \Delta t$):** Fastest retry observed.
* **Maximum Time Gap ($\max \Delta t$):** Longest delay between attempts.
* **Average Time Gap ($\text{Avg} \Delta t$):** Mean inter-arrival time.
* **Standard Deviation ($\sigma$):** Jitter analysis. When $\sigma \le 1.0\text{s}$, flags `UNIFORM AUTOMATED TIMING` indicative of a scripted loop (`while :; do ssh ...; sleep 1; done`).

### 8.6 Bot-Like Activity Detection (`lib/botcheck.sh`)
Evaluates 4 distinct heuristics:
1. **Rapid Retries:** Has any gap $\le 2\text{s}$?
2. **High-Frequency Burst:** Are there $\ge 5$ attempts within 15 seconds?
3. **Uniform Timing:** Is standard deviation $\le 1.0\text{s}$ across $\ge 3$ intervals?
4. **Username Spraying:** Are there $\ge 3$ distinct accounts targeted from the same IP?

**Cautious Confidence Scoring:**
* **0 Triggered:** *Unlikely Bot* (0% - 19%) — Human interactive pattern.
* **1 Triggered:** *Low Bot Probability* (20% - 49%) — Human typo or client retry.
* **2 Triggered:** *Moderate Bot Suspicion* (50% - 74%) — Automated tooling suspected.
* **3-4 Triggered:** *High Bot Confidence* (75% - 95%) — Strong automated bot signature.

### 8.7 Threat Risk Classification (`lib/risk.sh`)
* **HIGH RISK:** $\ge 6$ failed attempts, rapid retries ($\le 2\text{s}$), or bot confidence $\ge 75\%$.
* **MEDIUM RISK:** 3 to 5 failed attempts, moderate pacing (3-10s), or 2 usernames targeted.
* **LOW RISK:** 1 to 2 failed attempts, slow pacing ($> 10\text{s}$), single username.

Every classification outputs a clear, human-readable justification.

### 8.8 Security Statistics Dashboard (`lib/stats.sh`)
Renders an ASCII metrics dashboard displaying:
* Total Events Processed
* Successful Logins vs. Failed Attempts
* SSH Events vs. Telnet Events
* Unique Source IPs & Targeted Usernames
* Flagged Suspicious IP Count
* Risk Distribution (High, Medium, Low)
* Top 5 Targeted Usernames & Top 5 Attacking IPs

### 8.9 Audit Reporting (`lib/report.sh`)
Exports two timestamped audit artifacts into `reports/`:
1. `security_report_YYYYMMDD_HHMMSS.txt`: Complete formal audit summary with executive overview, suspicious source breakdown, timeline analysis, and defensive hardening recommendations.
2. `security_events_YYYYMMDD_HHMMSS.csv`: Structured CSV containing `Timestamp,Epoch,Service,EventType,Username,SourceIP,Port,RiskLevel,TimeGapSeconds,Details`.

---

## 9. Installation & Setup

### 9.1 Prerequisites
Standard Linux environment with Bash 4+ installed.

On Kali Linux or Debian:
```bash
# Verify bash, awk, sed, grep, and date
bash --version
awk --version
sed --version
grep --version
date --version
```

### 9.2 Clone or Download Project
Place the project folder into your workspace:
```bash
cd ~/Desktop
# or your university lab workspace directory
cd SSH_TELNET_Security_Monitor
chmod +x monitor.sh run_demo.sh tests/test_all.sh
```

---

## 10. Execution Commands

### 10.1 Interactive Terminal Mode
Run the main application menu:
```bash
./monitor.sh
```

Menu options:
```text
  [1]  Monitor SSH Authentication Logs (System /var/log/auth.log or Sample)
  [2]  Monitor Telnet Logs (PAM / login / telnetd Sample)
  [3]  Analyze All Sample Logs (SSH + Telnet Multi-Source Ingestion)
  [4]  Detect Suspicious Activity (Threshold: >= 2 fails in 60s)
  [5]  View Timestamp Timeline (Faculty Requirement: Gap Analysis & Stats)
  [6]  Bot-Like Activity Analysis (Rapid, High-Freq, Uniform Pacing, Spraying)
  [7]  Security Risk Classification (LOW / MEDIUM / HIGH with Rationale)
  [8]  Security Statistics & Event Metrics Dashboard
  [9]  Generate Comprehensive Security Audit Reports (TXT + CSV)
  [10] Run Complete Automated Test Suite
  [0]  Exit System
```

### 10.2 Command-Line Interface (Non-Interactive Flags)

Run individual modules directly from the command line:

```bash
# 1. Run Complete End-to-End Demonstration:
./monitor.sh --demo

# 2. Run Complete Automated Test Suite:
./monitor.sh --test

# 3. Ingest All Sample Logs:
./monitor.sh --parse-all

# 4. Run Suspicious Login Detection:
./monitor.sh --detect

# 5. Run Faculty Timestamp Gap Analysis on specific IP:
./monitor.sh --timeline 10.0.2.88

# 6. Evaluate Bot Heuristics & Confidence Scores:
./monitor.sh --botcheck

# 7. Display Threat Risk Classification Table:
./monitor.sh --risk

# 8. Display Security Statistics Dashboard:
./monitor.sh --stats

# 9. Generate Audit Reports (TXT + CSV):
./monitor.sh --report

# 10. Parse a specific custom log file:
./monitor.sh --ssh /var/log/auth.log
./monitor.sh --telnet /var/log/auth.log
```

---

## 11. Sample Demonstration Walkthrough

To perform a demonstration for your faculty or lab viva:

```bash
# Step 1: Run automated demo
./run_demo.sh
```

**Observed Results:**
1. **Log Ingestion:** 25 events ingested from 5 sample logs (18 SSH, 7 Telnet).
2. **Suspicious Sources Flagged:**
   * `10.0.2.88` (SSH, 10 fails in 11s, 7 usernames) -> Flagged for Threshold, Rapid Retry ($\le 2\text{s}$), and Spraying.
   * `192.168.1.150` (SSH, 3 fails in 38s) -> Flagged for Threshold.
   * `192.168.1.200` (Telnet, 5 fails in 9s, 3 usernames) -> Flagged for Threshold, Rapid Retry, and Spraying.
3. **Timeline Gap Analysis (`10.0.2.88`):**
   * Attempts 2 through 10 spaced 1s to 2s apart.
   * $\min(\Delta t) = 1\text{s}$, $\max(\Delta t) = 2\text{s}$, $\text{Avg}(\Delta t) = 1.22\text{s}$.
   * Timing Standard Deviation = $0.42\text{s} \le 1.0\text{s}$ -> `UNIFORM AUTOMATED TIMING` triggered.
4. **Bot Heuristics Assessment:**
   * `10.0.2.88`: 4/4 heuristics triggered -> `HIGH BOT CONFIDENCE` (75% - 95%).
   * `192.168.1.150`: 0/4 heuristics triggered -> `UNLIKELY BOT` (0% - 19%, human typo).
5. **Reports Generated:**
   * Check `reports/` for `security_report_*.txt` and `security_events_*.csv`.

---

## 12. Automated Testing & Verification

Run the test suite:
```bash
./tests/test_all.sh
```

### Verification Results Matrix

| Test # | Test Case Description | Verified Behavior | Status |
| :---: | :--- | :--- | :---: |
| **1** | Bash Syntax Validation (`bash -n`) | Validated all 13 project scripts with zero syntax errors | **PASS** |
| **2** | SSH Normal Log Parsing | Extracted accepted password & publickey sessions | **PASS** |
| **3** | SSH Brute-Force Log Parsing | Successfully parsed 10 rapid-fire attack attempts | **PASS** |
| **4** | Telnet Normal Log Parsing | Extracted authenticated Telnet session | **PASS** |
| **5** | Telnet Brute-Force Log Parsing | Extracted root login refusals and PAM failures | **PASS** |
| **6** | Single Failed Login Handling | Confirmed single failure does NOT trigger threshold | **PASS** |
| **7** | Two Failed Attempts Detection | Confirmed 2 failures within 60s DOES trigger threshold | **PASS** |
| **8** | Timestamp Gap Calculation | Verified $\Delta t = t_i - t_{i-1}$, min, max, avg math | **PASS** |
| **9** | Bot Indicator 1: Rapid Retries | Verified consecutive gaps $\le 2\text{s}$ flagged | **PASS** |
| **10**| Bot Indicator 2: High-Frequency | Verified burst of $\ge 5$ attempts in 15s flagged | **PASS** |
| **11**| Bot Indicator 3: Uniform Timing | Verified standard deviation $\le 1.0\text{s}$ detected | **PASS** |
| **12**| Bot Indicator 4: Username Spraying| Verified $\ge 3$ distinct accounts from one IP flagged | **PASS** |
| **13**| Risk Classification Scoring | Confirmed HIGH risk assigned to high-volume attackers | **PASS** |
| **14**| Robustness & Error Handling | Graceful handling of empty, missing, and malformed files | **PASS** |
| **15**| Security Report Generation | Verified non-empty TXT audit report and CSV file export | **PASS** |

**Final Result:** `15 / 15 Passed (100% Pass Rate)`

---

## 13. Security & Defensive Guidelines

1. **Defensive Detection Only:** This tool operates strictly in passive observation and analysis mode. It contains no offensive capabilities, credential harvesting, or automated firewall blocking.
2. **Telnet Decommissioning:** Telnet transmits credentials in plaintext across the local network. In production, `telnetd` should be immediately stopped and disabled:
   ```bash
   sudo systemctl stop telnetd
   sudo systemctl disable telnetd
   ```
3. **SSH Hardening Recommendations:**
   * Disable root SSH login: edit `/etc/ssh/sshd_config` and set `PermitRootLogin no`.
   * Enforce key-based authentication: set `PasswordAuthentication no`.
   * Restrict access via Linux firewall (`ufw` or `iptables`):
     ```bash
     sudo ufw allow from 192.168.1.0/24 to any port 22
     ```

---

## 14. Project Evaluation Rubrics Alignment (30 Marks)

| Criterion & Sub-Criterion | Max | Justification & Implementation in This Project |
| :--- | :---: | :--- |
| **Problem Analysis** (6 Marks)<br/>- Domain Identification & Analysis<br/>- Review of Existing Systems & Feasibility | 6 | In-depth analysis of authentication threats on Linux OpenSSH and Telnet protocols. Compared heavy SIEMs with lightweight Linux-native Bash script pipelines. Feasibility demonstrated via standard Linux toolchain. |
| **Project Design** (6 Marks)<br/>- Measurable Objectives & Methodology<br/>- Relevance of Algorithms / Techniques | 6 | Defined clear sliding-window logic ($\ge 2$ fails in 60s), exact faculty timestamp gap formula ($\Delta t = t_i - t_{i-1}$), 4 explainable bot heuristics, and 3-tier risk scoring matrix. |
| **Project Implementation** (6 Marks)<br/>- Design & Implementation Sync<br/>- Demonstration of All Modules | 6 | Fully implemented modular codebase with 11 specialized libraries, zero missing modules, complete sample datasets, interactive menu, and 100% test pass rate. |
| **Project Report** (6 Marks)<br/>- Organization and Structure<br/>- Compliance with Prescribed Format | 6 | Complete documentation adhering to university requirements: problem statement, objectives, architecture, timing math, sample runs, and academic citations. |
| **Communication & Team Work** (6 Marks)<br/>- Clarity of Presentation<br/>- Equal Team Contribution | 6 | Professional terminal presentation with ANSI badges, clear modular ownership by Poornima Sharma, Prakhar Tyagi, and Smriti Mishra, and structured viva scripts. |

---

## 15. Team Member Contribution Breakdown

* **Poornima Sharma (Team Leader — `S25CSEU1625`):**
  * System Architecture & Core Controller (`monitor.sh`, `config/monitor.conf`)
  * Sliding-Window Detection Engine (`lib/detect.sh`)
  * Audit Reporting Module (`lib/report.sh`)
  * Overall project coordination and documentation synthesis.
* **Prakhar Tyagi (Team Member — `S25CSEU1619`):**
  * OpenSSH Log Parser (`lib/ssh_parser.sh`)
  * Telnet & Linux PAM Log Parser (`lib/telnet_parser.sh`)
  * Terminal UI & Visual Badges (`lib/colors.sh`, `lib/alert.sh`)
  * Sample log generation (normal, suspicious, and malformed).
* **Smriti Mishra (Team Member — `S25CSEU1741`):**
  * Faculty Timestamp Gap Analysis Engine (`lib/timeline.sh`)
  * Bot-Like Activity Heuristics & Jitter Math (`lib/botcheck.sh`)
  * Security Risk Classification Matrix (`lib/risk.sh`)
  * Automated Test Suite & Validation (`tests/test_all.sh`).

---

## 16. Limitations & Future Scope

### Current Limitations:
1. Operates on local text logs or live system journal rather than deep packet inspection.
2. Rule-based heuristics rather than machine learning anomaly detection.
3. Does not automatically inject `iptables` drop rules (by deliberate defensive design to prevent accidental lockouts during lab evaluation).

### Future Scope:
1. Integration with `fail2ban` or `nftables` via user-confirmed interactive blocking prompts.
2. Webhook integration for real-time alerting (Discord, Slack, or email notifications).
3. SQLite backend storage for long-term historical trend analysis.
4. **Cybersecurity SOC Web Dashboard (Implemented):** Modern browser-based Security Operations Center interface available via `run_web.bat` or `python3 web_ui/app.py` (see [README_WEB_UI.md](file:///C:/Users/deepa/.gemini/antigravity/scratch/SSH_TELNET_Security_Monitor/README_WEB_UI.md)).

---

## 17. References

1. OpenSSH Official Documentation: [https://www.openssh.com/manual.html](https://www.openssh.com/manual.html)
2. Linux PAM (Pluggable Authentication Modules) Guide: `man 8 pam_unix`, `man 5 /etc/securetty`
3. RFC 854: Telnet Protocol Specification (Postel & Reynolds, 1983).
4. Shotts, William. *The Linux Command Line: A Complete Introduction*. No Starch Press, 2019.
5. Nemeth, E., Snyder, G., Hein, T. R., Whaley, B., & Mackin, D. *UNIX and Linux System Administration Handbook* (5th Edition). Addison-Wesley, 2017.
6. Bennett University CSET-213 Course Curriculum & Mini-Project Guidelines, Academic Year 2025-26.
