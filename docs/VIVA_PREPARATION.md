# VIVA VOCE & FACULTY EVALUATION PREPARATION GUIDE
## Linux-Based SSH and Telnet Security Monitoring System
**Course:** CSET-213: Linux & Shell Programming | Bennett University  
**Target Marks:** 30 / 30 Full Marks Target  

---

## 1. The 60-Second Elevator Pitch

> *"Good morning, Sir/Ma'am. Our project is a lightweight, Linux-native **SSH and Telnet Brute-Force Attack Detection and Security Monitoring System** designed for high-velocity authentication log analysis.*  
> *Traditional log inspection is manual, slow, and cannot measure attempt intervals. Our system ingests both modern OpenSSH logs and legacy Telnet PAM logs, normalizes them into an 8-field common schema, applies a sliding-window failure threshold of at least 2 attempts within 60 seconds, and mathematically calculates the exact inter-arrival time gaps between consecutive attempts—specifically highlighting rapid automated attempts where $\Delta t \le 2\text{ seconds}$.*  
> *Furthermore, we evaluate four independent bot heuristics—rapid pacing, high frequency, uniform machine timing jitter, and username spraying—to assign calibrated confidence ratings, classify risk into Low, Medium, or High tiers, and generate forensic audit reports. The core engine is built purely with standard Linux POSIX utilities (`awk`, `sed`, `grep`, `date`), and is visualized through an air-gapped, dark cybersecurity SOC web dashboard running locally on Flask and Chart.js."*

---

## 2. Core Concepts You Must Know for Viva

### 1. What is the difference between SSH and Telnet from a security standpoint?
* **SSH (Secure Shell, Port 22):** Operates using asymmetric cryptography (RSA, Ed25519) and symmetric ciphers (AES). All passwords, commands, and data are encrypted in transit. OpenSSH logs structured messages via `sshd` indicating whether password or public key authentication was used.
* **Telnet (RFC 854, Port 23):** Operates entirely in **plaintext**. Passwords and usernames are transmitted unencrypted across the network wire, vulnerable to packet sniffing (`tcpdump`, Wireshark). Telnet authenticates via the Linux PAM `login` binary rather than a standalone secure daemon.

### 2. What is PAM (Pluggable Authentication Modules)?
* PAM is the dynamic authentication framework in Linux (`/etc/pam.d/`). When services like OpenSSH or Telnet request authentication, PAM evaluates stacked modules: `pam_unix.so` (checks `/etc/shadow`), `pam_securetty.so` (refuses root login on insecure virtual terminals like Telnet), and `pam_nologin.so`.
* In our project, `lib/telnet_parser.sh` explicitly parses PAM failure strings: `pam_unix(login:auth): authentication failure` and `login[PID]: ROOT LOGIN REFUSED`.

### 3. What is the Timestamp Gap Analysis formula, and why is it important?
* **Faculty Requirement Formula:**
  $$\Delta t_i = t_i - t_{i-1} \quad \text{where } t \text{ is Unix epoch time in seconds}$$
* **Why it matters:** Human users take at least 3–10 seconds to read an "Access Denied" message and retype credentials. Automated bots (Hydra, Medusa, scripts) retry in $\le 2$ seconds or at rigid, fixed loop intervals (`sleep 1`). Calculating $\Delta t$ directly exposes automated machinery.

### 4. What is Jitter, and how do you calculate it?
* **Jitter** represents the variance or unpredictability in timing between consecutive events.
* We compute the **Standard Deviation ($\sigma_{\Delta t}$)** of the time gaps:
  $$\sigma_{\Delta t} = \sqrt{\frac{1}{N} \sum_{i=2}^n (\Delta t_i - \bar{\Delta t})^2}$$
* **Machine loops** have fixed sleep delays (e.g., gaps of 1s, 1s, 1s), resulting in $\sigma \le 1.0\text{s}$ (Low Jitter / Uniform Timing).
* **Human operators** produce irregular gaps (e.g., 4s, 12s, 7s), resulting in $\sigma > 3.0\text{s}$ (High Jitter / Variable).

### 5. What are the 4 Bot Heuristics evaluated by the system?
1. **Rapid Retries:** Any consecutive attempt gap $\le 2\text{ seconds}$.
2. **High Frequency:** A burst of $\ge 5$ attempts within 15 seconds.
3. **Uniform Machine Timing:** $\ge 3$ intervals with timing jitter standard deviation $\le 1.0\text{ second}$.
4. **Username Spraying:** Attempting $\ge 3$ distinct usernames from the identical source IP address.

### 6. Why not immediately label any failed login as a bot?
* Benign users frequently mistype passwords once or twice (isolated typos). Convicting every failure as a bot causes false positives and locks legitimate accounts. We require $\ge 2$ failed attempts within a 60-second window, and we use a calibrated confidence scoring system:
  * 3–4 indicators: **High Confidence (75%–95%)**
  * 2 indicators: **Moderate Confidence (50%–74%)**
  * 1 indicator: **Low Confidence (20%–49%)**
  * 0 indicators: **Unlikely / Benign (0%–19%)**

### 7. How does the Risk Classification engine work?
* Computes an algorithmic Threat Score $R \in [0, 100]$:
  $$R = \min(100, \, (\text{Fails} \times 10) + R_{\text{rapid}}(35) + R_{\text{spray}}(40) + R_{\text{root}}(15))$$
* **HIGH RISK:** $\ge 6$ fails, score $\ge 80$, or multiple rapid retries.
* **MEDIUM RISK:** 3–5 fails, score $\ge 40$, or multiple targeted accounts.
* **LOW RISK:** 1–2 fails, slow manual pacing.

---

## 3. High-Frequency Viva Questions & Concise Model Answers

#### Q1: "Why did you build the core engine in Bash rather than Python or Java?"
> **Answer:** *"Bash and standard POSIX shell tools (`awk`, `sed`, `grep`) are natively embedded into every Linux distribution with zero runtime overhead. In production security environments, monitoring agents must be extremely lightweight, instant to start, and run on minimal edge gateways without installing heavy interpreters or virtual environments."*

#### Q2: "What is your normalized log schema?"
> **Answer:** *"We use an 8-field pipe-delimited schema: `Epoch|Timestamp_ISO|Service|Status|Username|SourceIP|Port|Details`. Storing Epoch seconds at index 1 allows `awk` to perform instant subtraction for the timestamp gap $\Delta t = t_i - t_{i-1}$ without expensive date parsing loops."*

#### Q3: "How does your parser handle malformed or incomplete log lines?"
> **Answer:** *"Our parsers validate that lines match strict regexes (`sshd:` or `login:`) and contain extractable ISO/syslog timestamps. If a line is corrupted, missing fields, or contains malformed text, the parsing function discards it safely (`return 1`) without crashing or polluting the normalized database. This was verified in Test Case 14."*

#### Q4: "How does your web application communicate with the Bash scripts?"
> **Answer:** *"The Flask backend in `web_ui/app.py` acts as a read-only analyst bridge. It parses the normalized database directly for sub-millisecond API responses, and for active triggers (like 'Ingest Samples' or 'Run Tests'), it executes allowlisted subprocess commands (`monitor.sh --parse-all`, `tests/test_all.sh`) using Python's `subprocess.run()`. It enforces strict command allowlisting to prevent arbitrary command injection."*

#### Q5: "Is your web dashboard safe from path traversal attacks?"
> **Answer:** *"Yes. In `web_ui/app.py`, report viewing and downloading routes apply `os.path.basename()` to neutralize directory traversal sequences (`../../`) and enforce an allowlist restricting extensions strictly to `.txt` and `.csv`. Any attempt to request unauthorized files returns an HTTP 400 error."*

---

## 4. Step-by-Step Viva Demonstration Script

Follow these steps during your live presentation to faculty:

1. **Step 1: Show Clean Automated Verification (30 Seconds)**
   * Open terminal and run: `bash tests/test_all.sh` (or click **"🧪 Run Tests"** in the Web UI).
   * Point out: *"All 15 automated security tests pass with a 100% pass rate."*
2. **Step 2: Launch the Web SOC Dashboard**
   * Double-click `run_web.bat` (Windows) or execute `python3 web_ui/app.py` (Linux).
   * Browser opens to `http://127.0.0.1:5000`.
3. **Step 3: Explain the 8 Metric Cards & 6 Visual Charts**
   * Explain: *"These 8 KPI cards show real data from our normalized log. Notice the protocol breakdown: 17 SSH events and 8 Telnet events. The top attacking IP is 10.0.2.88."*
4. **Step 4: Demonstrate Live Filtering on `/monitoring`**
   * Navigate to **Live Monitoring**.
   * Type `root` in the search box.
   * Filter Protocol to `SSH Only` and Status to `Failed Only`.
   * Explain: *"The table updates instantaneously, filtering out non-matching records."*
5. **Step 5: Present the Compulsory Timestamp Gap Timeline (`/timeline`)**
   * Navigate to **Timestamp Timeline**.
   * Select `10.0.2.88` from the dropdown.
   * Point out to faculty:
     * Current Time minus Previous Time ($\Delta t = 1\text{s}$).
     * Red highlighting with **RAPID ATTACK $\le 2\text{s}$** badge.
     * Summary cards: Min Gap = 1s, Max Gap = 1s, Avg Gap = 1.00s.
     * Jitter Standard Deviation = **0.00s**, triggering the **UNIFORM MACHINE TIMING** banner!
6. **Step 6: Show Bot Analysis (`/suspicious`)**
   * Navigate to **Suspicious & Bots**.
   * Show that IP `10.0.2.88` triggered Rapid Retries, High-Frequency, and Uniform Timing, resulting in **High Confidence (75%–95%)**.
7. **Step 7: Generate and View Audit Report (`/reports`)**
   * Click **"Generate Fresh Audit Report"**.
   * Click the **"👁️ View"** button on the latest `.txt` report to show the formal university audit summary in the terminal modal.
   * Click **"💾 Download Normalized Events CSV"** to demonstrate raw forensic data export.
