# AUTOMATED TESTING & VERIFICATION REPORT
## Linux-Based SSH and Telnet Security Monitoring System
**Course:** CSET-213: Linux & Shell Programming | Bennett University  
**Execution Environment:** Windows 11 / Kali Linux VirtualBox  
**Automated Test Pass Rate:** **30 / 30 Tests (100% Pass Rate)**  

---

## 1. Executive Testing Summary

The project incorporates two independent, automated test suites ensuring complete test coverage across both the low-level Bash detection libraries and the Python Flask SOC Web Dashboard.

| Test Suite | Implementation File | Scope / Coverage | Test Cases | Passed | Failed | Success Rate |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **Suite 1: Bash Detection Core** | `tests/test_all.sh` | Shell syntax, log parsers, thresholding, timestamp math, 4 bot vectors, risk, reports | 15 | 15 | 0 | **100%** |
| **Suite 2: Web SOC Backend** | `tests/test_web_ui.py` | Flask views, REST APIs, JSON schemas, filters, path traversal security, CSV stream | 15 | 15 | 0 | **100%** |
| **Grand Total** | | **Complete End-to-End Test Harness** | **30** | **30** | **0** | **100%** |

---

## 2. Test Execution Commands

To replicate all automated test results on any evaluation machine:

### Running Suite 1: Core Bash Tests
```bash
# On Linux / Kali / VirtualBox:
bash tests/test_all.sh

# On Windows via Launcher:
run_on_windows.bat --test
```

### Running Suite 2: Web UI & REST API Tests
```bash
# On Linux / Kali / VirtualBox:
python3 tests/test_web_ui.py -v

# On Windows via Project Python:
python\python.exe tests\test_web_ui.py -v
```

---

## 3. Suite 1: Core Bash Test Suite Case Details (`tests/test_all.sh`)

| # | Test Case Description | Tested Functionality | Expected Result | Actual Result | Status |
| :-: | :--- | :--- | :--- | :--- | :---: |
| **1** | Bash Syntax Validation | `bash -n` on all 13 scripts (`monitor.sh`, 11 `lib/*.sh`, `test_all.sh`) | Zero syntax errors across all scripts | Clean validation, zero errors | **PASS** |
| **2** | SSH Normal Log Parsing | `parse_ssh_log()` on `data/sample_logs/ssh_normal.log` | $\ge 4$ events extracted; user `deepa` recorded | 4 events extracted, `deepa` found | **PASS** |
| **3** | SSH Brute-Force Extraction | `parse_ssh_log()` on `data/sample_logs/ssh_bruteforce.log` | $\ge 10$ events extracted; IP `10.0.2.88` recorded | 10 events extracted, `10.0.2.88` found | **PASS** |
| **4** | Telnet Normal Ingestion | `parse_telnet_log()` on `data/sample_logs/telnet_normal.log` | Normal login session identified with `SUCCESS` | Extracted `TELNET\|SUCCESS\|student` | **PASS** |
| **5** | Telnet Root Refusal & PAM | `parse_telnet_log()` on `data/sample_logs/telnet_bruteforce.log` | Root refusal and PAM failure extracted as `FAILED` | Extracted `TELNET\|FAILED\|root\|192.168.1.200` | **PASS** |
| **6** | Single Failed Login (Below Threshold) | `detect_suspicious_activity()` with 1 failed attempt | Single isolated typo must NOT be flagged | Output does not contain IP `192.168.1.99` | **PASS** |
| **7** | Two Failed Attempts (At Threshold) | `detect_suspicious_activity()` with 2 failed attempts within 60s | Threshold $\ge 2$ triggers suspicious flag | IP `192.168.1.150` flagged suspicious | **PASS** |
| **8** | Faculty Timestamp Gap Math | `analyze_timestamp_timeline()` on known timestamps: $t=1000, 1005, 1007$ | Gaps: $5\text{s}, 2\text{s}$; Min=$2\text{s}$, Max=$5\text{s}$, Avg=$3.50\text{s}$ | Min=$2\text{s}$, Max=$5\text{s}$, Avg=$3.50\text{s}$ matched | **PASS** |
| **9** | Bot Indicator 1: Rapid Retries | `evaluate_ip_bot_indicators()` with $\Delta t = 1\text{s}$ | Indicator 1 (Rapid Retries $\le 2\text{s}$) triggers | `1. Rapid Retries: TRIGGERED` | **PASS** |
| **10**| Bot Indicator 2: High Frequency | `evaluate_ip_bot_indicators()` with 6 attempts in 6 seconds | Indicator 2 (Burst $\ge 5$ in $\le 15\text{s}$) triggers | `2. High-Frequency: TRIGGERED` | **PASS** |
| **11**| Bot Indicator 3: Uniform Timing | `evaluate_ip_bot_indicators()` with 4 attempts spaced 1s apart | Jitter $\sigma = 0.0\text{s} \le 1.0\text{s}$ triggers uniform loop | `3. Uniform Timing: TRIGGERED` | **PASS** |
| **12**| Bot Indicator 4: User Spraying | `evaluate_ip_bot_indicators()` targeting `root`, `admin`, `oracle` | 3 distinct targeted usernames triggers spraying | `4. Username Spraying: TRIGGERED` | **PASS** |
| **13**| Risk Classification Scoring | `calculate_ip_risk()` with 8 failed attempts | High volume failures triggers `HIGH` risk tier | Classification returns `HIGH\|...` | **PASS** |
| **14**| Robustness & Missing Files | Non-existent file, empty file, and `malformed.log` | Graceful zero count, no script crash or stderr panic | Handled safely, 0 records returned | **PASS** |
| **15**| Security Audit Reports | `generate_security_reports()` | Non-empty `security_report_*.txt` & `security_events_*.csv` generated | TXT and CSV created and validated | **PASS** |

---

## 4. Suite 2: Web UI Test Suite Case Details (`tests/test_web_ui.py`)

| # | Test Case Description | Tested Route / Function | Expected Result | Actual Result | Status |
| :-: | :--- | :--- | :--- | :--- | :---: |
| **1** | Metric Counters Calculation | `compute_metrics()` | Returns valid integer dict of all 8 counters | All keys present, values non-negative | **PASS** |
| **2** | All 6 HTML View Routes | `GET /`, `/monitoring`, `/suspicious`, `/timeline`, `/risk`, `/reports` | HTTP 200 with valid `<!DOCTYPE html>` layout | HTTP 200 across all 6 pages | **PASS** |
| **3** | REST API: Metrics | `GET /api/metrics` | HTTP 200 with JSON summary statistics | HTTP 200, valid JSON schema | **PASS** |
| **4** | REST API: Event Filtering | `GET /api/events?service=SSH&status=FAILED` | HTTP 200 returning only filtered events | Strict filter matching, valid JSON | **PASS** |
| **5** | REST API: Visual Charts | `GET /api/charts` | HTTP 200 with 6 Chart.js datasets | All 6 chart datasets present | **PASS** |
| **6** | REST API: Bot Heuristics | `GET /api/suspicious` | HTTP 200 with evaluated bot sources | Valid sources list, bot heuristics present | **PASS** |
| **7** | REST API: Timeline Math | `GET /api/timeline/<ip>` | HTTP 200 with attempt timeline & statistics | Attempts list, min/max/avg gap present | **PASS** |
| **8** | REST API: Threat Risk | `GET /api/risk` | HTTP 200 with scored sources (High to Low) | Scored sources sorted by threat level | **PASS** |
| **9** | REST API: Audit Reports | `GET /api/reports` | HTTP 200 listing available TXT and CSV files | Valid file metadata array | **PASS** |
| **10**| Data Export: CSV Stream | `GET /api/actions/export-csv` | HTTP 200 with `Content-Type: text/csv` | Streams RFC 4180 CSV header & rows | **PASS** |
| **11**| Static Assets Availability | CSS (`style.css`), Chart.js, `dashboard.js`, `charts.js` | HTTP 200 for all 4 bundled assets | All static assets return HTTP 200 | **PASS** |
| **12**| Report View & Download | `GET /api/reports/view/<f>` & `/download/<f>` | HTTP 200 with valid content and attachment stream | Report preview and download verified | **PASS** |
| **13**| Path Traversal Defense | `GET /api/reports/view/../../etc/passwd` or `.exe` | Rejection with HTTP 400 or 404 error | Path traversal blocked, status 400/404 | **PASS** |
| **14**| Invalid IP Handling | `GET /api/timeline/192.0.2.254` (non-existent IP) | Graceful JSON error without HTTP 500 crash | Returns `{"error": "...", "intervals": 0}` | **PASS** |
| **15**| Empty Search Query | `GET /api/events?search=nonexistent_string` | HTTP 200 with empty array, no exception | Returns `{"total": 0, "events": []}` | **PASS** |

---

## 5. Verification Output Logs

### Core Bash Test Suite Output:
```text
================================================================================
  EXECUTING AUTOMATED SECURITY MONITOR TEST SUITE
================================================================================
1. Bash Syntax Validation (bash -n on all 13 scripts)             ... [ PASS ]
2. SSH Parser: Normal Log & Key Auth Extraction                   ... [ PASS ]
3. SSH Parser: Brute-Force Multi-Attempt Extraction               ... [ PASS ]
4. Telnet Parser: Normal Session & Authenticated Login            ... [ PASS ]
5. Telnet Parser: Root Refusal & PAM Failures                     ... [ PASS ]
6. Detection Engine: Single Failed Login (Below Threshold 2)      ... [ PASS ]
7. Detection Engine: Two Failed Attempts (Triggers Threshold)     ... [ PASS ]
8. Faculty Timeline: Exact Gap Formula & Min/Max/Avg Math         ... [ PASS ]
9. Bot Indicator 1: Rapid Retries (Delta_t <= 2s)                 ... [ PASS ]
10. Bot Indicator 2: High-Frequency Burst Detection               ... [ PASS ]
11. Bot Indicator 3: Uniform Machine Timing Pattern               ... [ PASS ]
12. Bot Indicator 4: Multi-User Spraying Detection                ... [ PASS ]
13. Risk Classification: Scoring & High Risk Assignment           ... [ PASS ]
14. Robustness: Empty Files, Missing Logs & Corrupt Records       ... [ PASS ]
15. Audit Reporting: TXT Summary & CSV Event Export               ... [ PASS ]
------------------------------------------------------------------------------------------------
Test Execution Summary: Total: 15 | Passed: 15 | Failed: 0
 ALL AUTOMATED TESTS COMPLETED SUCCESSFULLY (100% PASS RATE) 
```

### Python Web UI Test Suite Output:
```text
test_01_metrics_computation (__main__.WebUITestCase.test_01_metrics_computation) ... ok
test_02_html_routes (__main__.WebUITestCase.test_02_html_routes) ... ok
test_03_api_metrics (__main__.WebUITestCase.test_03_api_metrics) ... ok
test_04_api_events_and_filtering (__main__.WebUITestCase.test_04_api_events_and_filtering) ... ok
test_05_api_charts (__main__.WebUITestCase.test_05_api_charts) ... ok
test_06_api_suspicious (__main__.WebUITestCase.test_06_api_suspicious) ... ok
test_07_api_timeline (__main__.WebUITestCase.test_07_api_timeline) ... ok
test_08_api_risk (__main__.WebUITestCase.test_08_api_risk) ... ok
test_09_api_reports (__main__.WebUITestCase.test_09_api_reports) ... ok
test_10_api_actions_export_csv (__main__.WebUITestCase.test_10_api_actions_export_csv) ... ok
test_11_static_assets (__main__.WebUITestCase.test_11_static_assets) ... ok
test_12_reports_view_and_download (__main__.WebUITestCase.test_12_reports_view_and_download) ... ok
test_13_security_path_traversal_protection (__main__.WebUITestCase.test_13_security_path_traversal_protection) ... ok
test_14_timeline_invalid_or_missing_ip (__main__.WebUITestCase.test_14_timeline_invalid_or_missing_ip) ... ok
test_15_empty_search_filtering (__main__.WebUITestCase.test_15_empty_search_filtering) ... ok

----------------------------------------------------------------------
Ran 15 tests in 0.245s

OK
```
