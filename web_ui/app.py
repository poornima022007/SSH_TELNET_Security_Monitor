#!/usr/bin/env python3
"""
Linux-Based SSH and Telnet Security Monitoring System
Web UI Backend (Flask) - Security Operations Center (SOC) Dashboard
Author: Antigravity Autonomous Security Developer
Bennett University | CSET-213 Linux & Shell Programming Mini-Project
"""

import os
import sys
import math
import subprocess
from datetime import datetime
from flask import (
    Flask, render_template, jsonify, request,
    send_from_directory, abort, Response
)

# Base Paths
WEB_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(WEB_DIR)
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports")
NORMALIZED_LOG = os.path.join(DATA_DIR, "normalized_events.log")
SAMPLE_LOGS_DIR = os.path.join(DATA_DIR, "sample_logs")

app = Flask(
    __name__,
    template_folder=os.path.join(WEB_DIR, "templates"),
    static_folder=os.path.join(WEB_DIR, "static")
)
app.config["SECRET_KEY"] = "antigravity-soc-secure-key-cset213"

# Ensure directories exist
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)


# ------------------------------------------------------------------------------
# Helper Utilities & Log Readers
# ------------------------------------------------------------------------------
def get_bash_command():
    """Find available bash executable across Windows and Linux in portable priority."""
    import shutil

    # 1. Environment variable override
    env_bash = os.environ.get("BASH_PATH")
    if env_bash and os.path.exists(env_bash):
        return env_bash

    # 2. PATH bash or sh
    which_bash = shutil.which("bash") or shutil.which("sh")
    if which_bash:
        return which_bash

    # 3. Dynamic User Profile antigravity bin
    user_profile = os.environ.get("USERPROFILE", "")
    if user_profile:
        user_bin_bash = os.path.join(user_profile, ".gemini", "antigravity", "bin", "bash.exe")
        if os.path.exists(user_bin_bash):
            return user_bin_bash

    # 4. Standard Git Bash installation locations
    git_paths = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Git\bin\bash.exe")
    ]
    for gp in git_paths:
        if os.path.exists(gp):
            return gp

    return "bash"


def execute_project_script(script_args):
    """Safely executes an allowlisted project bash command."""
    bash_bin = get_bash_command()
    cmd = [bash_bin] + script_args
    try:
        proc = subprocess.run(
            cmd,
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            timeout=45
        )
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as e:
        return 1, "", str(e)


def parse_normalized_events():
    """Reads and parses normalized_events.log into structured event dicts."""
    events = []
    if not os.path.exists(NORMALIZED_LOG) or os.path.getsize(NORMALIZED_LOG) == 0:
        return events

    with open(NORMALIZED_LOG, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("|")
            if len(parts) >= 8:
                try:
                    epoch = int(parts[0])
                except ValueError:
                    epoch = 0
                events.append({
                    "epoch": epoch,
                    "timestamp": parts[1],
                    "service": parts[2].upper(),
                    "status": parts[3].upper(),
                    "username": parts[4],
                    "ip": parts[5],
                    "port": parts[6],
                    "details": parts[7]
                })
    return events


def calculate_ip_risk(ip, events_for_ip):
    """
    Consistent Risk Classification Matrix matching lib/risk.sh:
    - HIGH: fails >= 6, score >= 80, or rapid retries (<= 2s)
    - MEDIUM: fails >= 3, score >= 40, or 2 usernames
    - LOW: fails 1-2, slow pacing, single username
    """
    failed_attempts = [e for e in events_for_ip if e["status"] == "FAILED"]
    total_fails = len(failed_attempts)
    if total_fails == 0:
        return "LOW", 0, "No failed authentication events recorded."

    # Sort chronologically
    failed_attempts.sort(key=lambda x: x["epoch"])

    unique_users = list(set(e["username"] for e in failed_attempts))
    user_count = len(unique_users)
    has_root = any(u.lower() in ["root", "admin", "administrator", "oracle"] for u in unique_users)

    # Count rapid retries (<= 2s)
    rapid_count = 0
    for i in range(1, len(failed_attempts)):
        gap = failed_attempts[i]["epoch"] - failed_attempts[i - 1]["epoch"]
        if gap <= 2:
            rapid_count += 1

    # Score calculation
    score = total_fails * 10
    if rapid_count > 0:
        score += 35
    if user_count >= 3:
        score += 40
    if has_root:
        score += 15

    if total_fails >= 6 or score >= 80 or rapid_count >= 2:
        level = "HIGH"
        explanation = "High-volume brute-force activity with rapid retries (<=2s) or aggressive credential attacks."
    elif total_fails >= 3 or score >= 40 or user_count >= 2:
        level = "MEDIUM"
        explanation = "Persistent failures exceeding baseline threshold with multiple attempts or sensitive account targets."
    else:
        level = "LOW"
        explanation = "Isolated failure count (1-2 attempts) consistent with benign user typos or misconfigurations."

    return level, score, explanation


def evaluate_ip_bot_indicators(ip, events_for_ip):
    """
    Consistent Bot Heuristics matching lib/botcheck.sh:
    1. Rapid Retries (gap <= 2s)
    2. High Frequency Burst (>= 5 in 15s)
    3. Uniform Machine Timing (StdDev <= 1.0s across >= 3 intervals)
    4. Username Spraying (>= 3 distinct usernames from same IP)
    """
    failed_attempts = [e for e in events_for_ip if e["status"] == "FAILED"]
    total_fails = len(failed_attempts)
    if total_fails < 1:
        return None

    failed_attempts.sort(key=lambda x: x["epoch"])
    epochs = [e["epoch"] for e in failed_attempts]

    # 1. Rapid retries
    gaps = []
    rapid_cnt = 0
    for i in range(1, len(epochs)):
        g = epochs[i] - epochs[i - 1]
        gaps.append(g)
        if g <= 2:
            rapid_cnt += 1
    ind_rapid = rapid_cnt > 0

    # 2. High Frequency
    ind_hf = False
    for i in range(len(epochs)):
        burst = 1
        for j in range(i + 1, len(epochs)):
            if epochs[j] - epochs[i] <= 15:
                burst += 1
        if burst >= 5:
            ind_hf = True
            break

    # 3. Uniform Timing Jitter
    ind_uniform = False
    std_dev = 0.0
    if len(gaps) >= 3:
        avg = sum(gaps) / len(gaps)
        variance = sum((g - avg) ** 2 for g in gaps) / len(gaps)
        std_dev = math.sqrt(variance)
        if std_dev <= 1.0:
            ind_uniform = True

    # 4. Username Spraying
    unique_users = sorted(list(set(e["username"] for e in failed_attempts)))
    ind_spraying = len(unique_users) >= 3

    triggered_count = sum([ind_rapid, ind_hf, ind_uniform, ind_spraying])

    if triggered_count >= 3:
        conf_level = "High Confidence (75% - 95%)"
        conf_badge = "HIGH"
        verdict = "Strong automated attack signature (Automated Bot / Hydra / Script detected)"
    elif triggered_count == 2:
        conf_level = "Moderate Confidence (50% - 74%)"
        conf_badge = "MEDIUM"
        verdict = "Possible bot-like activity (Automated tooling suspected; warrants monitoring)"
    elif triggered_count == 1:
        conf_level = "Low Confidence (20% - 49%)"
        conf_badge = "LOW"
        verdict = "Weak automated indicator; likely human mistyping or transient client retry"
    else:
        conf_level = "Very Low / Benign (0% - 19%)"
        conf_badge = "UNLIKELY"
        verdict = "Normal human interactive pattern (Irregular pacing, single username)"

    min_gap = min(gaps) if gaps else 0
    max_gap = max(gaps) if gaps else 0
    avg_gap = round(sum(gaps) / len(gaps), 2) if gaps else 0

    return {
        "ip": ip,
        "total_fails": total_fails,
        "unique_users": unique_users,
        "user_count": len(unique_users),
        "intervals": len(gaps),
        "min_gap": min_gap,
        "max_gap": max_gap,
        "avg_gap": avg_gap,
        "std_dev": round(std_dev, 2),
        "rapid_count": rapid_cnt,
        "indicators": {
            "rapid_retries": {"triggered": ind_rapid, "evidence": f"{rapid_cnt} interval(s) <= 2s (Min: {min_gap}s)"},
            "high_frequency": {"triggered": ind_hf, "evidence": "Burst of >= 5 attempts in <= 15s" if ind_hf else "Within normal rate limits"},
            "uniform_timing": {"triggered": ind_uniform, "evidence": f"Machine loop detected (StdDev: {std_dev:.2f}s <= 1.0s)" if ind_uniform else f"Human variance (StdDev: {std_dev:.2f}s)"},
            "username_spraying": {"triggered": ind_spraying, "evidence": f"{len(unique_users)} users: [{', '.join(unique_users)}]" if ind_spraying else f"Targeted only {len(unique_users)} user(s)"}
        },
        "triggered_count": triggered_count,
        "confidence_level": conf_level,
        "confidence_badge": conf_badge,
        "verdict": verdict
    }


def compute_metrics():
    """Computes all core dashboard metric counters."""
    events = parse_normalized_events()
    total = len(events)
    success = sum(1 for e in events if e["status"] == "SUCCESS")
    failed = sum(1 for e in events if e["status"] == "FAILED")
    ssh = sum(1 for e in events if e["service"] == "SSH")
    telnet = sum(1 for e in events if e["service"] == "TELNET")

    unique_ips = len(set(e["ip"] for e in events if e["ip"]))
    unique_users = len(set(e["username"] for e in events if e["username"]))

    # Group by IP for failed attempts
    ip_groups = {}
    for e in events:
        ip = e["ip"]
        if ip:
            ip_groups.setdefault(ip, []).append(e)

    suspicious_ips = 0
    high_risk_count = 0
    med_risk_count = 0
    low_risk_count = 0

    for ip, ip_evs in ip_groups.items():
        failed_count = sum(1 for e in ip_evs if e["status"] == "FAILED")
        if failed_count >= 2:
            suspicious_ips += 1
        if failed_count > 0:
            risk_level, score, _ = calculate_ip_risk(ip, ip_evs)
            if risk_level == "HIGH":
                high_risk_count += 1
            elif risk_level == "MEDIUM":
                med_risk_count += 1
            else:
                low_risk_count += 1

    return {
        "total_events": total,
        "successful_logins": success,
        "failed_logins": failed,
        "ssh_events": ssh,
        "telnet_events": telnet,
        "unique_ips": unique_ips,
        "unique_users": unique_users,
        "suspicious_ips": suspicious_ips,
        "high_risk_count": high_risk_count,
        "medium_risk_count": med_risk_count,
        "low_risk_count": low_risk_count
    }


# ------------------------------------------------------------------------------
# Web Page Routes (HTML Views)
# ------------------------------------------------------------------------------
@app.route("/")
def index():
    """Dashboard Overview with SOC Metric Cards & Visual Charts."""
    metrics = compute_metrics()
    return render_template("index.html", active_page="dashboard", metrics=metrics)


@app.route("/monitoring")
def monitoring():
    """Real-time Security Event Log Table with Filters."""
    metrics = compute_metrics()
    return render_template("monitoring.html", active_page="monitoring", metrics=metrics)


@app.route("/suspicious")
def suspicious():
    """Suspicious Activity & Bot Indicators Analysis."""
    metrics = compute_metrics()
    return render_template("suspicious.html", active_page="suspicious", metrics=metrics)


@app.route("/timeline")
def timeline():
    """Faculty Requirement: Timestamp Gap Timeline Analysis."""
    metrics = compute_metrics()
    target_ip = request.args.get("ip", "")
    return render_template("timeline.html", active_page="timeline", metrics=metrics, target_ip=target_ip)


@app.route("/risk")
def risk():
    """Security Threat Risk Classification Matrix."""
    metrics = compute_metrics()
    return render_template("risk.html", active_page="risk", metrics=metrics)


@app.route("/reports")
def reports():
    """Audit Reports Management & Exporters."""
    metrics = compute_metrics()
    return render_template("reports.html", active_page="reports", metrics=metrics)


# ------------------------------------------------------------------------------
# REST API Endpoints (JSON)
# ------------------------------------------------------------------------------
@app.route("/api/metrics")
def api_metrics():
    """Returns real-time dashboard counters."""
    return jsonify(compute_metrics())


@app.route("/api/events")
def api_events():
    """Returns normalized events with optional server-side filtering."""
    events = parse_normalized_events()

    # Query filters
    service_filter = request.args.get("service", "").strip().upper()
    status_filter = request.args.get("status", "").strip().upper()
    risk_filter = request.args.get("risk", "").strip().upper()
    search = request.args.get("search", "").strip().lower()

    # Pre-index IP risks for fast lookup
    ip_groups = {}
    for e in events:
        ip_groups.setdefault(e["ip"], []).append(e)

    ip_risk_map = {}
    for ip, ip_evs in ip_groups.items():
        lvl, _, _ = calculate_ip_risk(ip, ip_evs)
        ip_risk_map[ip] = lvl

    filtered = []
    for e in events:
        e_risk = ip_risk_map.get(e["ip"], "LOW")
        e["risk"] = e_risk

        if service_filter and e["service"] != service_filter:
            continue
        if status_filter and e["status"] != status_filter:
            continue
        if risk_filter and e_risk != risk_filter:
            continue
        if search:
            blob = f"{e['ip']} {e['username']} {e['service']} {e['details']}".lower()
            if search not in blob:
                continue

        filtered.append(e)

    # Sort descending by epoch
    filtered.sort(key=lambda x: x["epoch"], reverse=True)

    return jsonify({
        "total": len(filtered),
        "grand_total": len(events),
        "events": filtered
    })


@app.route("/api/charts")
def api_charts():
    """Returns datasets formatted for Chart.js visual charts."""
    events = parse_normalized_events()
    metrics = compute_metrics()

    # 1. Status Doughnut
    status_chart = {
        "labels": ["Successful Logins", "Failed Attempts"],
        "data": [metrics["successful_logins"], metrics["failed_logins"]]
    }

    # 2. Service Doughnut
    service_chart = {
        "labels": ["SSH Protocol", "Telnet Protocol"],
        "data": [metrics["ssh_events"], metrics["telnet_events"]]
    }

    # 3. Risk Distribution Bar
    risk_chart = {
        "labels": ["High Risk", "Medium Risk", "Low Risk"],
        "data": [metrics["high_risk_count"], metrics["medium_risk_count"], metrics["low_risk_count"]]
    }

    # 4. Top Attacking IPs (Failed attempts)
    ip_fails = {}
    for e in events:
        if e["status"] == "FAILED" and e["ip"]:
            ip_fails[e["ip"]] = ip_fails.get(e["ip"], 0) + 1

    top_ips_sorted = sorted(ip_fails.items(), key=lambda x: x[1], reverse=True)[:6]
    top_ips_chart = {
        "labels": [item[0] for item in top_ips_sorted] if top_ips_sorted else ["None"],
        "data": [item[1] for item in top_ips_sorted] if top_ips_sorted else [0]
    }

    # 5. Top Targeted Usernames (Failed attempts)
    user_fails = {}
    for e in events:
        if e["status"] == "FAILED" and e["username"]:
            user_fails[e["username"]] = user_fails.get(e["username"], 0) + 1

    top_users_sorted = sorted(user_fails.items(), key=lambda x: x[1], reverse=True)[:6]
    top_users_chart = {
        "labels": [item[0] for item in top_users_sorted] if top_users_sorted else ["None"],
        "data": [item[1] for item in top_users_sorted] if top_users_sorted else [0]
    }

    # 6. Activity Timeline (Attempts over time)
    # Bucket events by hour or timestamp sequence
    time_series = {}
    sorted_events = sorted(events, key=lambda x: x["epoch"])
    for e in sorted_events:
        ts = e["timestamp"]
        # Format to YYYY-MM-DD HH:MM
        if len(ts) >= 16:
            bucket = ts[:16]
        else:
            bucket = ts
        time_series[bucket] = time_series.get(bucket, 0) + 1

    timeline_chart = {
        "labels": list(time_series.keys())[-12:] if time_series else ["No Data"],
        "data": list(time_series.values())[-12:] if time_series else [0]
    }

    return jsonify({
        "status": status_chart,
        "service": service_chart,
        "risk": risk_chart,
        "top_ips": top_ips_chart,
        "top_users": top_users_chart,
        "timeline": timeline_chart
    })


@app.route("/api/suspicious")
def api_suspicious():
    """Returns suspicious source IP analysis with bot indicators."""
    events = parse_normalized_events()
    ip_groups = {}
    for e in events:
        if e["ip"]:
            ip_groups.setdefault(e["ip"], []).append(e)

    results = []
    for ip, ip_evs in ip_groups.items():
        failed_evs = [e for e in ip_evs if e["status"] == "FAILED"]
        if len(failed_evs) >= 2:  # Threshold >= 2
            bot_data = evaluate_ip_bot_indicators(ip, ip_evs)
            risk_level, score, explanation = calculate_ip_risk(ip, ip_evs)

            failed_evs.sort(key=lambda x: x["epoch"])
            first_ep = failed_evs[0]["epoch"]
            last_ep = failed_evs[-1]["epoch"]
            span = last_ep - first_ep

            services = sorted(list(set(e["service"] for e in failed_evs)))

            results.append({
                "ip": ip,
                "services": services,
                "fail_count": len(failed_evs),
                "span_seconds": span,
                "risk_level": risk_level,
                "risk_score": score,
                "risk_explanation": explanation,
                "bot_analysis": bot_data
            })

    # Sort by fail_count descending
    results.sort(key=lambda x: x["fail_count"], reverse=True)
    return jsonify({"count": len(results), "sources": results})


@app.route("/api/timeline/<ip>")
def api_timeline(ip):
    """
    Compulsory Faculty Requirement: Timestamp Gap Analysis.
    Calculates Delta_t = t_i - t_{i-1} for a given source IP.
    """
    events = parse_normalized_events()
    failed_for_ip = [e for e in events if e["ip"] == ip and e["status"] == "FAILED"]

    if not failed_for_ip:
        return jsonify({"error": f"No failed attempts found for IP: {ip}", "intervals": 0, "attempts": []})

    failed_for_ip.sort(key=lambda x: x["epoch"])

    timeline_rows = []
    gaps = []
    rapid_cnt = 0
    prev_epoch = 0
    prev_iso = "N/A (Start)"

    for idx, e in enumerate(failed_for_ip, start=1):
        curr_epoch = e["epoch"]
        curr_iso = e["timestamp"]

        if idx == 1:
            timeline_rows.append({
                "attempt_num": 1,
                "current_time": curr_iso,
                "previous_time": prev_iso,
                "gap_seconds": 0,
                "is_rapid": False,
                "observation": "Baseline Initial Attempt"
            })
            prev_epoch = curr_epoch
            prev_iso = curr_iso
            continue

        gap = curr_epoch - prev_epoch
        gaps.append(gap)

        if gap <= 2:
            rapid_cnt += 1
            obs = "[RAPID ATTACK <=2s] Automated Bot Pacing"
            is_rapid = True
        elif gap <= 5:
            obs = "Fast retry pattern (3-5s)"
            is_rapid = False
        elif gap <= 15:
            obs = "Moderate interval (6-15s)"
            is_rapid = False
        else:
            obs = "Slow human pace (>15s)"
            is_rapid = False

        timeline_rows.append({
            "attempt_num": idx,
            "current_time": curr_iso,
            "previous_time": prev_iso,
            "gap_seconds": gap,
            "is_rapid": is_rapid,
            "observation": obs
        })

        prev_epoch = curr_epoch
        prev_iso = curr_iso

    # Calculate statistics
    min_gap = min(gaps) if gaps else 0
    max_gap = max(gaps) if gaps else 0
    avg_gap = round(sum(gaps) / len(gaps), 2) if gaps else 0
    std_dev = 0.0
    if len(gaps) >= 2:
        variance = sum((g - avg_gap) ** 2 for g in gaps) / len(gaps)
        std_dev = round(math.sqrt(variance), 2)

    is_uniform = len(gaps) >= 2 and std_dev <= 1.0

    return jsonify({
        "ip": ip,
        "total_attempts": len(failed_for_ip),
        "intervals": len(gaps),
        "min_gap": min_gap,
        "max_gap": max_gap,
        "avg_gap": avg_gap,
        "std_dev": std_dev,
        "rapid_count": rapid_cnt,
        "pattern": "UNIFORM MACHINE TIMING (Scripted Loop Detected)" if is_uniform else "Variable Jitter / Human Pacing",
        "is_uniform": is_uniform,
        "attempts": timeline_rows
    })


@app.route("/api/risk")
def api_risk():
    """Returns risk classification matrix for all source IPs."""
    events = parse_normalized_events()
    ip_groups = {}
    for e in events:
        if e["ip"]:
            ip_groups.setdefault(e["ip"], []).append(e)

    risk_list = []
    for ip, ip_evs in ip_groups.items():
        failed_count = sum(1 for e in ip_evs if e["status"] == "FAILED")
        if failed_count > 0:
            level, score, explanation = calculate_ip_risk(ip, ip_evs)
            users = sorted(list(set(e["username"] for e in ip_evs if e["status"] == "FAILED")))
            risk_list.append({
                "ip": ip,
                "fails": failed_count,
                "score": score,
                "level": level,
                "explanation": explanation,
                "targeted_users": users
            })

    # Sort HIGH -> MEDIUM -> LOW
    tier_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    risk_list.sort(key=lambda x: (tier_order.get(x["level"], 3), -x["fails"]))
    return jsonify({"sources": risk_list})


@app.route("/api/reports")
def api_reports():
    """Lists available audit reports in reports/ directory."""
    files = []
    if os.path.exists(REPORTS_DIR):
        for fname in sorted(os.listdir(REPORTS_DIR), reverse=True):
            fpath = os.path.join(REPORTS_DIR, fname)
            if os.path.isfile(fpath) and (fname.endswith(".txt") or fname.endswith(".csv")):
                stat = os.stat(fpath)
                files.append({
                    "filename": fname,
                    "size_bytes": stat.st_size,
                    "size_kb": round(stat.st_size / 1024, 2),
                    "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                    "type": "CSV" if fname.endswith(".csv") else "TXT"
                })
    return jsonify({"count": len(files), "reports": files})


@app.route("/api/reports/view/<filename>")
def api_reports_view(filename):
    """Safely retrieves the content of a generated report."""
    # Sanitize filename
    safe_name = os.path.basename(filename)
    if not (safe_name.endswith(".txt") or safe_name.endswith(".csv")):
        abort(400, "Invalid report format.")
    fpath = os.path.join(REPORTS_DIR, safe_name)
    if not os.path.exists(fpath):
        abort(404, "Report file not found.")

    with open(fpath, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()

    return jsonify({
        "filename": safe_name,
        "content": content,
        "type": "csv" if safe_name.endswith(".csv") else "txt"
    })


@app.route("/api/reports/download/<filename>")
def api_reports_download(filename):
    """Safely downloads an audit report file."""
    safe_name = os.path.basename(filename)
    if not (safe_name.endswith(".txt") or safe_name.endswith(".csv")):
        abort(400, "Invalid file requested.")
    return send_from_directory(REPORTS_DIR, safe_name, as_attachment=True)


# ------------------------------------------------------------------------------
# Action Endpoints (Safe Subprocess Execution)
# ------------------------------------------------------------------------------
@app.route("/api/actions/parse-all", methods=["POST"])
def action_parse_all():
    """Invokes existing Bash sample log parser to refresh normalized database."""
    code, stdout, stderr = execute_project_script(["monitor.sh", "--parse-all"])
    return jsonify({
        "success": (code == 0),
        "output": stdout if code == 0 else stderr,
        "message": "All sample authentication logs parsed successfully." if code == 0 else "Log parsing failed."
    })


@app.route("/api/actions/run-tests", methods=["POST"])
def action_run_tests():
    """Safely runs the full 15-test automated verification suite."""
    code, stdout, stderr = execute_project_script(["tests/test_all.sh"])
    return jsonify({
        "success": (code == 0),
        "output": stdout if stdout else stderr,
        "message": "All 15 automated security tests passed (100% Pass Rate)." if code == 0 else "Test suite reported errors."
    })


@app.route("/api/actions/generate-report", methods=["POST"])
def action_generate_report():
    """Generates fresh TXT and CSV audit reports using existing bash report engine."""
    code, stdout, stderr = execute_project_script(["monitor.sh", "--report"])
    return jsonify({
        "success": (code == 0),
        "output": stdout if code == 0 else stderr,
        "message": "Audit TXT and CSV reports generated successfully." if code == 0 else "Report generation failed."
    })


@app.route("/api/actions/export-csv")
def action_export_csv():
    """Exports and streams the current normalized event database as CSV."""
    events = parse_normalized_events()
    header = "Timestamp,Epoch,Service,EventType,Username,SourceIP,Port,Details\n"
    rows = []
    for e in events:
        row = f'"{e["timestamp"]}",{e["epoch"]},"{e["service"]}","{e["status"]}","{e["username"]}","{e["ip"]}","{e["port"]}","{e["details"]}"\n'
        rows.append(row)
    csv_data = header + "".join(rows)

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=normalized_security_events.csv"}
    )


# ------------------------------------------------------------------------------
# Main Application Launcher
# ------------------------------------------------------------------------------
if __name__ == "__main__":
    # If normalized events log is missing or empty, auto-ingest sample logs once
    if not os.path.exists(NORMALIZED_LOG) or os.path.getsize(NORMALIZED_LOG) == 0:
        print("[*] Initializing normalized database with sample logs...")
        execute_project_script(["monitor.sh", "--parse-all"])

    port = 5000
    host = "127.0.0.1"
    print(f"\n================================================================================")
    print(f"  CYBERSECURITY SOC WEB DASHBOARD ACTIVE")
    print(f"  Access URL : http://{host}:{port}")
    print(f"  Binding    : Localhost Only (Safe / Non-Exposed)")
    print(f"================================================================================\n")
    app.run(host=host, port=port, debug=False)
