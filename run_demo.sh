#!/bin/bash
# ==============================================================================
# run_demo.sh - Complete End-to-End Live Demonstration Script
# ==============================================================================
# Automatically demonstrates:
#   1. Ingestion of normal and brute-force SSH & Telnet logs
#   2. Suspicious threshold detection
#   3. Faculty-required timestamp gap analysis & average/min/max metrics
#   4. Bot-like heuristics evaluation with cautious confidence ratings
#   5. Risk classification table
#   6. Security statistics metrics dashboard
#   7. Real-time alert dispatch
#   8. Automated report generation (TXT + CSV)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

echo -e "\033[1;36m"
echo "================================================================================"
echo "    STARTING COMPREHENSIVE END-TO-END SECURITY MONITOR DEMONSTRATION"
echo "================================================================================"
echo -e "\033[0m"

# Step 1: Ingest All Sample Logs
echo -e "\n\033[1;33m[STEP 1/7] Ingesting multi-source authentication logs (SSH & Telnet)...\033[0m"
bash ./monitor.sh --parse-all

# Step 2: Run Suspicious Login Detection
echo -e "\n\033[1;33m[STEP 2/7] Running suspicious login detection engine (Threshold >= 2 fails)...\033[0m"
bash ./monitor.sh --detect

# Step 3: Run Compulsory Faculty Timestamp Gap Analysis
echo -e "\n\033[1;33m[STEP 3/7] Running compulsory faculty timestamp gap analysis (IP: 10.0.2.88)...\033[0m"
bash ./monitor.sh --timeline 10.0.2.88

# Step 4: Run Bot-Like Activity Analysis
echo -e "\n\033[1;33m[STEP 4/7] Running bot-like activity analysis (4 heuristics + confidence)...\033[0m"
bash ./monitor.sh --botcheck

# Step 5: Run Security Risk Classification
echo -e "\n\033[1;33m[STEP 5/7] Evaluating threat risk classifications (Low / Medium / High)...\033[0m"
bash ./monitor.sh --risk

# Step 6: Render Security Metrics Dashboard
echo -e "\n\033[1;33m[STEP 6/7] Rendering security event statistics dashboard...\033[0m"
bash ./monitor.sh --stats

# Step 7: Generate Security Audit Reports
echo -e "\n\033[1;33m[STEP 7/7] Generating timestamped TXT audit and CSV raw event reports...\033[0m"
bash ./monitor.sh --report

echo -e "\n\033[1;32m================================================================================"
echo "  DEMONSTRATION COMPLETED SUCCESSFULLY! CHECK 'reports/' FOR GENERATED FILES."
echo "================================================================================\033[0m"
