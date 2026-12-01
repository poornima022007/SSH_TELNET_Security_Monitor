#!/bin/bash
# ==============================================================================
# tests/test_all.sh - Comprehensive Automated Test Harness (Portable POSIX/Bash)
# ==============================================================================

# Determine base paths
TEST_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "${TEST_DIR}/.." && pwd)"
export PROJECT_ROOT

# Source system libraries
# shellcheck source=config/monitor.conf
source "${PROJECT_ROOT}/config/monitor.conf"
# shellcheck source=lib/colors.sh
source "${PROJECT_ROOT}/lib/colors.sh"
# shellcheck source=lib/utils.sh
source "${PROJECT_ROOT}/lib/utils.sh"
# shellcheck source=lib/ssh_parser.sh
source "${PROJECT_ROOT}/lib/ssh_parser.sh"
# shellcheck source=lib/telnet_parser.sh
source "${PROJECT_ROOT}/lib/telnet_parser.sh"
# shellcheck source=lib/detect.sh
source "${PROJECT_ROOT}/lib/detect.sh"
# shellcheck source=lib/timeline.sh
source "${PROJECT_ROOT}/lib/timeline.sh"
# shellcheck source=lib/botcheck.sh
source "${PROJECT_ROOT}/lib/botcheck.sh"
# shellcheck source=lib/risk.sh
source "${PROJECT_ROOT}/lib/risk.sh"
# shellcheck source=lib/stats.sh
source "${PROJECT_ROOT}/lib/stats.sh"
# shellcheck source=lib/alert.sh
source "${PROJECT_ROOT}/lib/alert.sh"
# shellcheck source=lib/report.sh
source "${PROJECT_ROOT}/lib/report.sh"

TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

run_test() {
    local test_name="$1"
    local command="$2"
    TOTAL_TESTS=$((TOTAL_TESTS + 1))

    printf "%-65s ... " "$test_name"
    if eval "$command" >/dev/null 2>&1; then
        echo -e "${C_BRIGHT_GREEN}[ PASS ]${C_RESET}"
        PASSED_TESTS=$((PASSED_TESTS + 1))
    else
        echo -e "${C_BRIGHT_RED}[ FAIL ]${C_RESET}"
        FAILED_TESTS=$((FAILED_TESTS + 1))
    fi
}

print_banner "EXECUTING AUTOMATED SECURITY MONITOR TEST SUITE"

# ------------------------------------------------------------------------------
# Test 1: Bash Syntax Validation (bash -n) on all scripts
# ------------------------------------------------------------------------------
test_syntax_all() {
    local failed=0
    for s in \
        "${PROJECT_ROOT}/monitor.sh" \
        "${PROJECT_ROOT}/lib/colors.sh" \
        "${PROJECT_ROOT}/lib/utils.sh" \
        "${PROJECT_ROOT}/lib/ssh_parser.sh" \
        "${PROJECT_ROOT}/lib/telnet_parser.sh" \
        "${PROJECT_ROOT}/lib/detect.sh" \
        "${PROJECT_ROOT}/lib/timeline.sh" \
        "${PROJECT_ROOT}/lib/botcheck.sh" \
        "${PROJECT_ROOT}/lib/risk.sh" \
        "${PROJECT_ROOT}/lib/stats.sh" \
        "${PROJECT_ROOT}/lib/alert.sh" \
        "${PROJECT_ROOT}/lib/report.sh" \
        "${PROJECT_ROOT}/tests/test_all.sh"; do
        if ! bash -n "$s"; then
            failed=1
        fi
    done
    return "$failed"
}
run_test "1. Bash Syntax Validation (bash -n on all 13 scripts)" "test_syntax_all"

# ------------------------------------------------------------------------------
# Test 2: SSH Normal Log Parsing
# ------------------------------------------------------------------------------
test_ssh_normal() {
    clean_normalized_log
    local count
    count="$(parse_ssh_log "${PROJECT_ROOT}/data/sample_logs/ssh_normal.log" "append" | tail -n1)"
    [ "$count" -ge 4 ] && grep -q "deepa" "${PROJECT_ROOT}/data/normalized_events.log"
}
run_test "2. SSH Parser: Normal Log & Key Auth Extraction" "test_ssh_normal"

# ------------------------------------------------------------------------------
# Test 3: SSH Brute-Force Log Parsing
# ------------------------------------------------------------------------------
test_ssh_bruteforce() {
    clean_normalized_log
    local count
    count="$(parse_ssh_log "${PROJECT_ROOT}/data/sample_logs/ssh_bruteforce.log" "append" | tail -n1)"
    [ "$count" -ge 10 ] && grep -q "10.0.2.88" "${PROJECT_ROOT}/data/normalized_events.log"
}
run_test "3. SSH Parser: Brute-Force Multi-Attempt Extraction" "test_ssh_bruteforce"

# ------------------------------------------------------------------------------
# Test 4: Telnet Normal Log Parsing
# ------------------------------------------------------------------------------
test_telnet_normal() {
    clean_normalized_log
    local count
    count="$(parse_telnet_log "${PROJECT_ROOT}/data/sample_logs/telnet_normal.log" "append" | tail -n1)"
    [ "$count" -ge 1 ] && grep -q "TELNET|SUCCESS|student" "${PROJECT_ROOT}/data/normalized_events.log"
}
run_test "4. Telnet Parser: Normal Session & Authenticated Login" "test_telnet_normal"

# ------------------------------------------------------------------------------
# Test 5: Telnet Brute-Force Log Parsing
# ------------------------------------------------------------------------------
test_telnet_bruteforce() {
    clean_normalized_log
    local count
    count="$(parse_telnet_log "${PROJECT_ROOT}/data/sample_logs/telnet_bruteforce.log" "append" | tail -n1)"
    [ "$count" -ge 4 ] && grep -q "TELNET|FAILED|root|192.168.1.200" "${PROJECT_ROOT}/data/normalized_events.log"
}
run_test "5. Telnet Parser: Root Refusal & PAM Failures" "test_telnet_bruteforce"

# ------------------------------------------------------------------------------
# Test 6: Single Failed Login Handling (Below Threshold)
# ------------------------------------------------------------------------------
test_single_failed() {
    clean_normalized_log
    echo "1794897000|2026-11-17 10:00:00|SSH|FAILED|user1|192.168.1.99|22|Failed password" > "${PROJECT_ROOT}/data/normalized_events.log"
    local res
    res="$(detect_suspicious_activity)"
    ! echo "$res" | grep -q "192.168.1.99"
}
run_test "6. Detection Engine: Single Failed Login (Below Threshold 2)" "test_single_failed"

# ------------------------------------------------------------------------------
# Test 7: Two Failed Attempts Detection (At Threshold)
# ------------------------------------------------------------------------------
test_two_failed() {
    clean_normalized_log
    echo "1794897000|2026-11-17 10:00:00|SSH|FAILED|admin|192.168.1.150|22|Failed password" >> "${PROJECT_ROOT}/data/normalized_events.log"
    echo "1794897015|2026-11-17 10:00:15|SSH|FAILED|admin|192.168.1.150|22|Failed password" >> "${PROJECT_ROOT}/data/normalized_events.log"
    local res
    res="$(detect_suspicious_activity)"
    echo "$res" | grep -q "192.168.1.150"
}
run_test "7. Detection Engine: Two Failed Attempts (Triggers Threshold)" "test_two_failed"

# ------------------------------------------------------------------------------
# Test 8: Timestamp Gap Calculation Accuracy (Compulsory Faculty Req)
# ------------------------------------------------------------------------------
test_gap_calculation() {
    clean_normalized_log
    # Attempt 1: t=1000, Attempt 2: t=1005 (gap=5s), Attempt 3: t=1007 (gap=2s)
    echo "1000|2026-11-17 12:00:00|SSH|FAILED|root|10.0.0.1|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    echo "1005|2026-11-17 12:00:05|SSH|FAILED|root|10.0.0.1|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    echo "1007|2026-11-17 12:00:07|SSH|FAILED|root|10.0.0.1|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    local output
    output="$(analyze_timestamp_timeline "10.0.0.1")"
    echo "$output" | grep -q "Min.*2 seconds" && echo "$output" | grep -q "Max.*5 seconds" && echo "$output" | grep -q "Avg.*3.50 seconds"
}
run_test "8. Faculty Timeline: Exact Gap Formula & Min/Max/Avg Math" "test_gap_calculation"

# ------------------------------------------------------------------------------
# Test 9: Rapid Retries Detection (gap <= 2s)
# ------------------------------------------------------------------------------
test_rapid_retries() {
    clean_normalized_log
    echo "2000|2026-11-17 12:00:00|SSH|FAILED|root|10.0.2.88|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    echo "2001|2026-11-17 12:00:01|SSH|FAILED|admin|10.0.2.88|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    local out
    out="$(evaluate_ip_bot_indicators "10.0.2.88")"
    echo "$out" | grep "1. Rapid Retries" | grep -q "TRIGGERED"
}
run_test "9. Bot Indicator 1: Rapid Retries (Delta_t <= 2s)" "test_rapid_retries"

# ------------------------------------------------------------------------------
# Test 10: High-Frequency Attempt Detection (>= 5 in 15s)
# ------------------------------------------------------------------------------
test_high_frequency() {
    clean_normalized_log
    for i in 1 2 3 4 5 6; do
        echo "$((3000 + i))|2026-11-17 12:00:0${i}|SSH|FAILED|root|10.0.2.99|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    done
    local out
    out="$(evaluate_ip_bot_indicators "10.0.2.99")"
    echo "$out" | grep "2. High-Frequency" | grep -q "TRIGGERED"
}
run_test "10. Bot Indicator 2: High-Frequency Burst Detection" "test_high_frequency"

# ------------------------------------------------------------------------------
# Test 11: Uniform Timing Pattern Detection (Low Variance / Jitter)
# ------------------------------------------------------------------------------
test_uniform_timing() {
    clean_normalized_log
    # 4 attempts spaced exactly 1.0 second apart: gaps are 1s, 1s, 1s -> std dev = 0.0s
    echo "4000|2026-11-17 12:00:00|SSH|FAILED|root|10.0.2.77|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    echo "4001|2026-11-17 12:00:01|SSH|FAILED|root|10.0.2.77|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    echo "4002|2026-11-17 12:00:02|SSH|FAILED|root|10.0.2.77|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    echo "4003|2026-11-17 12:00:03|SSH|FAILED|root|10.0.2.77|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    local out
    out="$(evaluate_ip_bot_indicators "10.0.2.77")"
    echo "$out" | grep "3. Uniform Timing" | grep -q "TRIGGERED"
}
run_test "11. Bot Indicator 3: Uniform Machine Timing Pattern" "test_uniform_timing"

# ------------------------------------------------------------------------------
# Test 12: Username Spraying Detection (>= 3 distinct usernames)
# ------------------------------------------------------------------------------
test_username_spraying() {
    clean_normalized_log
    echo "5000|2026-11-17 12:00:00|SSH|FAILED|root|10.0.2.66|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    echo "5010|2026-11-17 12:00:10|SSH|FAILED|admin|10.0.2.66|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    echo "5020|2026-11-17 12:00:20|SSH|FAILED|oracle|10.0.2.66|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    local out
    out="$(evaluate_ip_bot_indicators "10.0.2.66")"
    echo "$out" | grep "4. Username Spraying" | grep -q "TRIGGERED"
}
run_test "12. Bot Indicator 4: Multi-User Spraying Detection" "test_username_spraying"

# ------------------------------------------------------------------------------
# Test 13: Risk Classification (Low, Medium, High)
# ------------------------------------------------------------------------------
test_risk_classification() {
    clean_normalized_log
    for i in 1 2 3 4 5 6 7 8; do
        echo "$((6000 + i))|2026-11-17 12:00:0${i}|SSH|FAILED|root|192.168.1.250|22|Failed" >> "${PROJECT_ROOT}/data/normalized_events.log"
    done
    local r_res
    r_res="$(calculate_ip_risk "192.168.1.250")"
    echo "$r_res" | grep -q "^HIGH|"
}
run_test "13. Risk Classification: Scoring & High Risk Assignment" "test_risk_classification"

# ------------------------------------------------------------------------------
# Test 14: Resilience Against Empty, Missing, and Malformed Files
# ------------------------------------------------------------------------------
test_error_handling() {
    # 1. Non-existent file
    parse_ssh_log "/tmp/non_existent_log_12345.log" "append" >/dev/null 2>&1
    # 2. Empty file
    local empty_file="${PROJECT_ROOT}/data/sample_logs/empty.log"
    : > "$empty_file"
    parse_ssh_log "$empty_file" "append" >/dev/null 2>&1
    rm -f "$empty_file"
    # 3. Malformed log parsing (should not crash)
    clean_normalized_log
    local out3
    out3="$(parse_ssh_log "${PROJECT_ROOT}/data/sample_logs/malformed.log" "append" | tail -n1)"
    [ "$out3" -eq 0 ]
}
run_test "14. Robustness: Empty Files, Missing Logs & Corrupt Records" "test_error_handling"

# ------------------------------------------------------------------------------
# Test 15: Security Report Generation (TXT and CSV)
# ------------------------------------------------------------------------------
test_report_generation() {
    parse_ssh_log "${PROJECT_ROOT}/data/sample_logs/ssh_suspicious.log" "overwrite" >/dev/null
    local out
    out="$(generate_security_reports)"
    local txt_file
    txt_file="$(echo "$out" | grep -o "[^ ]*security_report_[^ ]*\.txt" | head -n1)"
    local csv_file
    csv_file="$(echo "$out" | grep -o "[^ ]*security_events_[^ ]*\.csv" | head -n1)"

    [ -f "$txt_file" ] && [ -s "$txt_file" ] && [ -f "$csv_file" ] && [ -s "$csv_file" ]
}
run_test "15. Audit Reporting: TXT Summary & CSV Event Export" "test_report_generation"

echo "------------------------------------------------------------------------------------------------"
echo -e "${C_BOLD}Test Execution Summary:${C_RESET} Total: ${TOTAL_TESTS} | ${C_BRIGHT_GREEN}Passed: ${PASSED_TESTS}${C_RESET} | ${C_BRIGHT_RED}Failed: ${FAILED_TESTS}${C_RESET}"

if [ "$FAILED_TESTS" -eq 0 ]; then
    echo -e "${C_BG_GREEN}${C_BLACK}${C_BOLD} ALL AUTOMATED TESTS COMPLETED SUCCESSFULLY (100% PASS RATE) ${C_RESET}\n"
    exit 0
else
    echo -e "${C_BG_RED}${C_BRIGHT_WHITE}${C_BOLD} TESTS ENCOUNTERED FAILURES! ${C_RESET}\n"
    exit 1
fi
