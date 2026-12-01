#!/bin/bash
# ==============================================================================
# Linux-Based SSH and Telnet Brute-Force Attack Detection & Security Monitor
# Course: Linux & Shell Programming (CSET-213) | Bennett University
# Main Application Controller & Terminal User Interface
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export PROJECT_ROOT="$SCRIPT_DIR"

# Source Configuration
if [ -f "${SCRIPT_DIR}/config/monitor.conf" ]; then
    # shellcheck source=config/monitor.conf
    source "${SCRIPT_DIR}/config/monitor.conf"
fi

# Source Library Modules
# shellcheck source=lib/colors.sh
source "${SCRIPT_DIR}/lib/colors.sh"
# shellcheck source=lib/utils.sh
source "${SCRIPT_DIR}/lib/utils.sh"
# shellcheck source=lib/ssh_parser.sh
source "${SCRIPT_DIR}/lib/ssh_parser.sh"
# shellcheck source=lib/telnet_parser.sh
source "${SCRIPT_DIR}/lib/telnet_parser.sh"
# shellcheck source=lib/detect.sh
source "${SCRIPT_DIR}/lib/detect.sh"
# shellcheck source=lib/timeline.sh
source "${SCRIPT_DIR}/lib/timeline.sh"
# shellcheck source=lib/botcheck.sh
source "${SCRIPT_DIR}/lib/botcheck.sh"
# shellcheck source=lib/risk.sh
source "${SCRIPT_DIR}/lib/risk.sh"
# shellcheck source=lib/stats.sh
source "${SCRIPT_DIR}/lib/stats.sh"
# shellcheck source=lib/alert.sh
source "${SCRIPT_DIR}/lib/alert.sh"
# shellcheck source=lib/report.sh
source "${SCRIPT_DIR}/lib/report.sh"

# Ensure runtime directories exist
ensure_dirs

# Print main banner
show_banner() {
    clear 2>/dev/null || true
    echo -e "${C_BOLD}${C_CYAN}"
    echo "  ╔═══════════════════════════════════════════════════════════════════════════════╗"
    echo "  ║     LINUX-BASED SSH & TELNET BRUTE-FORCE ATTACK DETECTION & MONITOR SYSTEM    ║"
    echo "  ║        Department of CSE | Linux & Shell Programming Mini-Project (CSET-213)  ║"
    echo "  ╚═══════════════════════════════════════════════════════════════════════════════╝"
    echo -e "${C_RESET}"
}

# Display interactive main menu
show_menu() {
    echo -e "${C_BOLD}${C_BRIGHT_WHITE}  MAIN MENU - SELECT AN ACTION:${C_RESET}"
    echo -e "${C_DIM}  -----------------------------------------------------------------------------${C_RESET}"
    echo -e "  ${C_BRIGHT_CYAN}[1]${C_RESET}  Monitor SSH Authentication Logs (System /var/log/auth.log or Sample)"
    echo -e "  ${C_BRIGHT_CYAN}[2]${C_RESET}  Monitor Telnet Logs (PAM / login / telnetd Sample)"
    echo -e "  ${C_BRIGHT_CYAN}[3]${C_RESET}  Analyze All Sample Logs (SSH + Telnet Multi-Source Ingestion)"
    echo -e "  ${C_BRIGHT_CYAN}[4]${C_RESET}  Detect Suspicious Activity (Threshold: >= ${FAILED_ATTEMPT_THRESHOLD:-2} fails in ${TIME_WINDOW_SECONDS:-60}s)"
    echo -e "  ${C_BRIGHT_CYAN}[5]${C_RESET}  View Timestamp Timeline (Faculty Requirement: Gap Analysis & Stats)"
    echo -e "  ${C_BRIGHT_CYAN}[6]${C_RESET}  Bot-Like Activity Analysis (Rapid, High-Freq, Uniform Pacing, Spraying)"
    echo -e "  ${C_BRIGHT_CYAN}[7]${C_RESET}  Security Risk Classification (LOW / MEDIUM / HIGH with Rationale)"
    echo -e "  ${C_BRIGHT_CYAN}[8]${C_RESET}  Security Statistics & Event Metrics Dashboard"
    echo -e "  ${C_BRIGHT_CYAN}[9]${C_RESET}  Generate Comprehensive Security Audit Reports (TXT + CSV)"
    echo -e "  ${C_BRIGHT_CYAN}[10]${C_RESET} Run Complete Automated Test Suite"
    echo -e "  ${C_BRIGHT_RED}[0]${C_RESET}  Exit System"
    echo -e "${C_DIM}  -----------------------------------------------------------------------------${C_RESET}"
}

# Pause prompt helper
pause_for_user() {
    echo ""
    read -r -p "Press [Enter] to return to the main menu..." _
}

# Option 1: Monitor SSH
menu_monitor_ssh() {
    print_banner "SSH AUTHENTICATION LOG MONITOR"
    echo -e "Select SSH log source:"
    echo -e "  [1] Live System Log (/var/log/auth.log, /var/log/secure, or journalctl)"
    echo -e "  [2] Sample: Normal SSH Log (ssh_normal.log)"
    echo -e "  [3] Sample: Suspicious SSH Log (ssh_suspicious.log)"
    echo -e "  [4] Sample: Automated Brute-Force Attack Log (ssh_bruteforce.log)"
    echo -e "  [5] Custom log file path"
    echo -e "  [0] Cancel"
    echo ""
    read -r -p "Enter choice [1-5, 0 to cancel]: " s_choice

    local target=""
    case "$s_choice" in
        1)
            target="" # Will auto-detect system logs or fallback
            ;;
        2)
            target="${SCRIPT_DIR}/${SAMPLE_SSH_NORMAL:-data/sample_logs/ssh_normal.log}"
            ;;
        3)
            target="${SCRIPT_DIR}/${SAMPLE_SSH_SUSPICIOUS:-data/sample_logs/ssh_suspicious.log}"
            ;;
        4)
            target="${SCRIPT_DIR}/${SAMPLE_SSH_BRUTEFORCE:-data/sample_logs/ssh_bruteforce.log}"
            ;;
        5)
            read -r -p "Enter absolute or relative path to SSH log file: " target
            if [ ! -f "$target" ]; then
                print_error "File not found: $target"
                pause_for_user
                return
            fi
            ;;
        0)
            return
            ;;
        *)
            print_error "Invalid selection."
            pause_for_user
            return
            ;;
    esac

    parse_ssh_log "$target" "append"
    pause_for_user
}

# Option 2: Monitor Telnet
menu_monitor_telnet() {
    print_banner "TELNET AUTHENTICATION LOG MONITOR"
    echo -e "Select Telnet log source:"
    echo -e "  [1] Sample: Normal Telnet Session (telnet_normal.log)"
    echo -e "  [2] Sample: Telnet Brute-Force & Root Attacks (telnet_bruteforce.log)"
    echo -e "  [3] Custom Telnet log file path"
    echo -e "  [0] Cancel"
    echo ""
    read -r -p "Enter choice [1-3, 0 to cancel]: " t_choice

    local target=""
    case "$t_choice" in
        1)
            target="${SCRIPT_DIR}/${SAMPLE_TELNET_NORMAL:-data/sample_logs/telnet_normal.log}"
            ;;
        2)
            target="${SCRIPT_DIR}/${SAMPLE_TELNET_BRUTEFORCE:-data/sample_logs/telnet_bruteforce.log}"
            ;;
        3)
            read -r -p "Enter path to Telnet log file: " target
            if [ ! -f "$target" ]; then
                print_error "File not found: $target"
                pause_for_user
                return
            fi
            ;;
        0)
            return
            ;;
        *)
            print_error "Invalid selection."
            pause_for_user
            return
            ;;
    esac

    parse_telnet_log "$target" "append"
    pause_for_user
}

# Option 3: Ingest All Sample Logs
menu_ingest_all_samples() {
    print_banner "INGESTING ALL SAMPLE LOGS (NORMAL + SUSPICIOUS + BRUTE FORCE)"
    clean_normalized_log

    print_info "Loading SSH Normal Logs..."
    parse_ssh_log "${SCRIPT_DIR}/data/sample_logs/ssh_normal.log" "append"

    print_info "Loading SSH Suspicious Logs..."
    parse_ssh_log "${SCRIPT_DIR}/data/sample_logs/ssh_suspicious.log" "append"

    print_info "Loading SSH Brute-Force Logs..."
    parse_ssh_log "${SCRIPT_DIR}/data/sample_logs/ssh_bruteforce.log" "append"

    print_info "Loading Telnet Normal Logs..."
    parse_telnet_log "${SCRIPT_DIR}/data/sample_logs/telnet_normal.log" "append"

    print_info "Loading Telnet Brute-Force Logs..."
    parse_telnet_log "${SCRIPT_DIR}/data/sample_logs/telnet_bruteforce.log" "append"

    print_success "All sample authentication logs successfully parsed into normalized database."
    pause_for_user
}

# Option 4: Detect Suspicious Activity
menu_detect() {
    detect_suspicious_activity
    pause_for_user
}

# Option 5: Timeline Gap Analysis
menu_timeline() {
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    if [ ! -f "$norm_file" ] || [ ! -s "$norm_file" ]; then
        print_warning "Normalized event log is empty. Ingesting sample logs first..."
        menu_ingest_all_samples
    fi

    echo ""
    echo -e "Available Attacking IPs in Normalized Log:"
    local ips
    ips="$(awk -F'|' '$4=="FAILED" {print $6}' "$norm_file" | sort | uniq -c | sort -nr)"
    if [ -z "$ips" ]; then
        print_info "No failed attempts available."
        pause_for_user
        return
    fi

    echo "$ips" | awk '{printf "  - %-16s (%s failed attempts)\n", $2, $1}'
    echo ""
    read -r -p "Enter IP to analyze (or press [Enter] for top attacking IP): " target_ip

    analyze_timestamp_timeline "$target_ip"
    pause_for_user
}

# Option 6: Bot-Like Activity Analysis
menu_botcheck() {
    run_all_bot_analysis
    pause_for_user
}

# Option 7: Risk Classification
menu_risk() {
    display_risk_classification
    pause_for_user
}

# Option 8: Security Statistics Dashboard
menu_stats() {
    render_security_dashboard
    pause_for_user
}

# Option 9: Generate Security Report
menu_report() {
    generate_security_reports
    pause_for_user
}

# Option 10: Run Automated Tests
menu_tests() {
    print_banner "RUNNING AUTOMATED TEST SUITE"
    if [ -f "${SCRIPT_DIR}/tests/test_all.sh" ]; then
        bash "${SCRIPT_DIR}/tests/test_all.sh"
    else
        print_error "Test script tests/test_all.sh not found."
    fi
    pause_for_user
}

# CLI Non-Interactive Dispatcher
handle_cli_flags() {
    local action="$1"
    shift || true

    case "$action" in
        --help|-h)
            echo "Usage: ./monitor.sh [OPTION]"
            echo ""
            echo "Options:"
            echo "  --demo            Run complete end-to-end demonstration and print summary"
            echo "  --test            Execute complete automated test suite"
            echo "  --report          Generate timestamped TXT and CSV security reports"
            echo "  --stats           Display security statistics and event metrics dashboard"
            echo "  --detect          Run suspicious brute-force detection analysis"
            echo "  --timeline [ip]   Run faculty timestamp gap analysis (defaults to top IP)"
            echo "  --botcheck [ip]   Evaluate 4 bot heuristics and confidence scoring"
            echo "  --risk            Display threat risk classification table"
            echo "  --parse-all       Ingest all sample logs into normalized database"
            echo "  --ssh <file>      Parse a specific SSH log file"
            echo "  --telnet <file>   Parse a specific Telnet log file"
            echo "  --help, -h        Display this help information"
            exit 0
            ;;
        --test)
            bash "${SCRIPT_DIR}/tests/test_all.sh"
            exit $?
            ;;
        --demo)
            clean_normalized_log
            parse_ssh_log "${SCRIPT_DIR}/data/sample_logs/ssh_normal.log" "append" >/dev/null
            parse_ssh_log "${SCRIPT_DIR}/data/sample_logs/ssh_suspicious.log" "append" >/dev/null
            parse_ssh_log "${SCRIPT_DIR}/data/sample_logs/ssh_bruteforce.log" "append" >/dev/null
            parse_telnet_log "${SCRIPT_DIR}/data/sample_logs/telnet_normal.log" "append" >/dev/null
            parse_telnet_log "${SCRIPT_DIR}/data/sample_logs/telnet_bruteforce.log" "append" >/dev/null
            print_success "All sample authentication logs successfully loaded."
            detect_suspicious_activity
            analyze_timestamp_timeline "10.0.2.88"
            run_all_bot_analysis
            display_risk_classification
            render_security_dashboard
            generate_security_reports
            exit 0
            ;;
        --report)
            generate_security_reports
            exit 0
            ;;
        --stats)
            render_security_dashboard
            exit 0
            ;;
        --detect)
            detect_suspicious_activity
            exit 0
            ;;
        --timeline)
            analyze_timestamp_timeline "$1"
            exit 0
            ;;
        --botcheck)
            if [ -n "$1" ]; then
                evaluate_ip_bot_indicators "$1"
            else
                run_all_bot_analysis
            fi
            exit 0
            ;;
        --risk)
            display_risk_classification
            exit 0
            ;;
        --parse-all)
            clean_normalized_log
            parse_ssh_log "${SCRIPT_DIR}/data/sample_logs/ssh_normal.log" "append" >/dev/null
            parse_ssh_log "${SCRIPT_DIR}/data/sample_logs/ssh_suspicious.log" "append" >/dev/null
            parse_ssh_log "${SCRIPT_DIR}/data/sample_logs/ssh_bruteforce.log" "append" >/dev/null
            parse_telnet_log "${SCRIPT_DIR}/data/sample_logs/telnet_normal.log" "append" >/dev/null
            parse_telnet_log "${SCRIPT_DIR}/data/sample_logs/telnet_bruteforce.log" "append" >/dev/null
            print_success "All sample authentication logs successfully parsed into normalized database."
            exit 0
            ;;
        --ssh)
            parse_ssh_log "$1" "append"
            exit 0
            ;;
        --telnet)
            parse_telnet_log "$1" "append"
            exit 0
            ;;
        *)
            print_error "Unknown argument: $action"
            echo "Use ./monitor.sh --help for available options."
            exit 1
            ;;
    esac
}

# Main Application Entry Point
main() {
    # If command line arguments provided, process them and exit
    if [ "$#" -gt 0 ]; then
        handle_cli_flags "$@"
    fi

    # Interactive Loop
    while true; do
        show_banner
        show_menu
        echo ""
        read -r -p "  Enter your choice [0-10]: " choice

        case "$choice" in
            1) menu_monitor_ssh ;;
            2) menu_monitor_telnet ;;
            3) menu_ingest_all_samples ;;
            4) menu_detect ;;
            5) menu_timeline ;;
            6) menu_botcheck ;;
            7) menu_risk ;;
            8) menu_stats ;;
            9) menu_report ;;
            10) menu_tests ;;
            0)
                echo ""
                print_info "Exiting Security Monitoring System. Goodbye!"
                exit 0
                ;;
            *)
                echo ""
                print_error "Invalid selection. Please choose a valid option between 0 and 10."
                pause_for_user
                ;;
        esac
    done
}

main "$@"
