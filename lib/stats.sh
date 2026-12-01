#!/bin/bash
# ==============================================================================
# lib/stats.sh - Security Statistics & Monitoring Metrics Dashboard
# ==============================================================================

# Render complete security metrics dashboard
render_security_dashboard() {
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    if [ ! -f "$norm_file" ] || [ ! -s "$norm_file" ]; then
        print_warning "Normalized event log is empty or missing. Please run log parsing first."
        return 0
    fi

    print_banner "SECURITY STATISTICS & EVENT METRICS DASHBOARD"

    # Total Events
    local total_events
    total_events="$(wc -l < "$norm_file" | tr -d ' ')"

    # Success vs Failed
    local success_events
    success_events="$(awk -F'|' '$4=="SUCCESS"' "$norm_file" | wc -l | tr -d ' ')"
    local failed_events
    failed_events="$(awk -F'|' '$4=="FAILED"' "$norm_file" | wc -l | tr -d ' ')"

    # SSH vs Telnet
    local ssh_events
    ssh_events="$(awk -F'|' '$3=="SSH"' "$norm_file" | wc -l | tr -d ' ')"
    local telnet_events
    telnet_events="$(awk -F'|' '$3=="TELNET"' "$norm_file" | wc -l | tr -d ' ')"

    # Unique Entities
    local unique_ips
    unique_ips="$(awk -F'|' '{print $6}' "$norm_file" | sort -u | grep -v '^$' | wc -l | tr -d ' ')"
    local unique_users
    unique_users="$(awk -F'|' '{print $5}' "$norm_file" | sort -u | grep -v '^$' | wc -l | tr -d ' ')"

    # Suspicious IPs (>= FAILED_ATTEMPT_THRESHOLD)
    local threshold="${FAILED_ATTEMPT_THRESHOLD:-2}"
    local suspicious_ips
    suspicious_ips="$(awk -F'|' '$4=="FAILED" {print $6}' "$norm_file" | sort | uniq -c | awk -v t="$threshold" '$1>=t' | wc -l | tr -d ' ')"

    # Risk level counts
    local high_count=0
    local med_count=0
    local low_count=0

    local failed_ips
    failed_ips="$(awk -F'|' '$4=="FAILED" {print $6}' "$norm_file" | sort -u)"

    while read -r ip; do
        [ -z "$ip" ] && continue
        local r_res
        r_res="$(calculate_ip_risk "$ip")"
        local r_level
        r_level="$(echo "$r_res" | cut -d'|' -f1)"
        case "$r_level" in
            HIGH) high_count=$((high_count + 1)) ;;
            MEDIUM) med_count=$((med_count + 1)) ;;
            LOW) low_count=$((low_count + 1)) ;;
        esac
    done <<< "$failed_ips"

    # Display Metrics in Organized Cards
    echo -e "\n${C_BOLD}${C_CYAN}+-------------------------------------------------------------------------+${C_RESET}"
    echo -e "${C_BOLD}${C_CYAN}|                    AUTHENTICATION EVENT COUNTERS                        |${C_RESET}"
    echo -e "${C_BOLD}${C_CYAN}+-------------------------------------------------------------------------+${C_RESET}"
    printf "|  %-32s : ${C_BOLD}%-35s${C_RESET} |\n" "Total Events Processed" "$total_events"
    printf "|  %-32s : ${C_BRIGHT_GREEN}%-35s${C_RESET} |\n" "Successful Logins" "$success_events"
    printf "|  %-32s : ${C_BRIGHT_RED}%-35s${C_RESET} |\n" "Failed Authentication Attempts" "$failed_events"
    printf "|  %-32s : ${C_BRIGHT_BLUE}%-35s${C_RESET} |\n" "SSH Protocol Events" "$ssh_events"
    printf "|  %-32s : ${C_BRIGHT_YELLOW}%-35s${C_RESET} |\n" "Telnet Protocol Events" "$telnet_events"
    echo -e "${C_BOLD}${C_CYAN}+-------------------------------------------------------------------------+${C_RESET}"
    echo -e "${C_BOLD}${C_CYAN}|                       NETWORK & ENTITY METRICS                          |${C_RESET}"
    echo -e "${C_BOLD}${C_CYAN}+-------------------------------------------------------------------------+${C_RESET}"
    printf "|  %-32s : ${C_BOLD}%-35s${C_RESET} |\n" "Unique Source IPs" "$unique_ips"
    printf "|  %-32s : ${C_BOLD}%-35s${C_RESET} |\n" "Unique Usernames Targeted" "$unique_users"
    printf "|  %-32s : ${C_BRIGHT_RED}%-35s${C_RESET} |\n" "Flagged Suspicious IPs (>= ${threshold} fails)" "$suspicious_ips"
    echo -e "${C_BOLD}${C_CYAN}+-------------------------------------------------------------------------+${C_RESET}"
    echo -e "${C_BOLD}${C_CYAN}|                       RISK LEVEL DISTRIBUTION                           |${C_RESET}"
    echo -e "${C_BOLD}${C_CYAN}+-------------------------------------------------------------------------+${C_RESET}"
    printf "|  %-32s : ${C_BRIGHT_RED}${C_BOLD}%-35s${C_RESET} |\n" "High Risk Sources" "$high_count"
    printf "|  %-32s : ${C_BRIGHT_YELLOW}${C_BOLD}%-35s${C_RESET} |\n" "Medium Risk Sources" "$med_count"
    printf "|  %-32s : ${C_BRIGHT_GREEN}${C_BOLD}%-35s${C_RESET} |\n" "Low Risk Sources" "$low_count"
    echo -e "${C_BOLD}${C_CYAN}+-------------------------------------------------------------------------+${C_RESET}\n"

    # Top targeted usernames
    print_header "TOP TARGETED USERNAMES (BY FAILURE COUNT)"
    printf "%-6s | %-20s | %-10s\n" "RANK" "USERNAME" "ATTEMPTS"
    echo "----------------------------------------"
    awk -F'|' '$4=="FAILED" {print $5}' "$norm_file" | sort | uniq -c | sort -nr | head -n5 | \
        awk '{printf "%-6s | %-20s | %-10s\n", NR, $2, $1}'

    # Top attacking IPs
    echo ""
    print_header "TOP ATTACKING IP ADDRESSES"
    printf "%-6s | %-20s | %-10s\n" "RANK" "SOURCE IP" "FAILS"
    echo "----------------------------------------"
    awk -F'|' '$4=="FAILED" {print $6}' "$norm_file" | sort | uniq -c | sort -nr | head -n5 | \
        awk '{printf "%-6s | %-20s | %-10s\n", NR, $2, $1}'
    echo ""
}
