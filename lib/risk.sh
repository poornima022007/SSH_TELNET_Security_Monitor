#!/bin/bash
# ==============================================================================
# lib/risk.sh - Security Risk Classification Engine
# ==============================================================================
# Risk Tiers:
#   - LOW    : 1-2 failed attempts, slow gap (>10s), single account.
#   - MEDIUM : 3-5 failed attempts, moderate pacing, or 2 accounts.
#   - HIGH   : >=6 failed attempts, rapid retries (<=2s), bot signatures, or spraying.
# ==============================================================================

# Calculate risk level for an IP and return: "RISK|SCORE|EXPLANATION"
calculate_ip_risk() {
    local target_ip="$1"
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    [ ! -f "$norm_file" ] && echo "LOW|0|No data available" && return 0

    local attempts
    attempts="$(awk -F'|' -v ip="$target_ip" '$4=="FAILED" && $6==ip {print $1 "|" $3 "|" $5}' "$norm_file" | sort -n -t'|' -k1)"

    local total_fails
    total_fails="$(echo "$attempts" | grep -c .)"

    if [ "$total_fails" -eq 0 ]; then
        echo "LOW|0|No failed attempts recorded for this IP."
        return 0
    fi

    # Unique usernames count
    local unique_users
    unique_users="$(echo "$attempts" | cut -d'|' -f3 | sort -u)"
    local user_count
    user_count="$(echo "$unique_users" | wc -l)"

    # Has root/admin
    local has_root=0
    if echo "$unique_users" | grep -E -q "^(root|admin|administrator|oracle)$"; then
        has_root=1
    fi

    # Check rapid retries (<= 2s)
    local rapid_count=0
    local prev_ep=0
    while IFS='|' read -r ep s u; do
        if [ "$prev_ep" -gt 0 ]; then
            local gap=$((ep - prev_ep))
            [ "$gap" -le "${RAPID_ATTEMPT_THRESHOLD:-2}" ] && rapid_count=$((rapid_count + 1))
        fi
        prev_ep="$ep"
    done <<< "$attempts"

    # Risk Scoring Formula
    # Base points from failure count
    local score=$((total_fails * 10))

    # Additional points
    [ "$rapid_count" -gt 0 ] && score=$((score + 35))
    [ "$user_count" -ge 3 ] && score=$((score + 40))
    [ "$has_root" -eq 1 ] && score=$((score + 15))

    local level="LOW"
    local explanation=""

    if [ "$total_fails" -ge 6 ] || [ "$score" -ge 80 ] || [ "$rapid_count" -ge 2 ]; then
        level="HIGH"
        explanation="High-volume brute-force activity with rapid retries (<=2s) or aggressive credential attacks."
    elif [ "$total_fails" -ge 3 ] || [ "$score" -ge 40 ] || [ "$user_count" -ge 2 ]; then
        level="MEDIUM"
        explanation="Persistent failures exceeding baseline threshold with multiple attempts or sensitive account targets."
    else
        level="LOW"
        explanation="Isolated failure count (1-2 attempts) consistent with benign user typos or misconfigurations."
    fi

    echo "${level}|${score}|${explanation}"
}

# Display Risk Classification Table for all attacking IPs
display_risk_classification() {
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    if [ ! -f "$norm_file" ] || [ ! -s "$norm_file" ]; then
        print_warning "Normalized event log is empty or missing. Please run log parsing first."
        return 0
    fi

    print_banner "SECURITY RISK CLASSIFICATION & THREAT ASSESSMENT"

    local ips
    ips="$(awk -F'|' '$4=="FAILED" {print $6}' "$norm_file" | sort -u)"

    if [ -z "$ips" ]; then
        print_success "No failed authentication events to classify."
        return 0
    fi

    printf "\n${C_BOLD}%-16s | %-10s | %-6s | %-7s | %-60s${C_RESET}\n" \
           "SOURCE IP" "RISK LEVEL" "FAILS" "SCORE" "CLASSIFICATION RATIONALE"
    echo "------------------------------------------------------------------------------------------------------------------------"

    local count_high=0
    local count_med=0
    local count_low=0

    while read -r ip; do
        [ -z "$ip" ] && continue

        local fails
        fails="$(awk -F'|' -v i="$ip" '$4=="FAILED" && $6==i' "$norm_file" | wc -l)"

        local risk_res
        risk_res="$(calculate_ip_risk "$ip")"
        local r_level r_score r_expl
        r_level="$(echo "$risk_res" | cut -d'|' -f1)"
        r_score="$(echo "$risk_res" | cut -d'|' -f2)"
        r_expl="$(echo "$risk_res" | cut -d'|' -f3)"

        local badge
        case "$r_level" in
            HIGH)
                badge="${C_BG_RED}${C_BRIGHT_WHITE}${C_BOLD} HIGH   ${C_RESET}"
                count_high=$((count_high + 1))
                ;;
            MEDIUM)
                badge="${C_BG_YELLOW}${C_BLACK}${C_BOLD} MEDIUM ${C_RESET}"
                count_med=$((count_med + 1))
                ;;
            LOW)
                badge="${C_BG_GREEN}${C_BLACK}${C_BOLD} LOW    ${C_RESET}"
                count_low=$((count_low + 1))
                ;;
        esac

        echo -e "$(printf "%-16s | " "$ip")${badge} | $(printf "%-6s | %-7s | %-60s" "$fails" "${r_score}/100" "$r_expl")"
    done <<< "$ips"

    echo "------------------------------------------------------------------------------------------------------------------------"
    echo -e "Summary: ${C_BRIGHT_RED}${C_BOLD}High: ${count_high}${C_RESET} | ${C_BRIGHT_YELLOW}${C_BOLD}Medium: ${count_med}${C_RESET} | ${C_BRIGHT_GREEN}${C_BOLD}Low: ${count_low}${C_RESET}\n"
}
