#!/bin/bash
# ==============================================================================
# lib/alert.sh - Real-Time Terminal Alert Generation & Warning Dispatcher
# ==============================================================================

# Emit terminal alert bell if configured
trigger_alert_sound() {
    if [ "${ALERT_SOUND:-0}" -eq 1 ]; then
        echo -ne "\a"
    fi
}

# Generate structured terminal alert card
generate_security_alert() {
    local service="$1"
    local ip="$2"
    local fails="$3"
    local risk="$4"
    local reasons="$5"
    local targets="$6"

    trigger_alert_sound

    local border_color="$C_BRIGHT_RED"
    local bg_badge="$C_BG_RED"
    if [ "$risk" = "MEDIUM" ]; then
        border_color="$C_BRIGHT_YELLOW"
        bg_badge="$C_BG_YELLOW"
    elif [ "$risk" = "LOW" ]; then
        border_color="$C_BRIGHT_GREEN"
        bg_badge="$C_BG_GREEN"
    fi

    echo ""
    echo -e "${border_color}+------------------------------------------------------------------------------------+${C_RESET}"
    echo -e "${border_color}|${C_RESET} ${bg_badge}${C_BRIGHT_WHITE}${C_BOLD} [SECURITY ALERT] ${C_RESET} ${border_color}${C_BOLD}SUSPICIOUS AUTHENTICATION PATTERN DETECTED${C_RESET}            ${border_color}|${C_RESET}"
    echo -e "${border_color}+------------------------------------------------------------------------------------+${C_RESET}"
    printf "${border_color}|${C_RESET}  %-24s : ${C_BOLD}%-50s${C_RESET} ${border_color}|${C_RESET}\n" "Service Protocol" "$service"
    printf "${border_color}|${C_RESET}  %-24s : ${C_BRIGHT_WHITE}${C_BOLD}%-50s${C_RESET} ${border_color}|${C_RESET}\n" "Source IP Address" "$ip"
    printf "${border_color}|${C_RESET}  %-24s : ${C_BRIGHT_RED}${C_BOLD}%-50s${C_RESET} ${border_color}|${C_RESET}\n" "Failed Attempt Count" "$fails"
    printf "${border_color}|${C_RESET}  %-24s : ${C_BOLD}%-50s${C_RESET} ${border_color}|${C_RESET}\n" "Target Accounts" "$targets"
    printf "${border_color}|${C_RESET}  %-24s : ${bg_badge}${C_BRIGHT_WHITE}${C_BOLD} %-10s ${C_RESET}%-38s ${border_color}|${C_RESET}\n" "Assigned Risk Level" "$risk" ""
    printf "${border_color}|${C_RESET}  %-24s : ${C_BRIGHT_YELLOW}%-50s${C_RESET} ${border_color}|${C_RESET}\n" "Triggered Indicators" "$reasons"
    echo -e "${border_color}+------------------------------------------------------------------------------------+${C_RESET}"
    echo -e "${border_color}|${C_RESET} ${C_BOLD}Recommended Defense Actions:${C_RESET}                                                       ${border_color}|${C_RESET}"
    if [ "$service" = "TELNET" ]; then
        echo -e "${border_color}|${C_RESET}   1. ${C_BRIGHT_RED}CRITICAL:${C_RESET} Telnet transmits plaintext passwords. Disable telnetd service.      ${border_color}|${C_RESET}"
        echo -e "${border_color}|${C_RESET}   2. Transition all administration to SSH with key-based authentication.           ${border_color}|${C_RESET}"
    else
        echo -e "${border_color}|${C_RESET}   1. Review firewall rules (e.g. ufw deny from $ip).                            ${border_color}|${C_RESET}"
        echo -e "${border_color}|${C_RESET}   2. Ensure 'PermitRootLogin no' is set in /etc/ssh/sshd_config.                   ${border_color}|${C_RESET}"
        echo -e "${border_color}|${C_RESET}   3. Enforce public-key authentication ('PasswordAuthentication no').             ${border_color}|${C_RESET}"
    fi
    echo -e "${border_color}+------------------------------------------------------------------------------------+${C_RESET}\n"
}

# Scan normalized log and generate alerts for all suspicious sources
dispatch_all_alerts() {
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    [ ! -f "$norm_file" ] && return 0

    local threshold="${FAILED_ATTEMPT_THRESHOLD:-2}"
    local pairs
    pairs="$(awk -F'|' '$4=="FAILED" {print $3 "|" $6}' "$norm_file" | sort -u)"

    while IFS='|' read -r service ip; do
        [ -z "$ip" ] && continue
        local count
        count="$(awk -F'|' -v s="$service" -v i="$ip" '$4=="FAILED" && $3==s && $6==i' "$norm_file" | wc -l)"

        if [ "$count" -ge "$threshold" ]; then
            local risk_res
            risk_res="$(calculate_ip_risk "$ip")"
            local risk
            risk="$(echo "$risk_res" | cut -d'|' -f1)"

            local targets
            targets="$(awk -F'|' -v s="$service" -v i="$ip" '$4=="FAILED" && $3==s && $6==i {print $5}' "$norm_file" | sort -u | tr '\n' ',' | sed 's/,$//')"

            generate_security_alert "$service" "$ip" "$count" "$risk" "Failed threshold exceeded (>=${threshold} attempts)" "$targets"
        fi
    done <<< "$pairs"
}
