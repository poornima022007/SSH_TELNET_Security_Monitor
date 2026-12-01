#!/bin/bash
# ==============================================================================
# lib/detect.sh - Suspicious Login & Brute-Force Detection Engine (Standard Tools)
# ==============================================================================

# Core detection function: analyzes normalized log and flags suspicious activity
# Uses standard Linux awk and sort for sliding window analysis
detect_suspicious_activity() {
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    if [ ! -f "$norm_file" ] || [ ! -s "$norm_file" ]; then
        print_warning "Normalized event log is empty or missing. Please run log parsing first."
        return 0
    fi

    local threshold="${FAILED_ATTEMPT_THRESHOLD:-2}"
    local window="${TIME_WINDOW_SECONDS:-60}"
    local rapid_thr="${RAPID_ATTEMPT_THRESHOLD:-2}"
    local spray_thr="${SPRAYING_USER_COUNT:-3}"

    print_banner "SUSPICIOUS LOGIN DETECTION (THRESHOLD >= ${threshold} FAILS IN ${window}s)"

    # Get distinct (Service, IP) pairs from FAILED events
    local pairs
    pairs="$(awk -F'|' '$4=="FAILED" {print $3 "|" $6}' "$norm_file" | sort -u)"

    if [ -z "$pairs" ]; then
        print_success "No failed authentication attempts found. System is clean."
        return 0
    fi

    local total_suspicious=0

    # Print table header
    printf "\n${C_BOLD}%-8s | %-16s | %-6s | %-12s | %-24s | %-30s${C_RESET}\n" \
           "SERVICE" "SOURCE IP" "FAILS" "SPAN" "TARGET USERNAMES" "FLAGGED REASONS"
    echo "--------------------------------------------------------------------------------------------------------------"

    while IFS='|' read -r service ip; do
        [ -z "$ip" ] && continue

        # Extract all failed attempts for this (service, ip) sorted by epoch
        local attempts
        attempts="$(awk -F'|' -v s="$service" -v i="$ip" '$4=="FAILED" && $3==s && $6==i {print $1 "|" $2 "|" $5 "|" $8}' "$norm_file" | sort -n -t'|' -k1)"

        local count
        count="$(echo "$attempts" | grep -c .)"
        [ "$count" -eq 0 ] && continue

        # Calculate time span and unique usernames
        local first_epoch last_epoch span_sec
        first_epoch="$(echo "$attempts" | head -n1 | cut -d'|' -f1)"
        last_epoch="$(echo "$attempts" | tail -n1 | cut -d'|' -f1)"
        span_sec=$((last_epoch - first_epoch))

        local unique_users
        unique_users="$(echo "$attempts" | cut -d'|' -f3 | sort -u | tr '\n' ',' | sed 's/,$//')"
        local num_unique_users
        num_unique_users="$(echo "$attempts" | cut -d'|' -f3 | sort -u | grep -c .)"

        # Check sliding window using awk
        local window_triggered
        window_triggered="$(echo "$attempts" | awk -F'|' -v win="$window" -v thr="$threshold" '
            { epochs[NR] = $1; }
            END {
                trig = 0;
                for (i = 1; i <= NR; i++) {
                    b = 1;
                    for (j = i + 1; j <= NR; j++) {
                        if (epochs[j] - epochs[i] <= win) b++;
                    }
                    if (b >= thr) { trig = 1; break; }
                }
                print trig;
            }
        ')"

        # Check rapid retries using awk
        local has_rapid
        has_rapid="$(echo "$attempts" | awk -F'|' -v rthr="$rapid_thr" '
            {
                if (NR > 1) {
                    gap = $1 - prev;
                    if (gap >= 0 && gap <= rthr) rapid = 1;
                }
                prev = $1;
            }
            END { print (rapid ? 1 : 0); }
        ')"

        local triggered=0
        local reason_str=""

        if [ "$window_triggered" -eq 1 ]; then
            triggered=1
            reason_str=">=${threshold} fails in <=${window}s"
        fi

        if [ "$has_rapid" -eq 1 ]; then
            triggered=1
            if [ -n "$reason_str" ]; then
                reason_str="${reason_str}, Rapid retry (<=2s)"
            else
                reason_str="Rapid retry (<=2s)"
            fi
        fi

        if [ "$num_unique_users" -ge "$spray_thr" ]; then
            triggered=1
            if [ -n "$reason_str" ]; then
                reason_str="${reason_str}, Spraying (${num_unique_users} users)"
            else
                reason_str="Spraying (${num_unique_users} users)"
            fi
        fi

        if [ "$triggered" -eq 1 ]; then
            total_suspicious=$((total_suspicious + 1))

            local disp_users="$unique_users"
            if [ ${#disp_users} -gt 22 ]; then
                disp_users="${disp_users:0:19}..."
            fi

            printf "${C_BRIGHT_YELLOW}%-8s${C_RESET} | ${C_BRIGHT_WHITE}%-16s${C_RESET} | ${C_BRIGHT_RED}%-6s${C_RESET} | %-12s | %-24s | ${C_BRIGHT_RED}%-30s${C_RESET}\n" \
                   "$service" "$ip" "$count" "${span_sec}s" "$disp_users" "$reason_str"
        fi
    done <<< "$pairs"

    echo "--------------------------------------------------------------------------------------------------------------"
    if [ "$total_suspicious" -gt 0 ]; then
        print_alert "Identified ${total_suspicious} suspicious source(s) meeting trigger criteria!"
    else
        print_success "No sources exceeded the suspicious activity threshold."
    fi

    return 0
}
