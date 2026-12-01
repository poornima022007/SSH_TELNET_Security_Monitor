#!/bin/bash
# ==============================================================================
# lib/timeline.sh - Timestamp Gap Analysis (Compulsory Faculty Requirement)
# ==============================================================================
# Mathematical Formula:
#   Delta_t = Current_Attempt_Timestamp - Previous_Attempt_Timestamp
#
# Faculty Display Requirement:
#   Attempt Number | Current Time | Previous Time | Time Gap | Observation
#   Highlight rapid attempts when gap <= 2 seconds
#   Show minimum, maximum and average time gap
# ==============================================================================

analyze_timestamp_timeline() {
    local target_ip="$1"
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    if [ ! -f "$norm_file" ] || [ ! -s "$norm_file" ]; then
        print_warning "Normalized event log is empty or missing. Please run log parsing first."
        return 0
    fi

    # If no target IP passed, select the top attacking IP by default
    if [ -z "$target_ip" ]; then
        local top_ip
        top_ip="$(awk -F'|' '$4=="FAILED" {print $6}' "$norm_file" | sort | uniq -c | sort -nr | head -n1 | awk '{print $2}')"
        if [ -z "$top_ip" ]; then
            print_info "No failed login attempts available for timeline analysis."
            return 0
        fi
        target_ip="$top_ip"
        print_info "Auto-selected top attacking IP for analysis: ${C_BOLD}${target_ip}${C_RESET}"
    fi

    # Extract all failed attempts for this target IP, sorted by epoch
    local attempts
    attempts="$(awk -F'|' -v ip="$target_ip" '$4=="FAILED" && $6==ip {print $1 "|" $2 "|" $3 "|" $5 "|" $8}' "$norm_file" | sort -n -t'|' -k1)"

    local total_attempts
    total_attempts="$(echo "$attempts" | grep -c .)"

    if [ "$total_attempts" -lt 1 ]; then
        print_warning "No failed events found for IP: ${target_ip}"
        return 0
    fi

    print_banner "FACULTY REQUIREMENT: TIMESTAMP GAP ANALYSIS (IP: ${target_ip})"
    echo -e "${C_DIM}Formula: Time Gap = Current Attempt Timestamp - Previous Attempt Timestamp${C_RESET}\n"

    # Display Required Table
    printf "${C_BOLD}%-10s | %-19s | %-19s | %-10s | %-32s${C_RESET}\n" \
           "ATTEMPT #" "CURRENT TIME" "PREVIOUS TIME" "TIME GAP" "OBSERVATION"
    echo "------------------------------------------------------------------------------------------------------"

    local attempt_num=0
    local prev_epoch=0
    local prev_iso="N/A (Start)"
    local rapid_thresh="${RAPID_ATTEMPT_THRESHOLD:-2}"

    while IFS='|' read -r curr_epoch curr_iso service user details; do
        [ -z "$curr_epoch" ] && continue
        attempt_num=$((attempt_num + 1))

        if [ "$attempt_num" -eq 1 ]; then
            printf "%-10s | %-19s | %-19s | %-10s | %-32s\n" \
                   "Attempt 1" "$curr_iso" "$prev_iso" "0s (Base)" "Baseline Initial Attempt"
            prev_epoch="$curr_epoch"
            prev_iso="$curr_iso"
            continue
        fi

        # Calculate exact time difference: Delta_t = curr - prev
        local gap=$((curr_epoch - prev_epoch))
        local obs=""
        local gap_display="${gap}s"

        if [ "$gap" -le "$rapid_thresh" ]; then
            obs="${C_BG_RED}${C_BRIGHT_WHITE}${C_BOLD} [RAPID ATTACK <=2s] ${C_RESET} ${C_BRIGHT_RED}Bot-like speed${C_RESET}"
            gap_display="${C_BRIGHT_RED}${C_BOLD}${gap}s${C_RESET}"
        elif [ "$gap" -le 5 ]; then
            obs="${C_BRIGHT_YELLOW}Fast retry pattern (3-5s)${C_RESET}"
        elif [ "$gap" -le 15 ]; then
            obs="${C_CYAN}Moderate interval (6-15s)${C_RESET}"
        else
            obs="${C_GREEN}Slow / human pace (>15s)${C_RESET}"
        fi

        echo -e "$(printf "%-10s | %-19s | %-19s | " "Attempt ${attempt_num}" "$curr_iso" "$prev_iso")${gap_display} | ${obs}"

        prev_epoch="$curr_epoch"
        prev_iso="$curr_iso"
    done <<< "$attempts"

    echo "------------------------------------------------------------------------------------------------------"

    # Compute Statistical Metrics with awk
    print_header "TIMING GAP SUMMARY METRICS"

    local stats_out
    stats_out="$(echo "$attempts" | awk -F'|' -v rthr="$rapid_thresh" '
        {
            if (NR > 1) {
                g = $1 - prev;
                gaps[n++] = g;
                sum += g;
                if (g < min || min == "") min = g;
                if (g > max || max == "") max = g;
                if (g <= rthr) rapid++;
            }
            prev = $1;
        }
        END {
            if (n > 0) {
                avg = sum / n;
                varsum = 0;
                for (i = 0; i < n; i++) {
                    d = gaps[i] - avg;
                    varsum += d * d;
                }
                sd = sqrt(varsum / n);
                printf "%d|%d|%d|%.2f|%d|%.2f\n", n, min, max, avg, (rapid ? rapid : 0), sd;
            } else {
                print "0|0|0|0|0|0";
            }
        }
    ')"

    local intervals min_gap max_gap avg_gap rapid_cnt std_dev
    intervals="$(echo "$stats_out" | cut -d'|' -f1)"
    min_gap="$(echo "$stats_out" | cut -d'|' -f2)"
    max_gap="$(echo "$stats_out" | cut -d'|' -f3)"
    avg_gap="$(echo "$stats_out" | cut -d'|' -f4)"
    rapid_cnt="$(echo "$stats_out" | cut -d'|' -f5)"
    std_dev="$(echo "$stats_out" | cut -d'|' -f6)"

    if [ "$intervals" -gt 0 ]; then
        echo -e "  - Total Attempts Recorded  : ${C_BOLD}${attempt_num}${C_RESET}"
        echo -e "  - Consecutive Intervals    : ${C_BOLD}${intervals}${C_RESET}"
        echo -e "  - Minimum Time Gap (Min)   : ${C_BOLD}${min_gap} seconds${C_RESET}"
        echo -e "  - Maximum Time Gap (Max)   : ${C_BOLD}${max_gap} seconds${C_RESET}"
        echo -e "  - Average Time Gap (Avg)   : ${C_BOLD}${avg_gap} seconds${C_RESET}"
        echo -e "  - Rapid Attempts (<= 2s)   : ${C_BOLD}${rapid_cnt} / ${intervals}${C_RESET}"
        echo -e "  - Timing Standard Deviation: ${C_BOLD}${std_dev}s${C_RESET}"

        local is_uniform
        is_uniform="$(echo "$std_dev" | awk '{print ($1 <= 1.0 ? 1 : 0)}')"

        if [ "$intervals" -ge 2 ] && [ "$is_uniform" -eq 1 ]; then
            echo -e "  - Machine Loop Pattern     : ${C_BG_RED}${C_BRIGHT_WHITE}${C_BOLD} UNIFORM AUTOMATED TIMING ${C_RESET} ${C_BRIGHT_RED}(Low jitter <= 1.0s indicates script/bot)${C_RESET}"
        else
            echo -e "  - Machine Loop Pattern     : ${C_CYAN}Variable Pacing / Irregular Jitter${C_RESET}"
        fi
    else
        echo -e "  - Only 1 attempt recorded; insufficient intervals for gap statistics."
    fi
    echo ""
}
