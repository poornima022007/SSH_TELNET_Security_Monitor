#!/bin/bash
# ==============================================================================
# lib/botcheck.sh - Bot-Like & Automated Attack Detection Engine (Standard Tools)
# ==============================================================================
# Evaluates 4 Distinct Heuristics:
#   1. Rapid Retries (consecutive gap <= 2 seconds)
#   2. High-Frequency Attempts (burst of >= 5 attempts within 15 seconds)
#   3. Uniform Timing Patterns (low jitter across repeated attempts)
#   4. Username Spraying (multiple distinct usernames tried from the same IP)
#
# Cautious labels & confidence levels prevent false accusations.
# ==============================================================================

evaluate_ip_bot_indicators() {
    local target_ip="$1"
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    [ ! -f "$norm_file" ] && return 1

    # Extract all failed attempts for this IP sorted by epoch
    local attempts
    attempts="$(awk -F'|' -v ip="$target_ip" '$4=="FAILED" && $6==ip {print $1 "|" $2 "|" $3 "|" $5}' "$norm_file" | sort -n -t'|' -k1)"

    local total_attempts
    total_attempts="$(echo "$attempts" | grep -c .)"
    [ "$total_attempts" -lt 1 ] && return 1

    local rapid_thr="${RAPID_ATTEMPT_THRESHOLD:-2}"
    local hf_count="${HIGH_FREQ_COUNT:-5}"
    local hf_win="${HIGH_FREQ_WINDOW:-15}"
    local tol="${UNIFORM_TIMING_TOLERANCE:-1}"
    local spray_thr="${SPRAYING_USER_COUNT:-3}"

    # Evaluate Heuristics 1, 2, 3 using awk
    local eval_out
    eval_out="$(echo "$attempts" | awk -F'|' -v rthr="$rapid_thr" -v hfc="$hf_count" -v hfw="$hf_win" -v tol="$tol" '
        {
            ep = $1;
            epochs[NR] = ep;
            if (NR > 1) {
                g = ep - prev;
                gaps[n++] = g;
                sum += g;
                if (g < min || min == "") min = g;
                if (g <= rthr) rapid_cnt++;
            }
            prev = ep;
        }
        END {
            # 1. Rapid
            has_rapid = (rapid_cnt > 0 ? 1 : 0);

            # 2. High Frequency Burst
            has_hf = 0;
            for (i = 1; i <= NR; i++) {
                b = 1;
                for (j = i + 1; j <= NR; j++) {
                    if (epochs[j] - epochs[i] <= hfw) b++;
                }
                if (b >= hfc) { has_hf = 1; break; }
            }

            # 3. Uniform Timing Jitter
            has_uniform = 0;
            sd = 999;
            if (n >= 3) {
                avg = sum / n;
                varsum = 0;
                for (i = 0; i < n; i++) {
                    d = gaps[i] - avg;
                    varsum += d * d;
                }
                sd = sqrt(varsum / n);
                if (sd <= tol) has_uniform = 1;
            }

            printf "%d|%d|%d|%d|%.2f|%d\n", has_rapid, (rapid_cnt ? rapid_cnt : 0), (min != "" ? min : 0), has_hf, (sd < 999 ? sd : 0), has_uniform;
        }
    ')"

    local ind_rapid rapid_cnt min_gap ind_hf std_dev ind_uniform
    ind_rapid="$(echo "$eval_out" | cut -d'|' -f1)"
    rapid_cnt="$(echo "$eval_out" | cut -d'|' -f2)"
    min_gap="$(echo "$eval_out" | cut -d'|' -f3)"
    ind_hf="$(echo "$eval_out" | cut -d'|' -f4)"
    std_dev="$(echo "$eval_out" | cut -d'|' -f5)"
    ind_uniform="$(echo "$eval_out" | cut -d'|' -f6)"

    # 4. Username Spraying Evaluation
    local unique_users
    unique_users="$(echo "$attempts" | cut -d'|' -f4 | sort -u)"
    local user_count
    user_count="$(echo "$unique_users" | grep -c .)"
    local user_list_str
    user_list_str="$(echo "$unique_users" | tr '\n' ',' | sed 's/,$//')"

    local ind_spraying=0
    [ "$user_count" -ge "$spray_thr" ] && ind_spraying=1

    # Total Triggered Indicators
    local total_triggered=$((ind_rapid + ind_hf + ind_uniform + ind_spraying))

    # Cautious Confidence Label Assignment
    local confidence_level=""
    local confidence_badge=""
    local verdict=""

    if [ "$total_triggered" -ge 3 ]; then
        confidence_level="HIGH CONFIDENCE (75% - 95%)"
        confidence_badge="${C_BG_RED}${C_BRIGHT_WHITE}${C_BOLD} HIGH BOT CONFIDENCE ${C_RESET}"
        verdict="Strong automated attack signature (Automated Bot / Hydra / Script detected)"
    elif [ "$total_triggered" -eq 2 ]; then
        confidence_level="MODERATE CONFIDENCE (50% - 74%)"
        confidence_badge="${C_BG_YELLOW}${C_BLACK}${C_BOLD} MODERATE BOT SUSPICION ${C_RESET}"
        verdict="Possible bot-like activity (Automated tooling suspected; warrants monitoring)"
    elif [ "$total_triggered" -eq 1 ]; then
        confidence_level="LOW CONFIDENCE (20% - 49%)"
        confidence_badge="${C_BG_CYAN}${C_BLACK}${C_BOLD} LOW BOT PROBABILITY ${C_RESET}"
        verdict="Weak automated indicator; likely human mistyping or transient client retry"
    else
        confidence_level="VERY LOW / BENIGN (0% - 19%)"
        confidence_badge="${C_BG_GREEN}${C_BLACK}${C_BOLD} UNLIKELY BOT ${C_RESET}"
        verdict="Normal human interactive pattern (Irregular pacing, single username)"
    fi

    # Render Card
    echo -e "${C_BOLD}Target IP:${C_RESET} ${C_BRIGHT_WHITE}${target_ip}${C_RESET}  |  ${C_BOLD}Total Failed Attempts:${C_RESET} ${total_attempts}"
    echo -e "${C_BOLD}Bot Assessment:${C_RESET} ${confidence_badge} ${C_BOLD}${confidence_level}${C_RESET}"
    echo -e "${C_DIM}Analysis Summary: ${verdict}${C_RESET}\n"

    printf "  %-30s | %-12s | %-45s\n" "HEURISTIC INDICATOR" "STATUS" "EVIDENCE DETAILS"
    echo "  ---------------------------------------------------------------------------------------------"

    if [ "$ind_rapid" -eq 1 ]; then
        printf "  %-30s | ${C_BRIGHT_RED}%-12s${C_RESET} | %-45s\n" \
               "1. Rapid Retries (<= 2s)" "[TRIGGERED]" "${rapid_cnt} retry interval(s) <= 2s (Min: ${min_gap}s)"
    else
        printf "  %-30s | ${C_GREEN}%-12s${C_RESET} | %-45s\n" \
               "1. Rapid Retries (<= 2s)" "[CLEARED]" "No sub-2-second consecutive retries (Min: ${min_gap}s)"
    fi

    if [ "$ind_hf" -eq 1 ]; then
        printf "  %-30s | ${C_BRIGHT_RED}%-12s${C_RESET} | %-45s\n" \
               "2. High-Frequency Burst" "[TRIGGERED]" "Burst of >= ${hf_count} attempts in <= ${hf_win}s"
    else
        printf "  %-30s | ${C_GREEN}%-12s${C_RESET} | %-45s\n" \
               "2. High-Frequency Burst" "[CLEARED]" "Attempt frequency within normal operational limits"
    fi

    if [ "$ind_uniform" -eq 1 ]; then
        printf "  %-30s | ${C_BRIGHT_RED}%-12s${C_RESET} | %-45s\n" \
               "3. Uniform Timing Jitter" "[TRIGGERED]" "Machine loop timing detected (StdDev: ${std_dev}s <= 1.0s)"
    else
        printf "  %-30s | ${C_GREEN}%-12s${C_RESET} | %-45s\n" \
               "3. Uniform Timing Jitter" "[CLEARED]" "Natural human timing variance (StdDev: ${std_dev}s)"
    fi

    if [ "$ind_spraying" -eq 1 ]; then
        printf "  %-30s | ${C_BRIGHT_RED}%-12s${C_RESET} | %-45s\n" \
               "4. Username Spraying" "[TRIGGERED]" "${user_count} distinct users tested: [${user_list_str}]"
    else
        printf "  %-30s | ${C_GREEN}%-12s${C_RESET} | %-45s\n" \
               "4. Username Spraying" "[CLEARED]" "Targeted only ${user_count} user(s): [${user_list_str}]"
    fi
    echo "  ---------------------------------------------------------------------------------------------"
    echo ""
}

run_all_bot_analysis() {
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    if [ ! -f "$norm_file" ] || [ ! -s "$norm_file" ]; then
        print_warning "Normalized event log is empty or missing. Please run log parsing first."
        return 0
    fi

    print_banner "BOT-LIKE ACTIVITY & AUTOMATED ATTACK DETECTION"

    local ips
    ips="$(awk -F'|' '$4=="FAILED" {print $6}' "$norm_file" | sort -u)"

    if [ -z "$ips" ]; then
        print_success "No failed authentication events present to analyze."
        return 0
    fi

    while read -r ip; do
        [ -z "$ip" ] && continue
        evaluate_ip_bot_indicators "$ip"
    done <<< "$ips"
}
