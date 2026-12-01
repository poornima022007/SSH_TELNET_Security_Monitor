#!/bin/bash
# ==============================================================================
# lib/report.sh - Audit Report Generation Engine (Standard Tools, TXT & CSV)
# ==============================================================================

generate_security_reports() {
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    if [ ! -f "$norm_file" ] || [ ! -s "$norm_file" ]; then
        print_warning "Normalized event log is empty or missing. Please run log parsing first."
        return 1
    fi

    local rep_dir
    rep_dir="$(resolve_path "${REPORTS_DIR:-reports}")"
    mkdir -p "$rep_dir"

    local stamp
    stamp="$(date "+%Y%m%d_%H%M%S" 2>/dev/null || date "+%Y%m%d_%H%M%S")"

    local txt_report="${rep_dir}/security_report_${stamp}.txt"
    local csv_report="${rep_dir}/security_events_${stamp}.csv"

    print_info "Generating audit reports..."

    # 1. Build CSV Report with awk
    echo "Timestamp,Epoch,Service,EventType,Username,SourceIP,Port,RiskLevel,TimeGapSeconds,Details" > "$csv_report"

    awk -F'|' '
    {
        ep = $1; iso = $2; srv = $3; evt = $4; user = $5; ip = $6; port = $7; det = $8;
        gap = 0;
        if (last_ep[ip] > 0) {
            gap = ep - last_ep[ip];
        }
        last_ep[ip] = ep;

        risk = "LOW";
        if (evt == "FAILED") {
            fail_cnt[ip]++;
            if (fail_cnt[ip] >= 6 || (gap > 0 && gap <= 2)) risk = "HIGH";
            else if (fail_cnt[ip] >= 3) risk = "MEDIUM";
        }

        printf "\"%s\",%s,\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",%s,\"%s\"\n", \
               iso, ep, srv, evt, user, ip, port, risk, gap, det;
    }
    ' "$norm_file" >> "$csv_report"

    # 2. Build Human-Readable Audit Text Report
    {
        echo "================================================================================"
        echo "   LINUX-BASED SSH & TELNET SECURITY MONITORING & AUDIT REPORT"
        echo "   Course: Linux & Shell Programming (CSET-213) | Bennett University"
        echo "================================================================================"
        echo "Report Generated   : $(date '+%Y-%m-%d %H:%M:%S')"
        echo "Report Identifier  : SEC-AUDIT-${stamp}"
        echo "Detection Engine   : Bash Rule-Based Sliding Window & Heuristic Classifier"
        echo "Configured Window  : ${TIME_WINDOW_SECONDS:-60} seconds"
        echo "Failed Threshold   : ${FAILED_ATTEMPT_THRESHOLD:-2} attempts"
        echo "Rapid Gap Target   : <= ${RAPID_ATTEMPT_THRESHOLD:-2} seconds"
        echo "================================================================================"
        echo ""
        echo "1. EXECUTIVE SUMMARY"
        echo "--------------------------------------------------------------------------------"
        local total_ev ts_succ ts_fail total_ips total_users
        total_ev="$(wc -l < "$norm_file" | tr -d ' ')"
        ts_succ="$(awk -F'|' '$4=="SUCCESS"' "$norm_file" | wc -l | tr -d ' ')"
        ts_fail="$(awk -F'|' '$4=="FAILED"' "$norm_file" | wc -l | tr -d ' ')"
        total_ips="$(awk -F'|' '{print $6}' "$norm_file" | sort -u | grep -v '^$' | wc -l | tr -d ' ')"
        total_users="$(awk -F'|' '{print $5}' "$norm_file" | sort -u | grep -v '^$' | wc -l | tr -d ' ')"

        echo "Total Events Processed     : ${total_ev}"
        echo "Successful Authentications : ${ts_succ}"
        echo "Failed Login Attempts      : ${ts_fail}"
        echo "Distinct IP Addresses      : ${total_ips}"
        echo "Target Accounts Analyzed   : ${total_users}"
        echo ""
        echo "2. SUSPICIOUS SOURCE IP BREAKDOWN"
        echo "--------------------------------------------------------------------------------"
        printf "%-16s | %-8s | %-6s | %-10s | %-12s | %-20s\n" \
               "SOURCE IP" "SERVICE" "FAILS" "RISK LEVEL" "WINDOW" "TARGET ACCOUNTS"
        echo "--------------------------------------------------------------------------------"

        local pairs
        pairs="$(awk -F'|' '$4=="FAILED" {print $3 "|" $6}' "$norm_file" | sort -u)"
        while IFS='|' read -r service ip; do
            [ -z "$ip" ] && continue
            local cnt
            cnt="$(awk -F'|' -v s="$service" -v i="$ip" '$4=="FAILED" && $3==s && $6==i' "$norm_file" | wc -l)"
            if [ "$cnt" -ge "${FAILED_ATTEMPT_THRESHOLD:-2}" ]; then
                local r_res r_lev
                r_res="$(calculate_ip_risk "$ip")"
                r_lev="$(echo "$r_res" | cut -d'|' -f1)"

                local first_ep last_ep span
                first_ep="$(awk -F'|' -v s="$service" -v i="$ip" '$4=="FAILED" && $3==s && $6==i {print $1; exit}' "$norm_file")"
                last_ep="$(awk -F'|' -v s="$service" -v i="$ip" '$4=="FAILED" && $3==s && $6==i {last=$1} END {print last}' "$norm_file")"
                span=$((last_ep - first_ep))

                local users
                users="$(awk -F'|' -v s="$service" -v i="$ip" '$4=="FAILED" && $3==s && $6==i {print $5}' "$norm_file" | sort -u | tr '\n' ',' | sed 's/,$//')"
                if [ ${#users} -gt 19 ]; then users="${users:0:16}..."; fi

                printf "%-16s | %-8s | %-6s | %-10s | %-12s | %-20s\n" \
                       "$ip" "$service" "$cnt" "$r_lev" "${span}s" "$users"
            fi
        done <<< "$pairs"

        echo ""
        echo "3. FACULTY REQUIREMENT: TIMESTAMP GAP ANALYSIS & BOT HEURISTICS"
        echo "--------------------------------------------------------------------------------"
        echo "Formula: Delta_t = Current_Attempt_Timestamp - Previous_Attempt_Timestamp"
        echo ""

        while IFS='|' read -r service ip; do
            [ -z "$ip" ] && continue
            local attempts
            attempts="$(awk -F'|' -v i="$ip" '$4=="FAILED" && $6==i {print $1 "|" $2 "|" $5}' "$norm_file" | sort -n -t'|' -k1)"
            local att_count
            att_count="$(echo "$attempts" | grep -c .)"
            [ "$att_count" -lt 2 ] && continue

            echo "=== Timeline Analysis for Attacking IP: ${ip} ==="
            printf "%-10s | %-19s | %-19s | %-10s | %-20s\n" \
                   "ATTEMPT" "CURRENT TIME" "PREVIOUS TIME" "GAP" "EVALUATION"

            local prev_t=0 prev_s="Start" a_idx=0 min_g=99999 max_g=0 sum_g=0 g_cnt=0 rap_cnt=0
            while IFS='|' read -r ep iso u; do
                a_idx=$((a_idx + 1))
                if [ "$a_idx" -eq 1 ]; then
                    printf "%-10s | %-19s | %-19s | %-10s | %-20s\n" \
                           "Att #${a_idx}" "$iso" "$prev_s" "0s" "Baseline Start"
                    prev_t="$ep"
                    prev_s="$iso"
                    continue
                fi
                local g=$((ep - prev_t))
                g_cnt=$((g_cnt + 1))
                sum_g=$((sum_g + g))
                [ "$g" -lt "$min_g" ] && min_g="$g"
                [ "$g" -gt "$max_g" ] && max_g="$g"
                local tag="Normal Pace"
                if [ "$g" -le "${RAPID_ATTEMPT_THRESHOLD:-2}" ]; then
                    tag="RAPID RETRY (<=2s)"
                    rap_cnt=$((rap_cnt + 1))
                fi
                printf "%-10s | %-19s | %-19s | %-10s | %-20s\n" \
                       "Att #${a_idx}" "$iso" "$prev_s" "${g}s" "$tag"
                prev_t="$ep"
                prev_s="$iso"
            done <<< "$attempts"

            if [ "$g_cnt" -gt 0 ]; then
                local avg_g
                avg_g="$(awk -v s="$sum_g" -v c="$g_cnt" 'BEGIN {printf "%.2f", s/c}')"
                echo "  -> Min Gap: ${min_g}s | Max Gap: ${max_g}s | Avg Gap: ${avg_g}s | Rapid Attempts: ${rap_cnt}/${g_cnt}"
            fi
            echo ""
        done <<< "$pairs"

        echo "4. RECOMMENDED DEFENSIVE ACTIONS & HARDENING"
        echo "--------------------------------------------------------------------------------"
        echo "1. Disable Telnet service daemon (/bin/systemctl stop telnetd / inetd)."
        echo "   Telnet transmits plaintext credentials violating basic security postures."
        echo "2. Enforce SSH Public-Key Only Authentication ('PasswordAuthentication no')."
        echo "3. Disallow remote root administrative login ('PermitRootLogin no')."
        echo "4. Implement firewall rate-limiting or iptables/nftables drop rules for offending IPs."
        echo "5. Restrict management access to authorized bastion hosts or VPN subnets."
        echo "================================================================================"
        echo "End of Security Audit Report."
    } > "$txt_report"

    print_success "Text audit report generated: ${txt_report}"
    print_success "CSV raw event report generated: ${csv_report}"

    echo "$txt_report"
    echo "$csv_report"
}
