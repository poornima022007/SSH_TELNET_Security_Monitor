#!/bin/bash
# ==============================================================================
# lib/telnet_parser.sh - Telnet Authentication Log Parser (Standard Linux Tools)
# ==============================================================================
# ARCHITECTURAL NOTE ON TELNET LOG FORMATS:
# Unlike OpenSSH which logs structured events under sshd[pid] with cryptographic
# negotiation details, Telnet (RFC 854) operates completely unencrypted over
# TCP port 23. In Debian/Kali Linux systems:
# 1. Connection initiation is logged by telnetd / in.telnetd / xinetd:
#    "in.telnetd[1042]: connect from 192.168.1.100"
# 2. Authentication is handled by /bin/login and Linux PAM:
#    "login[1043]: pam_unix(login:auth): authentication failure; rhost=192.168.1.100 user=root"
#    "login[1043]: FAILED LOGIN 1 FROM 192.168.1.100 FOR root, Authentication failure"
# 3. Direct root logins over Telnet are typically rejected by /etc/securetty:
#    "login[1043]: ROOT LOGIN REFUSED FROM 192.168.1.100"
# 4. Successful sessions log:
#    "login[1043]: LOGIN ON pts/1 BY kali FROM 192.168.1.100"
# ==============================================================================

# Parse a single Telnet log line into normalized format
parse_telnet_line() {
    local line="$1"
    [ -z "$line" ] && return 1

    case "$line" in
        \#*) return 1 ;;
    esac

    # Must match telnet, in.telnetd, login, or pam_unix(login:auth)
    if ! echo "$line" | grep -E -q "(in\.telnetd|telnetd|login|pam_unix\(login:)"; then
        return 1
    fi

    # Extract Timestamp
    local raw_date
    raw_date="$(echo "$line" | sed -n -E 's/^([0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}).*/\1/p')"
    if [ -z "$raw_date" ]; then
        raw_date="$(echo "$line" | sed -n -E 's/^([A-Za-z]{3}[[:space:]]+[0-9]{1,2}[[:space:]]+[0-9]{2}:[0-9]{2}:[0-9]{2}).*/\1/p')"
    fi
    [ -z "$raw_date" ] && return 1

    local epoch
    epoch="$(date_to_epoch "$raw_date")"
    [ "$epoch" -eq 0 ] 2>/dev/null && return 1

    local iso_date
    iso_date="$(epoch_to_date "$epoch")"

    local event_type=""
    local username="unknown"
    local ip=""
    local port="23"
    local details=""
    local extracted=""

    # Pattern 1: Linux PAM authentication failure with user
    if echo "$line" | grep -q "pam_unix(login:auth): authentication failure"; then
        ip="$(echo "$line" | sed -n -E 's/.*rhost=([0-9.]+).*/\1/p')"
        username="$(echo "$line" | sed -n -E 's/.*user=([a-zA-Z0-9_-]+).*/\1/p')"
        [ -z "$username" ] && username="unknown"
        event_type="FAILED"
        details="PAM auth failure (login)"

    # Pattern 2: ROOT LOGIN REFUSED FROM ip
    elif echo "$line" | grep -q "ROOT LOGIN REFUSED FROM"; then
        ip="$(echo "$line" | sed -n -E 's/.*ROOT LOGIN REFUSED FROM ([0-9.]+).*/\1/p')"
        username="root"
        event_type="FAILED"
        details="Root login refused on insecure tty"

    # Pattern 3: FAILED LOGIN ... FROM ip FOR user
    elif echo "$line" | grep -q "FAILED LOGIN" && echo "$line" | grep -q "FROM"; then
        extracted="$(echo "$line" | sed -n -E 's/.*FAILED LOGIN.*FROM ([0-9.]+) FOR ([a-zA-Z0-9_-]+).*/\1|\2/p')"
        if [ -n "$extracted" ]; then
            ip="$(echo "$extracted" | cut -d'|' -f1)"
            username="$(echo "$extracted" | cut -d'|' -f2)"
            event_type="FAILED"
            details="Telnet failed login (bad credentials)"
        fi

    # Pattern 4: Accepted login for user <user> from <ip>
    elif echo "$line" | grep -q "Accepted login for user"; then
        extracted="$(echo "$line" | sed -n -E 's/.*Accepted login for user ([a-zA-Z0-9_-]+) from ([0-9.]+).*/\1|\2/p')"
        if [ -n "$extracted" ]; then
            username="$(echo "$extracted" | cut -d'|' -f1)"
            ip="$(echo "$extracted" | cut -d'|' -f2)"
            event_type="SUCCESS"
            details="Accepted Telnet credentials"
        fi

    # Pattern 5: LOGIN ON ... BY <user> FROM <ip>
    elif echo "$line" | grep -q "LOGIN ON" && echo "$line" | grep -q "BY"; then
        extracted="$(echo "$line" | sed -n -E 's/.*LOGIN ON [^ ]+ BY ([a-zA-Z0-9_-]+) FROM ([0-9.]+).*/\1|\2/p')"
        if [ -n "$extracted" ]; then
            username="$(echo "$extracted" | cut -d'|' -f1)"
            ip="$(echo "$extracted" | cut -d'|' -f2)"
            event_type="SUCCESS"
            details="Accepted Telnet login"
        fi
    else
        return 1
    fi

    [ -z "$ip" ] && return 1
    if ! is_valid_ip "$ip"; then
        return 1
    fi

    echo "${epoch}|${iso_date}|TELNET|${event_type}|${username}|${ip}|${port}|${details}"
    return 0
}

# Parse an entire Telnet log file
parse_telnet_log() {
    local source_file="$1"
    local append_mode="${2:-append}"
    local norm_file
    norm_file="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"

    if [ "$append_mode" = "overwrite" ]; then
        clean_normalized_log
    fi

    local target_file=""
    local source_desc=""

    if [ -n "$source_file" ] && [ -f "$source_file" ]; then
        target_file="$source_file"
        source_desc="File: $(basename "$source_file")"
    else
        target_file="$(resolve_path "${SAMPLE_TELNET_BRUTEFORCE:-data/sample_logs/telnet_bruteforce.log}")"
        source_desc="Sample Fallback: $(basename "$target_file")"
    fi

    print_info "Parsing Telnet logs from: ${source_desc}"

    local count=0
    if [ -f "$target_file" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            parsed="$(parse_telnet_line "$line")"
            if [ -n "$parsed" ]; then
                echo "$parsed" >> "$norm_file"
                count=$((count + 1))
            fi
        done < "$target_file"
    fi

    print_success "Parsed ${count} Telnet authentication event(s)."
    echo "$count"
}
