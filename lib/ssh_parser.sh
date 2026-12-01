#!/bin/bash
# ==============================================================================
# lib/ssh_parser.sh - OpenSSH Authentication Log Parser (Standard Linux Tools)
# ==============================================================================

# Parse a single OpenSSH log line and output normalized record if matching
parse_ssh_line() {
    local line="$1"
    [ -z "$line" ] && return 1

    # Skip comments
    case "$line" in
        \#*) return 1 ;;
    esac

    # Must be sshd event
    if ! echo "$line" | grep -E -q "sshd(\[[0-9]+\])?:"; then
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
    local port="-"
    local details=""
    local extracted=""

    if echo "$line" | grep -q "Failed password for invalid user"; then
        extracted="$(echo "$line" | sed -n -E 's/.*Failed password for invalid user ([^ ]+) from ([0-9.]+) port ([0-9]+).*/\1|\2|\3/p')"
        if [ -n "$extracted" ]; then
            event_type="FAILED"
            username="$(echo "$extracted" | cut -d'|' -f1)"
            ip="$(echo "$extracted" | cut -d'|' -f2)"
            port="$(echo "$extracted" | cut -d'|' -f3)"
            details="Failed password (invalid user)"
        fi
    elif echo "$line" | grep -q "Failed password for"; then
        extracted="$(echo "$line" | sed -n -E 's/.*Failed password for ([^ ]+) from ([0-9.]+) port ([0-9]+).*/\1|\2|\3/p')"
        if [ -n "$extracted" ]; then
            event_type="FAILED"
            username="$(echo "$extracted" | cut -d'|' -f1)"
            ip="$(echo "$extracted" | cut -d'|' -f2)"
            port="$(echo "$extracted" | cut -d'|' -f3)"
            details="Failed password"
        fi
    elif echo "$line" | grep -q "Invalid user"; then
        extracted="$(echo "$line" | sed -n -E 's/.*Invalid user ([^ ]+) from ([0-9.]+) port ([0-9]+).*/\1|\2|\3/p')"
        if [ -n "$extracted" ]; then
            event_type="FAILED"
            username="$(echo "$extracted" | cut -d'|' -f1)"
            ip="$(echo "$extracted" | cut -d'|' -f2)"
            port="$(echo "$extracted" | cut -d'|' -f3)"
            details="Invalid user attempt"
        fi
    elif echo "$line" | grep -q "Accepted password for"; then
        extracted="$(echo "$line" | sed -n -E 's/.*Accepted password for ([^ ]+) from ([0-9.]+) port ([0-9]+).*/\1|\2|\3/p')"
        if [ -n "$extracted" ]; then
            event_type="SUCCESS"
            username="$(echo "$extracted" | cut -d'|' -f1)"
            ip="$(echo "$extracted" | cut -d'|' -f2)"
            port="$(echo "$extracted" | cut -d'|' -f3)"
            details="Accepted password"
        fi
    elif echo "$line" | grep -q "Accepted publickey for"; then
        extracted="$(echo "$line" | sed -n -E 's/.*Accepted publickey for ([^ ]+) from ([0-9.]+) port ([0-9]+).*/\1|\2|\3/p')"
        if [ -n "$extracted" ]; then
            event_type="SUCCESS"
            username="$(echo "$extracted" | cut -d'|' -f1)"
            ip="$(echo "$extracted" | cut -d'|' -f2)"
            port="$(echo "$extracted" | cut -d'|' -f3)"
            details="Accepted publickey"
        fi
    else
        return 1
    fi

    [ -z "$ip" ] && return 1
    if ! is_valid_ip "$ip"; then
        return 1
    fi

    echo "${epoch}|${iso_date}|SSH|${event_type}|${username}|${ip}|${port}|${details}"
    return 0
}

# Parse an entire SSH log file or journalctl source
parse_ssh_log() {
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
    elif [ -f "/var/log/auth.log" ] && [ -r "/var/log/auth.log" ]; then
        target_file="/var/log/auth.log"
        source_desc="System Log: /var/log/auth.log"
    elif [ -f "/var/log/secure" ] && [ -r "/var/log/secure" ]; then
        target_file="/var/log/secure"
        source_desc="System Log: /var/log/secure"
    elif command -v journalctl >/dev/null 2>&1; then
        source_desc="Systemd journalctl (ssh)"
    else
        target_file="$(resolve_path "${SAMPLE_SSH_SUSPICIOUS:-data/sample_logs/ssh_suspicious.log}")"
        source_desc="Sample Fallback: $(basename "$target_file")"
    fi

    print_info "Parsing SSH logs from: ${source_desc}"

    local count=0
    if [ -n "$target_file" ] && [ -f "$target_file" ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            parsed="$(parse_ssh_line "$line")"
            if [ -n "$parsed" ]; then
                echo "$parsed" >> "$norm_file"
                count=$((count + 1))
            fi
        done < "$target_file"
    elif command -v journalctl >/dev/null 2>&1; then
        while IFS= read -r line || [ -n "$line" ]; do
            parsed="$(parse_ssh_line "$line")"
            if [ -n "$parsed" ]; then
                echo "$parsed" >> "$norm_file"
                count=$((count + 1))
            fi
        done < <(journalctl -u ssh -u sshd --no-pager -n 500 2>/dev/null)
    fi

    print_success "Parsed ${count} SSH authentication event(s)."
    echo "$count"
}
