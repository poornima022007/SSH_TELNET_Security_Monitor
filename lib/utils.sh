#!/bin/bash
# ==============================================================================
# lib/utils.sh - Utility Functions, Path Resolvers, and Timestamp Handlers
# ==============================================================================

# Determine project root directory reliably
get_project_root() {
    if [ -n "${PROJECT_ROOT:-}" ] && [ -d "$PROJECT_ROOT" ]; then
        echo "$PROJECT_ROOT"
        return
    fi
    local dir
    dir="$(dirname "$0")"
    if [ "$dir" = "." ] || [ -z "$dir" ]; then
        pwd
    elif [ -d "${dir}/config" ]; then
        (cd "$dir" && pwd)
    elif [ -d "${dir}/../config" ]; then
        (cd "${dir}/.." && pwd)
    else
        pwd
    fi
}

PROJECT_ROOT="$(get_project_root)"

# Ensure required project directories exist
ensure_dirs() {
    local root="${PROJECT_ROOT:-.}"
    mkdir -p "${root}/data/sample_logs"
    mkdir -p "${root}/reports"
    mkdir -p "${root}/config"
}

# Resolve relative path to absolute project path
resolve_path() {
    local path="$1"
    local root="${PROJECT_ROOT:-.}"
    case "$path" in
        /*|[A-Za-z]:*)
            echo "$path"
            ;;
        *)
            echo "${root}/${path}"
            ;;
    esac
}

# Convert month 3-letter name to 2-digit number
month_to_num() {
    local m="$1"
    case "$m" in
        Jan|JAN|jan) echo "01" ;;
        Feb|FEB|feb) echo "02" ;;
        Mar|MAR|mar) echo "03" ;;
        Apr|APR|apr) echo "04" ;;
        May|MAY|may) echo "05" ;;
        Jun|JUN|jun) echo "06" ;;
        Jul|JUL|jul) echo "07" ;;
        Aug|AUG|aug) echo "08" ;;
        Sep|SEP|sep) echo "09" ;;
        Oct|OCT|oct) echo "10" ;;
        Nov|NOV|nov) echo "11" ;;
        Dec|DEC|dec) echo "12" ;;
        *) echo "01" ;;
    esac
}

# Convert various log timestamp formats to Unix Epoch seconds
# Uses standard Linux date -d and sed
date_to_epoch() {
    local raw_date="$1"
    local year="${2:-2026}"

    # If already an integer epoch
    if echo "$raw_date" | grep -E -q '^[0-9]{9,12}$'; then
        echo "$raw_date"
        return 0
    fi

    # Try ISO date pattern: YYYY-MM-DD HH:MM:SS or YYYY-MM-DDTHH:MM:SS
    local iso_match
    iso_match="$(echo "$raw_date" | sed -n -E 's/.*([0-9]{4}-[0-9]{2}-[0-9]{2})[T ]([0-9]{2}:[0-9]{2}:[0-9]{2}).*/\1 \2/p')"
    if [ -n "$iso_match" ]; then
        local ep
        ep="$(date -d "$iso_match" +%s 2>/dev/null)"
        if [ -n "$ep" ] && [ "$ep" -gt 0 ] 2>/dev/null; then
            echo "$ep"
            return 0
        fi
    fi

    # Try Syslog pattern: Mmm DD HH:MM:SS
    local mon day time
    mon="$(echo "$raw_date" | awk '{print $1}')"
    day="$(echo "$raw_date" | awk '{print $2}')"
    time="$(echo "$raw_date" | awk '{print $3}')"

    if [ -n "$mon" ] && [ -n "$day" ] && [ -n "$time" ]; then
        local mm
        mm="$(month_to_num "$mon")"
        if [ ${#day} -eq 1 ]; then
            day="0${day}"
        fi
        local ep
        ep="$(date -d "${year}-${mm}-${day} ${time}" +%s 2>/dev/null)"
        if [ -n "$ep" ] && [ "$ep" -gt 0 ] 2>/dev/null; then
            echo "$ep"
            return 0
        fi
    fi

    # Direct fallback
    local ep_direct
    ep_direct="$(date -d "$raw_date" +%s 2>/dev/null)"
    if [ -n "$ep_direct" ] && [ "$ep_direct" -gt 0 ] 2>/dev/null; then
        echo "$ep_direct"
        return 0
    fi

    echo "0"
    return 1
}

# Convert Unix Epoch seconds back to human-readable date
epoch_to_date() {
    local epoch="$1"
    if echo "$epoch" | grep -E -q '^[0-9]+$' && [ "$epoch" -gt 0 ] 2>/dev/null; then
        date -d "@${epoch}" "+%Y-%m-%d %H:%M:%S" 2>/dev/null || date -D "%s" -d "$epoch" "+%Y-%m-%d %H:%M:%S" 2>/dev/null || echo "1970-01-01 00:00:00"
    else
        echo "N/A"
    fi
}

# Check if an IP address is valid IPv4
is_valid_ip() {
    local ip="$1"
    if ! echo "$ip" | grep -E -q '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
        return 1
    fi
    local o1 o2 o3 o4
    o1="$(echo "$ip" | cut -d'.' -f1)"
    o2="$(echo "$ip" | cut -d'.' -f2)"
    o3="$(echo "$ip" | cut -d'.' -f3)"
    o4="$(echo "$ip" | cut -d'.' -f4)"
    [ "$o1" -le 255 ] && [ "$o2" -le 255 ] && [ "$o3" -le 255 ] && [ "$o4" -le 255 ]
}

# Check if a value is a valid non-negative integer
is_integer() {
    echo "$1" | grep -E -q '^[0-9]+$'
}

# Clean or initialize normalized event log
clean_normalized_log() {
    local nlog
    nlog="$(resolve_path "${NORMALIZED_LOG:-data/normalized_events.log}")"
    mkdir -p "$(dirname "$nlog")"
    : > "$nlog"
}
