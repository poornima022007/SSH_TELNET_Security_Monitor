#!/bin/bash
# ==============================================================================
# lib/colors.sh - Terminal Styling, Colors, and Visual Formatting Helpers
# ==============================================================================

# Check if color is supported and enabled
if [ "${ENABLE_COLOR:-1}" -eq 1 ] && [ -t 1 ]; then
    C_RESET="\033[0m"
    C_BOLD="\033[1m"
    C_DIM="\033[2m"
    C_ITALIC="\033[3m"
    C_UNDERLINE="\033[4m"

    # Foreground Colors
    C_BLACK="\033[30m"
    C_RED="\033[31m"
    C_GREEN="\033[32m"
    C_YELLOW="\033[33m"
    C_BLUE="\033[34m"
    C_MAGENTA="\033[35m"
    C_CYAN="\033[36m"
    C_WHITE="\033[37m"

    # Bright Foreground Colors
    C_BRIGHT_RED="\033[91m"
    C_BRIGHT_GREEN="\033[92m"
    C_BRIGHT_YELLOW="\033[93m"
    C_BRIGHT_BLUE="\033[94m"
    C_BRIGHT_MAGENTA="\033[95m"
    C_BRIGHT_CYAN="\033[96m"
    C_BRIGHT_WHITE="\033[97m"

    # Background Colors
    C_BG_RED="\033[41m"
    C_BG_GREEN="\033[42m"
    C_BG_YELLOW="\033[43m"
    C_BG_BLUE="\033[44m"
    C_BG_MAGENTA="\033[45m"
    C_BG_CYAN="\033[46m"
else
    C_RESET=""
    C_BOLD=""
    C_DIM=""
    C_ITALIC=""
    C_UNDERLINE=""
    C_BLACK=""
    C_RED=""
    C_GREEN=""
    C_YELLOW=""
    C_BLUE=""
    C_MAGENTA=""
    C_CYAN=""
    C_WHITE=""
    C_BRIGHT_RED=""
    C_BRIGHT_GREEN=""
    C_BRIGHT_YELLOW=""
    C_BRIGHT_BLUE=""
    C_BRIGHT_MAGENTA=""
    C_BRIGHT_CYAN=""
    C_BRIGHT_WHITE=""
    C_BG_RED=""
    C_BG_GREEN=""
    C_BG_YELLOW=""
    C_BG_BLUE=""
    C_BG_MAGENTA=""
    C_BG_CYAN=""
fi

# Print section banner
print_banner() {
    local title="$1"
    echo -e "${C_BOLD}${C_CYAN}================================================================================${C_RESET}"
    echo -e "${C_BOLD}${C_BRIGHT_WHITE}  $title${C_RESET}"
    echo -e "${C_BOLD}${C_CYAN}================================================================================${C_RESET}"
}

# Print subheader
print_header() {
    local text="$1"
    echo -e "\n${C_BOLD}${C_BRIGHT_CYAN}>>> ${text}${C_RESET}"
}

# Status message functions
print_info() {
    echo -e "${C_BRIGHT_BLUE}[*] INFO:${C_RESET} $1"
}

print_success() {
    echo -e "${C_BRIGHT_GREEN}[+] SUCCESS:${C_RESET} $1"
}

print_warning() {
    echo -e "${C_BRIGHT_YELLOW}[!] WARNING:${C_RESET} $1"
}

print_error() {
    echo -e "${C_BRIGHT_RED}[-] ERROR:${C_RESET} $1" >&2
}

print_alert() {
    echo -e "${C_BG_RED}${C_BRIGHT_WHITE}${C_BOLD} [ ALERT ] ${C_RESET} ${C_BRIGHT_RED}${C_BOLD}$1${C_RESET}"
}

# Formatted risk badge
format_risk_badge() {
    local risk="$1"
    case "$risk" in
        HIGH|High|high)
            echo -e "${C_BG_RED}${C_BRIGHT_WHITE}${C_BOLD} HIGH ${C_RESET}"
            ;;
        MEDIUM|Medium|medium)
            echo -e "${C_BG_YELLOW}${C_BLACK}${C_BOLD} MED  ${C_RESET}"
            ;;
        LOW|Low|low)
            echo -e "${C_BG_GREEN}${C_BLACK}${C_BOLD} LOW  ${C_RESET}"
            ;;
        *)
            echo -e "${C_DIM}[$risk]${C_RESET}"
            ;;
    esac
}
