#!/bin/bash
# ================================================
# Server Rescue Script for cPanel/WHM Servers
# Version: 1.0.3 | Date: 2026-05-02
# Author: github.com/rumi-haque/cp-scnner
# Purpose: Scan + Cleanup + Harden + Session IOC
# Safe for live servers - no service interruption
# ================================================

SCRIPT_VERSION="1.0.3"
SCRIPT_DATE="2026-05-02"
LOG="/root/rescue_report_$(date +%Y%m%d_%H%M%S).txt"
exec > >(tee -a "$LOG") 2>&1

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

SESSIONS_DIR="/var/cpanel/sessions"
ACCESS_LOG="/usr/local/cpanel/logs/access_log"
PURGE=0
VERBOSE=0

echo "======================================"
echo " SERVER RESCUE SCRIPT v$SCRIPT_VERSION"
echo " Date: $SCRIPT_DATE"
echo " Host: $(hostname)"
echo " IP  : $(hostname -I | awk '{print $1}')"
echo " Time: $(date)"
echo "======================================"

# ══════════════════════════════════════════
# SESSION IOC SCANNER FUNCTIONS
# ══════════════════════════════════════════

FINDINGS=()
FINDING_SESSIONS=()
FINDING_TOKENS=()
FINDING_SEVERITIES=()
COUNT_CRITICAL=0
COUNT_WARNING=0
COUNT_INFO=0
COUNT_ATTEMPT=0

get_field() {
    local file="$1" key="$2"
    grep "^${key}=" "$file" | head -1 | cut -d= -f2-
}

hr() {
    echo "    ----------------------------------------------------------------"
}

report_finding() {
    local severity="$1"
    local session_file="$2"
    local token_val="$3"
    local message="$4"

    local sev_rank=0
    case "$severity" in
        CRITICAL) sev_rank=3 ;;
        WARNING)  sev_rank=2 ;;
        ATTEMPT)  sev_rank=1 ;;
        INFO)     sev_rank=0 ;;
    esac

    local i found=0 prev_sev prev_rank
    for i in "${!FINDING_SESSIONS[@]}"; do
        if [ "${FINDING_SESSIONS[$i]}" = "$session_file" ]; then
            found=1
            prev_sev="${FINDING_SEVERITIES[$i]}"
            case "$prev_sev" in
                CRITICAL) prev_rank=3 ;;
                WARNING)  prev_rank=2 ;;
                ATTEMPT)  prev_rank=1 ;;
                INFO)     prev_rank=0 ;;
            esac
            if [ "$sev_rank" -le "$prev_rank" ]; then
                return
            fi
            FINDING_SEVERITIES[$i]="$severity"
            [ -n "$token_val" ] && FINDING_TOKENS[$i]="$token_val"
            local j
            for j in "${!FINDINGS[@]}"; do
                local entry="${FINDINGS[$j]}"
                local entry_sev="${entry%%|*}"
                local entry_file="${entry#*|}"; entry_file="${entry_file%%|*}"
                if [ "$entry_file" = "$session_file" ] && [ "$entry_sev" = "$prev_sev" ]; then
                    FINDINGS[$j]="${severity}|${session_file}|${message}"
                    break
                fi
            done
            case "$prev_sev" in
                CRITICAL) COUNT_CRITICAL=$((COUNT_CRITICAL - 1)) ;;
                WARNING)  COUNT_WARNING=$((COUNT_WARNING - 1))   ;;
                ATTEMPT)  COUNT_ATTEMPT=$((COUNT_ATTEMPT - 1))   ;;
                INFO)     COUNT_INFO=$((COUNT_INFO - 1))         ;;
            esac
            break
        fi
    done

    if [ "$found" -eq 0 ]; then
        FINDING_SESSIONS+=("$session_file")
        FINDING_TOKENS+=("$token_val")
        FINDING_SEVERITIES+=("$severity")
        FINDINGS+=("${severity}|${session_file}|${message}")
    fi

    case "$severity" in
        CRITICAL) COUNT_CRITICAL=$((COUNT_CRITICAL + 1)) ;;
        WARNING)  COUNT_WARNING=$((COUNT_WARNING + 1))   ;;
        ATTEMPT)  COUNT_ATTEMPT=$((COUNT_ATTEMPT + 1))   ;;
        INFO)     COUNT_INFO=$((COUNT_INFO + 1))         ;;
    esac

    echo "[${severity}] ${message}: ${session_file}"
}

check_token_denied_with_injected_token() {
    local session_file="$1"
    grep -q '^token_denied='      "$session_file" || return
    grep -q '^cp_security_token=' "$session_file" || return

    local token_val external_auth internal_auth hasroot tfa used
    token_val=$(get_field      "$session_file" cp_security_token)
    external_auth=$(get_field  "$session_file" successful_external_auth_with_timestamp)
    internal_auth=$(get_field  "$session_file" successful_internal_auth_with_timestamp)
    hasroot=$(get_field        "$session_file" hasroot)
    tfa=$(get_field            "$session_file" tfa_verified)
    used=""
    if [ -r "$ACCESS_LOG" ]; then
        used=$(grep -aF -- "$token_val" "$ACCESS_LOG" | grep -m1 " 200 ")
    fi

    local has_auth_markers=0
    if [ -n "$external_auth" ] || [ -n "$internal_auth" ] \
       || [ "$hasroot" = "1" ] || [ "$tfa" = "1" ] || [ -n "$used" ]; then
        has_auth_markers=1
    fi

    if grep -q '^origin_as_string=.*method=badpass' "$session_file"; then
        if [ "$has_auth_markers" -eq 1 ]; then
            report_finding CRITICAL "$session_file" "$token_val" \
                "Exploitation artifact - token_denied with injected cp_security_token (badpass origin, token used)"
        else
            if grep -q '^pass=' "$session_file"; then
                return
            fi
            report_finding INFO "$session_file" "$token_val" \
                "Possible injected session (badpass origin, no usage observed)"
        fi
    elif grep -q '^origin_as_string=.*method=handle_form_login' "$session_file" || \
         grep -q '^origin_as_string=.*method=create_user_session' "$session_file" || \
         grep -q '^origin_as_string=.*method=handle_auth_transfer' "$session_file"; then
        return
    else
        report_finding WARNING "$session_file" "$token_val" \
            "Suspicious session with token_denied + cp_security_token (non-badpass origin)"
    fi
}

check_preauth_with_auth_attrs() {
    local session_file="$1"
    local session_name preauth_file
    session_name=$(basename "$session_file")
    preauth_file="$SESSIONS_DIR/preauth/$session_name"

    [ -f "$preauth_file" ] || return

    local marker
    if grep -qE '^successful_external_auth_with_timestamp=' "$session_file"; then
        marker="successful_external_auth_with_timestamp"
    elif grep -qE '^successful_internal_auth_with_timestamp=' "$session_file"; then
        marker="successful_internal_auth_with_timestamp"
    else
        return
    fi

    report_finding CRITICAL "$session_file" \
        "$(get_field "$session_file" cp_security_token)" \
        "Injected session - ${marker} present in pre-auth session"
}

check_tfa_with_bad_origin() {
    local session_file="$1"
    grep -qE '^tfa_verified=1$' "$session_file" || return
    grep -q '^origin_as_string=.*method=handle_form_login'    "$session_file" && return
    grep -q '^origin_as_string=.*method=create_user_session'  "$session_file" && return
    grep -q '^origin_as_string=.*method=handle_auth_transfer' "$session_file" && return

    report_finding WARNING "$session_file" \
        "$(get_field "$session_file" cp_security_token)" \
        "Session with tfa_verified=1 but suspicious origin"
}

check_malformed_session_line() {
    local session_file="$1"
    grep -nE -v '^[A-Za-z_][A-Za-z0-9_]*=|^[[:space:]]*$' \
        "$session_file" >/dev/null 2>&1 || return

    report_finding CRITICAL "$session_file" \
        "$(get_field "$session_file" cp_security_token)" \
        "Malformed session line(s) detected (not key=value - newline injection footprint)"
}

check_badpass_with_auth_markers() {
    local session_file="$1"
    grep -q '^origin_as_string=.*method=badpass' "$session_file" || return

    local markers=()
    grep -q '^successful_external_auth_with_timestamp=' "$session_file" \
        && markers+=("successful_external_auth_with_timestamp")
    grep -q '^successful_internal_auth_with_timestamp=' "$session_file" \
        && markers+=("successful_internal_auth_with_timestamp")
    grep -qE '^hasroot=1$'      "$session_file" && markers+=("hasroot=1")
    grep -qE '^tfa_verified=1$' "$session_file" && markers+=("tfa_verified=1")

    [ "${#markers[@]}" -gt 0 ] || return

    local joined
    joined=$(IFS=,; echo "${markers[*]}")
    report_finding CRITICAL "$session_file" \
        "$(get_field "$session_file" cp_security_token)" \
        "badpass origin combined with authenticated markers ($joined)"
}

check_failed_exploit_attempt() {
    local session_file="$1"
    grep -q '^origin_as_string=.*method=badpass' "$session_file" || return
    grep -q '^token_denied=' "$session_file" || return
    grep -q '^successful_internal_auth_with_timestamp=' "$session_file" && return
    grep -q '^successful_external_auth_with_timestamp=' "$session_file" && return
    grep -q '^pass=' "$session_file" || return

    report_finding ATTEMPT "$session_file" \
        "$(get_field "$session_file" cp_security_token)" \
        "Failed exploit attempt (badpass origin, token_denied, no auth markers, anomalous pass= line)"
}

scan_sessions() {
    local session_file
    while IFS= read -r -d '' session_file; do
        check_token_denied_with_injected_token "$session_file"
        check_preauth_with_auth_attrs          "$session_file"
        check_tfa_with_bad_origin              "$session_file"
        check_malformed_session_line           "$session_file"
        check_badpass_with_auth_markers        "$session_file"
        check_failed_exploit_attempt           "$session_file"
    done < <(find "$SESSIONS_DIR/raw" -type f -print0 2>/dev/null)
}

print_session_summary() {
    local total=$((COUNT_CRITICAL + COUNT_WARNING + COUNT_INFO + COUNT_ATTEMPT))

    echo ""
    echo "================================================================="
    echo "                   SESSION SCAN SUMMARY"
    echo "================================================================="
    echo "  CRITICAL findings : $COUNT_CRITICAL"
    echo "  WARNING  findings : $COUNT_WARNING"
    echo "  ATTEMPT  findings : $COUNT_ATTEMPT"
    echo "  INFO     findings : $COUNT_INFO"
    echo "  Total             : $total"
    echo "-----------------------------------------------------------------"

    if [ "$total" -eq 0 ]; then
        echo -e "${GREEN}[+] No session indicators of compromise found.${NC}"
        return
    fi

    local i session token severity message found
    for i in "${!FINDING_SESSIONS[@]}"; do
        session="${FINDING_SESSIONS[$i]}"
        token="${FINDING_TOKENS[$i]}"
        severity="${FINDING_SEVERITIES[$i]}"
        found=0
        for entry in "${FINDINGS[@]}"; do
            local entry_sev entry_file entry_msg
            IFS='|' read -r entry_sev entry_file entry_msg <<< "$entry"
            if [ "$entry_file" = "$session" ] && [ "$entry_sev" = "$severity" ]; then
                message="$entry_msg"
                found=1
                break
            fi
        done
        echo ""
        echo "================================================================="
        echo "  SESSION: $session"
        echo "================================================================="
        printf "    [%-8s] %s\n" "$severity" "$message"

        if [ "$PURGE" -eq 1 ]; then
            echo "    [ACTION] Deleting: $session"
            rm -f -- "$session"
            local preauth_marker="$SESSIONS_DIR/preauth/$(basename "$session")"
            if [ -e "$preauth_marker" ]; then
                echo "    [ACTION] Deleting preauth: $preauth_marker"
                rm -f -- "$preauth_marker"
            fi
        fi
    done

    if [ "$COUNT_CRITICAL" -gt 0 ] || [ "$COUNT_WARNING" -gt 0 ]; then
        echo ""
        echo -e "${RED}[!] SESSION COMPROMISE INDICATORS DETECTED${NC}"
    fi
}

# ══════════════════════════════════════════
# SECTION 1: SCAN
# ══════════════════════════════════════════
echo ""
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo -e "${CYAN} SECTION 1: SCANNING${NC}"
echo -e "${CYAN}══════════════════════════════════════${NC}"

echo ""
echo "--- 1.1 Malware processes ---"
MALWARE_PROCS=$(ps aux | grep -E "nuclear|\.x86|\.arm|\.mips|\.mpsl|\.sh4|\.ppc|\.i686" | grep -v grep)
if [ -n "$MALWARE_PROCS" ]; then
    echo -e "${RED}[FOUND]${NC}"
    echo "$MALWARE_PROCS"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- 1.2 Processes with deleted executables ---"
ls -la /proc/*/exe 2>/dev/null | grep deleted \
    | grep -v "systemd\|NetworkManager\|imunify\|litespeed\|lsphp\|sshd\|php\|python\|perl\|node\|ruby\|java\|mysql\|dovecot\|exim\|spam\|clamav" \
    | head -20

echo ""
echo "--- 1.3 ELF binaries in temp directories ---"
ELF_FILES=$(find /tmp /var/tmp /dev/shm /root -type f 2>/dev/null \
    | xargs file 2>/dev/null | grep ELF)
if [ -n "$ELF_FILES" ]; then
    echo -e "${RED}[FOUND]${NC}"
    echo "$ELF_FILES"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- 1.4 Nuclear and botnet variants on disk ---"
NUCLEAR=$(find / \( -name "nuclear*" -o -name "*.x86" -o -name "*.arm" \
    -o -name "*.mips" -o -name "*.mpsl" -o -name "*.sh4" -o -name "*.ppc" \) \
    -not -path "/proc/*" -not -path "/sys/*" 2>/dev/null)
if [ -n "$NUCLEAR" ]; then
    echo -e "${RED}[FOUND]${NC}"
    echo "$NUCLEAR"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- 1.5 Unauthorized root users ---"
ROOT_USERS=$(awk -F: '($3==0){print $1}' /etc/passwd)
echo "$ROOT_USERS"
NON_ROOT=$(echo "$ROOT_USERS" | grep -v "^root$")
if [ -n "$NON_ROOT" ]; then
    echo -e "${RED}[WARNING] Non-standard root users: $NON_ROOT${NC}"
fi

echo ""
echo "--- 1.6 Port 23 outbound connections ---"
P23=$(ss -tunp | grep ":23 " | grep ESTAB | wc -l)
if [ "$P23" -gt 0 ]; then
    echo -e "${RED}[WARNING] $P23 established Telnet connections${NC}"
    ss -tunp | grep ":23 " | grep ESTAB | head -5
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- 1.7 Firewall port 23 block ---"
if iptables -L OUTPUT -n | grep -q "dpt:23"; then
    echo -e "${GREEN}[BLOCKED]${NC}"
else
    echo -e "${RED}[NOT BLOCKED]${NC}"
fi

echo ""
echo "--- 1.8 Suspicious cron entries ---"
BADCRON=$(grep -rE "wget|curl|chmod\s*777|\.x86|\.arm|nuclear|fav\.ico|bash -i|/dev/tcp" \
    /var/spool/cron/ /etc/cron.d/ /etc/crontab 2>/dev/null)
if [ -n "$BADCRON" ]; then
    echo -e "${RED}[FOUND]${NC}"
    echo "$BADCRON"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- 1.9 Webshells in public_html ---"
SHELLS=$(find /home/*/public_html \
    \( -name "*.php" -o -name "*.php5" -o -name "*.php7" -o -name "*.phtml" \) \
    -type f 2>/dev/null \
    | xargs grep -l "eval.*base64_decode\|shell_exec\|passthru\|system(\|assert(\|preg_replace.*\/e" \
    2>/dev/null | head -20)
if [ -n "$SHELLS" ]; then
    echo -e "${RED}[FOUND WEBSHELLS]${NC}"
    echo "$SHELLS"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- 1.10 SSH authorized keys ---"
if [ -s /root/.ssh/authorized_keys ]; then
    echo -e "${YELLOW}[CHECK MANUALLY]${NC}"
    cat /root/.ssh/authorized_keys
else
    echo -e "${GREEN}[EMPTY - OK]${NC}"
fi

echo ""
echo "--- 1.11 Suspicious outbound connections ---"
ss -tunp | grep ESTAB \
    | grep -v -E ":80 |:443 |:53 |:25 |:110 |:143 |:993 |:995 |:22 |:21 |:465 |:587 |:2083 |:2087 |:2086 |127\.0\.0\.1|::1"

echo ""
echo "--- 1.12 Recent logins ---"
last | head -20

echo ""
echo "--- 1.13 Suspicious wget/curl in bash history ---"
HISTORY=$(grep -E "wget|curl" /root/.bash_history 2>/dev/null \
    | grep -v "cpanel\|softaculous\|imunify\|jetbackup\|cloudlinux\|letsencrypt")
if [ -n "$HISTORY" ]; then
    echo -e "${YELLOW}[REVIEW]${NC}"
    echo "$HISTORY"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- 1.14 Modified system binaries ---"
RPM_CHECK=$(rpm -Va 2>/dev/null | grep -E "^..5" \
    | grep -v "cpanel\|\.log\|\.conf" | head -10)
if [ -n "$RPM_CHECK" ]; then
    echo -e "${YELLOW}[MODIFIED]${NC}"
    echo "$RPM_CHECK"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- 1.15 Files recently modified in /etc ---"
find /etc -newer /etc/group -type f 2>/dev/null \
    | grep -v "\.log\|resolv\|hosts\|adjtime\|machine-id\|random-seed" \
    | head -15

echo ""
echo "--- 1.16 Privileged users audit ---"
echo "UID 0 users:"
awk -F: '($3==0){print $1}' /etc/passwd
echo "Sudo/Wheel members:"
grep -E "^sudo|^wheel" /etc/group
echo "cPanel Resellers:"
cat /var/cpanel/resellers 2>/dev/null
echo "Login shell users:"
grep -v "nologin\|false\|sync\|halt\|shutdown" /etc/passwd \
    | awk -F: '{print $1, "UID:"$3, "Shell:"$7}'

# ══════════════════════════════════════════
# SECTION 2: SESSION IOC SCAN
# ══════════════════════════════════════════
echo ""
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo -e "${CYAN} SECTION 2: SESSION IOC SCAN${NC}"
echo -e "${CYAN}══════════════════════════════════════${NC}"

if [ -d "$SESSIONS_DIR/raw" ]; then
    echo "[*] Scanning cPanel session files for injection indicators..."
    scan_sessions
    print_session_summary
else
    echo -e "${YELLOW}[SKIP] Sessions directory not found: $SESSIONS_DIR/raw${NC}"
fi

# ══════════════════════════════════════════
# SECTION 3: CLEANUP
# ══════════════════════════════════════════
echo ""
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo -e "${CYAN} SECTION 3: CLEANUP${NC}"
echo -e "${CYAN}══════════════════════════════════════${NC}"

echo ""
echo "--- 3.1 Killing nuclear and botnet processes ---"
BEFORE=$(ps aux | grep -E 'nuclear|\.x86|\.arm|\.mips|\.mpsl' | grep -v grep | wc -l)
echo "Before: $BEFORE"
kill -9 2834 2>/dev/null
ps aux | grep -E 'nuclear|\.x86|\.arm|\.mips|\.mpsl' | grep -v grep \
    | awk '{print $2}' | xargs -r kill -9
sleep 2
AFTER=$(ps aux | grep -E 'nuclear|\.x86|\.arm|\.mips|\.mpsl' | grep -v grep | wc -l)
echo "After: $AFTER"

echo ""
echo "--- 3.2 Removing ELF binaries from temp directories ---"
find /tmp /var/tmp /dev/shm -type f 2>/dev/null | while read f; do
    if file "$f" 2>/dev/null | grep -q ELF; then
        echo -e "${RED}Removed:${NC} $f"
        rm -f "$f"
    fi
done
echo "Done"

echo ""
echo "--- 3.3 Removing known malware files ---"
MALFILES=(
    "/var/tmp/FEUP3j"
    "/var/tmp/O0e6ec"
    "/root/nuclear.x86"
    "/root/nuclear.x86.bak"
    "/root/nuclear.x86.1"
    "/root/nuclear.x86.2"
    "/root/nuclear.x86.3"
    "/root/nuclear.x86.4"
    "/root/nuclear.x86.5"
    "/root/nuclear.x86.6"
    "/root/nuclear.x86.7"
    "/root/nuclear.x86.8"
    "/root/nuclear.x86.9"
    "/root/malware.sh"
)
for f in "${MALFILES[@]}"; do
    if [ -f "$f" ]; then
        echo -e "${RED}Removed:${NC} $f"
        rm -f "$f"
    fi
done
# Also find any remaining nuclear files server-wide
find / -name "nuclear*" \
    -not -path "/proc/*" \
    -not -path "/sys/*" \
    -exec rm -f {} \; 2>/dev/null
echo "Done"

echo ""
echo "--- 3.4 Removing unauthorized root users ---"
for user in harmonny rootx; do
    if grep -q "^$user" /etc/passwd; then
        pkill -u "$user" 2>/dev/null
        sed -i "/^$user/d" /etc/passwd
        sed -i "/^$user/d" /etc/shadow
        sed -i "/^$user/d" /etc/group
        sed -i "/^$user/d" /etc/gshadow
        echo -e "${RED}Removed:${NC} $user"
    fi
done
echo "Root users now: $(awk -F: '($3==0){print $1}' /etc/passwd | tr '\n' ' ')"

echo ""
echo "--- 3.5 Clearing cPanel sessions ---"
rm -rf /var/cpanel/sessions/raw/* 2>/dev/null
echo "Sessions cleared"

echo ""
echo "--- 3.6 Disabling shell for all cPanel users ---"
for user in $(ls /home/); do
    if grep -q "^$user:" /etc/passwd; then
        usermod -s /sbin/nologin "$user" 2>/dev/null \
            && echo "Shell disabled: $user" \
            || echo "Skipped: $user"
    fi
done

echo ""
echo "--- 3.7 Force password expiry for all cPanel users ---"
for user in $(ls /home/); do
    if grep -q "^$user:" /etc/passwd; then
        chage -d 0 "$user" 2>/dev/null \
            && echo "Expired: $user" \
            || echo "Failed: $user"
    fi
done

# ══════════════════════════════════════════
# SECTION 4: HARDENING
# ══════════════════════════════════════════
echo ""
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo -e "${CYAN} SECTION 4: HARDENING${NC}"
echo -e "${CYAN}══════════════════════════════════════${NC}"

echo ""
echo "--- 4.1 Blocking port 23 outbound ---"
if iptables -L OUTPUT -n | grep -q "dpt:23"; then
    echo -e "${GREEN}Already blocked - OK${NC}"
else
    iptables -I OUTPUT 1 -p tcp --dport 23 -j DROP
    echo "Rule added"
fi

echo ""
echo "--- 4.2 Making port 23 block permanent ---"
if ! grep -q "dpt:23" /usr/local/csf/bin/csfpost.sh 2>/dev/null; then
    echo "iptables -I OUTPUT 1 -p tcp --dport 23 -j DROP" \
        >> /usr/local/csf/bin/csfpost.sh
    chmod +x /usr/local/csf/bin/csfpost.sh
    echo "Added to csfpost.sh"
else
    echo -e "${GREEN}Already in csfpost.sh - OK${NC}"
fi

echo ""
echo "--- 4.3 Blocking attacker IPs ---"
ATTACKER_IPS=(
    "87.121.84.78"
    "45.148.120.23"
    "68.183.190.253"
    "101.2.164.61"
    "103.65.134.76"
)
for ip in "${ATTACKER_IPS[@]}"; do
    if ! grep -q "$ip" /etc/csf/csf.deny 2>/dev/null; then
        csf -d "$ip" "Confirmed attacker IP" 2>/dev/null
        echo "Blocked: $ip"
    else
        echo -e "${GREEN}Already blocked: $ip${NC}"
    fi
done

echo ""
echo "--- 4.4 Removing dangerous CSF allow entries ---"
if grep -q "103.7.121.36/0" /etc/csf/csf.allow; then
    sed -i '/103.7.121.36\/0/d' /etc/csf/csf.allow
    echo "Removed dangerous /0 entry"
else
    echo -e "${GREEN}No dangerous entries - OK${NC}"
fi

echo ""
echo "--- 4.5 Restarting CSF ---"
csf -r > /dev/null 2>&1 \
    && echo -e "${GREEN}CSF restarted OK${NC}" \
    || echo "CSF restart failed"

echo ""
echo "--- 4.6 Restarting failed security services ---"
for svc in cphulkd cpgreylistd; do
    systemctl restart "$svc" 2>/dev/null \
        && echo "Restarted: $svc" \
        || echo "Could not restart: $svc"
done

# ══════════════════════════════════════════
# SECTION 5: FINAL STATUS
# ══════════════════════════════════════════
echo ""
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo -e "${CYAN} SECTION 5: FINAL STATUS${NC}"
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo ""

NPROC=$(ps aux | grep -E 'nuclear|\.x86|\.arm|\.mips' | grep -v grep | wc -l)
P23E=$(ss -tunp | grep ':23 ' | grep ESTAB | wc -l)
FW23=$(iptables -L OUTPUT -n | grep -c 'dpt:23')
ROOTU=$(awk -F: '($3==0){print $1}' /etc/passwd | tr '\n' ' ')
ELFCOUNT=$(find /tmp /var/tmp /dev/shm -type f 2>/dev/null \
    | xargs file 2>/dev/null | grep -c ELF)
SESS_TOTAL=$((COUNT_CRITICAL + COUNT_WARNING + COUNT_INFO + COUNT_ATTEMPT))

[ "$NPROC" -eq 0 ] \
    && echo -e "Malware processes   : ${GREEN}CLEAN${NC}" \
    || echo -e "Malware processes   : ${RED}$NPROC STILL RUNNING${NC}"

[ "$P23E" -eq 0 ] \
    && echo -e "Port 23 connections : ${GREEN}CLEAN${NC}" \
    || echo -e "Port 23 connections : ${RED}$P23E ESTABLISHED${NC}"

[ "$FW23" -gt 0 ] \
    && echo -e "Port 23 firewall    : ${GREEN}BLOCKED${NC}" \
    || echo -e "Port 23 firewall    : ${RED}NOT BLOCKED${NC}"

[ "$ELFCOUNT" -eq 0 ] \
    && echo -e "ELF in /tmp         : ${GREEN}CLEAN${NC}" \
    || echo -e "ELF in /tmp         : ${RED}$ELFCOUNT FILES${NC}"

[ "$COUNT_CRITICAL" -eq 0 ] \
    && echo -e "Session CRITICAL    : ${GREEN}NONE${NC}" \
    || echo -e "Session CRITICAL    : ${RED}$COUNT_CRITICAL FOUND${NC}"

[ "$SESS_TOTAL" -eq 0 ] \
    && echo -e "Session IOCs total  : ${GREEN}CLEAN${NC}" \
    || echo -e "Session IOCs total  : ${YELLOW}$SESS_TOTAL findings${NC}"

echo -e "Root users          : ${YELLOW}$ROOTU${NC}"
echo ""
echo "Report saved: $LOG"
echo ""
echo "======================================"
echo " MANUAL STEPS STILL REQUIRED:"
echo "======================================"
echo " 1. passwd root                        (change root password)"
echo " 2. cat /root/.ssh/authorized_keys     (remove unknown SSH keys)"
echo " 3. Notify hosted customers            (passwords compromised)"
echo " 4. imunify360-agent malware on-demand run --path /home"
echo " 5. Plan server rebuild                (only true remediation)"
echo "======================================"
echo " DONE - $(date)"
echo " Version: $SCRIPT_VERSION"
echo "======================================"

# Exit codes
if [ "$COUNT_CRITICAL" -gt 0 ] || [ "$COUNT_WARNING" -gt 0 ]; then
    exit 2
elif [ "$COUNT_ATTEMPT" -gt 0 ] || [ "$COUNT_INFO" -gt 0 ]; then
    exit 1
fi
exit 0
