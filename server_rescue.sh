#!/bin/bash
# ================================================
# Server Rescue Script for cPanel/WHM Servers
# Version: 1.0.2 | Date: 2026-05-02
# Author: github.com/rumi-haque/cp-scnner
# Purpose: Scan + Cleanup + Harden compromised servers
# Safe for live servers - no service interruption
# ================================================

SCRIPT_VERSION="1.0.2"
SCRIPT_DATE="2026-05-02"
LOG="/root/rescue_report_$(date +%Y%m%d_%H%M%S).txt"
exec > >(tee -a "$LOG") 2>&1

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo "======================================"
echo " SERVER RESCUE SCRIPT v$SCRIPT_VERSION"
echo " Date: $SCRIPT_DATE"
echo " Host: $(hostname)"
echo " IP  : $(hostname -I | awk '{print $1}')"
echo " Time: $(date)"
echo "======================================"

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
    echo -e "${RED}[WARNING] Non-standard root users found: $NON_ROOT${NC}"
fi

echo ""
echo "--- 1.6 Port 23 outbound connections ---"
P23=$(ss -tunp | grep ":23 " | grep ESTAB | wc -l)
if [ "$P23" -gt 0 ]; then
    echo -e "${RED}[WARNING] $P23 established Telnet connections${NC}"
    ss -tunp | grep ":23 " | grep ESTAB | head -5
else
    echo -e "${GREEN}[CLEAN] No port 23 connections${NC}"
fi

echo ""
echo "--- 1.7 Firewall port 23 block ---"
if iptables -L OUTPUT -n | grep -q "dpt:23"; then
    echo -e "${GREEN}[BLOCKED]${NC}"
    iptables -L OUTPUT -n | grep "dpt:23"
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
echo "--- 1.9 Webshells in public_html (.php) ---"
SHELLS=$(find /home/*/public_html -name "*.php" -o -name "*.php5" \
    -o -name "*.php7" -o -name "*.phtml" 2>/dev/null \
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
echo "Checking RPM integrity (may take a moment)..."
RPM_CHECK=$(rpm -Va 2>/dev/null | grep -E "^..5" | grep -v "cpanel\|\.log\|\.conf" | head -10)
if [ -n "$RPM_CHECK" ]; then
    echo -e "${YELLOW}[MODIFIED FILES DETECTED]${NC}"
    echo "$RPM_CHECK"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- 1.15 Files recently modified in /etc ---"
find /etc -newer /etc/group -type f 2>/dev/null \
    | grep -v "\.log\|resolv\|hosts\|adjtime\|machine-id\|random-seed" \
    | head -15

# ══════════════════════════════════════════
# SECTION 2: CLEANUP
# ══════════════════════════════════════════
echo ""
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo -e "${CYAN} SECTION 2: CLEANUP${NC}"
echo -e "${CYAN}══════════════════════════════════════${NC}"

echo ""
echo "--- 2.1 Killing nuclear.x86 and botnet processes ---"
BEFORE=$(ps aux | grep -E 'nuclear|\.x86|\.arm|\.mips|\.mpsl' | grep -v grep | wc -l)
echo "Before: $BEFORE processes"
kill -9 2834 2>/dev/null
ps aux | grep -E 'nuclear|\.x86|\.arm|\.mips|\.mpsl' | grep -v grep \
    | awk '{print $2}' | xargs -r kill -9
sleep 2
AFTER=$(ps aux | grep -E 'nuclear|\.x86|\.arm|\.mips|\.mpsl' | grep -v grep | wc -l)
echo "After: $AFTER processes"

echo ""
echo "--- 2.2 Removing ELF binaries from temp directories ---"
find /tmp /var/tmp /dev/shm -type f 2>/dev/null | while read f; do
    if file "$f" 2>/dev/null | grep -q ELF; then
        echo -e "${RED}Removed ELF:${NC} $f"
        rm -f "$f"
    fi
done
echo "Done"

echo ""
echo "--- 2.3 Removing known malware files ---"
MALFILES=(
    "/var/tmp/FEUP3j"
    "/var/tmp/O0e6ec"
    "/root/nuclear.x86"
    "/root/nuclear.x86.bak"
    "/root/malware.sh"
)
for f in "${MALFILES[@]}"; do
    if [ -f "$f" ]; then
        echo -e "${RED}Removed:${NC} $f"
        rm -f "$f"
    fi
done
echo "Done"

echo ""
echo "--- 2.4 Removing unauthorized root users ---"
for user in harmonny rootx; do
    if grep -q "^$user" /etc/passwd; then
        pkill -u "$user" 2>/dev/null
        sed -i "/^$user/d" /etc/passwd
        sed -i "/^$user/d" /etc/shadow
        sed -i "/^$user/d" /etc/group
        sed -i "/^$user/d" /etc/gshadow
        echo -e "${RED}Removed user:${NC} $user"
    fi
done
echo "Root users now: $(awk -F: '($3==0){print $1}' /etc/passwd | tr '\n' ' ')"

echo ""
echo "--- 2.5 Clearing cPanel sessions ---"
rm -rf /var/cpanel/sessions/raw/* 2>/dev/null
echo "Sessions cleared"

# ══════════════════════════════════════════
# SECTION 3: HARDENING
# ══════════════════════════════════════════
echo ""
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo -e "${CYAN} SECTION 3: HARDENING${NC}"
echo -e "${CYAN}══════════════════════════════════════${NC}"

echo ""
echo "--- 3.1 Blocking port 23 outbound ---"
if iptables -L OUTPUT -n | grep -q "dpt:23"; then
    echo -e "${GREEN}Already blocked - OK${NC}"
else
    iptables -I OUTPUT 1 -p tcp --dport 23 -j DROP
    echo "Rule added"
fi

echo ""
echo "--- 3.2 Making port 23 block permanent via csfpost.sh ---"
if ! grep -q "dpt:23" /usr/local/csf/bin/csfpost.sh 2>/dev/null; then
    echo "iptables -I OUTPUT 1 -p tcp --dport 23 -j DROP" >> /usr/local/csf/bin/csfpost.sh
    chmod +x /usr/local/csf/bin/csfpost.sh
    echo "Added to csfpost.sh"
else
    echo -e "${GREEN}Already in csfpost.sh - OK${NC}"
fi

echo ""
echo "--- 3.3 Blocking attacker IPs ---"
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
echo "--- 3.4 Removing dangerous CSF allow entries ---"
if grep -q "103.7.121.36/0" /etc/csf/csf.allow; then
    sed -i '/103.7.121.36\/0/d' /etc/csf/csf.allow
    echo "Removed dangerous /0 whitelist entry"
else
    echo -e "${GREEN}No dangerous entries found - OK${NC}"
fi

echo ""
echo "--- 3.5 Restarting CSF firewall ---"
csf -r > /dev/null 2>&1 && echo -e "${GREEN}CSF restarted OK${NC}" || echo "CSF restart failed"

echo ""
echo "--- 3.6 Restarting failed services ---"
for svc in cphulkd cpgreylistd; do
    systemctl restart "$svc" 2>/dev/null \
        && echo "Restarted: $svc" \
        || echo "Could not restart: $svc"
done

# ══════════════════════════════════════════
# SECTION 4: FINAL STATUS
# ══════════════════════════════════════════
echo ""
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo -e "${CYAN} SECTION 4: FINAL STATUS${NC}"
echo -e "${CYAN}══════════════════════════════════════${NC}"
echo ""

NPROC=$(ps aux | grep -E 'nuclear|\.x86|\.arm|\.mips' | grep -v grep | wc -l)
P23E=$(ss -tunp | grep ':23 ' | grep ESTAB | wc -l)
FW23=$(iptables -L OUTPUT -n | grep -c 'dpt:23')
ROOTU=$(awk -F: '($3==0){print $1}' /etc/passwd | tr '\n' ' ')
ELFCOUNT=$(find /tmp /var/tmp /dev/shm -type f 2>/dev/null | xargs file 2>/dev/null | grep -c ELF)

[ "$NPROC" -eq 0 ] && echo -e "Malware processes   : ${GREEN}CLEAN${NC}" \
    || echo -e "Malware processes   : ${RED}$NPROC STILL RUNNING${NC}"

[ "$P23E" -eq 0 ] && echo -e "Port 23 connections : ${GREEN}CLEAN${NC}" \
    || echo -e "Port 23 connections : ${RED}$P23E ESTABLISHED${NC}"

[ "$FW23" -gt 0 ] && echo -e "Port 23 firewall    : ${GREEN}BLOCKED${NC}" \
    || echo -e "Port 23 firewall    : ${RED}NOT BLOCKED${NC}"

[ "$ELFCOUNT" -eq 0 ] && echo -e "ELF in /tmp         : ${GREEN}CLEAN${NC}" \
    || echo -e "ELF in /tmp         : ${RED}$ELFCOUNT FILES FOUND${NC}"

echo -e "Root users          : ${YELLOW}$ROOTU${NC}"
echo ""
echo "Report saved: $LOG"
echo ""
echo "======================================"
echo " MANUAL STEPS STILL REQUIRED:"
echo "======================================"
echo " 1. passwd root                        (change root password)"
echo " 2. cat /root/.ssh/authorized_keys     (remove unknown SSH keys)"
echo " 3. Notify hosted customers            (their passwords are compromised)"
echo " 4. Scan all /home accounts for shells (imunify360-agent malware on-demand run --path /home)"
echo " 5. Plan server rebuild                (only true remediation)"
echo "======================================"
echo " DONE - $(date)"
echo " Version: $SCRIPT_VERSION"
echo "======================================"
