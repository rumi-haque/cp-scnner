#!/bin/bash
# Server Rescue Script - Scan + Fix + Harden + Monitor
# Safe for live cPanel/WHM servers

LOG="/root/rescue_report_$(date +%Y%m%d_%H%M%S).txt"
exec > >(tee -a "$LOG") 2>&1

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "======================================"
echo " SERVER RESCUE - $(date)"
echo " Host: $(hostname) | IP: $(hostname -I | awk '{print $1}')"
echo "======================================"

# ══════════════════════════════════════════
# SECTION 1: SCAN
# ══════════════════════════════════════════
echo ""
echo "══════════════════════════════════════"
echo " SECTION 1: SCANNING"
echo "══════════════════════════════════════"

echo ""
echo "--- Malware processes ---"
MALWARE_PROCS=$(ps aux | grep -E "nuclear|\.x86|\.arm|\.mips|\.mpsl" | grep -v grep)
if [ -n "$MALWARE_PROCS" ]; then
    echo -e "${RED}[FOUND]${NC}"
    echo "$MALWARE_PROCS"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- Deleted executable processes ---"
ls -la /proc/*/exe 2>/dev/null | grep deleted \
    | grep -v "systemd\|NetworkManager\|imunify\|litespeed\|lsphp\|sshd\|php\|python\|perl\|node\|ruby" \
    | head -20

echo ""
echo "--- ELF binaries in temp dirs ---"
ELF_FILES=$(find /tmp /var/tmp /dev/shm /root -type f 2>/dev/null \
    | xargs file 2>/dev/null | grep ELF)
if [ -n "$ELF_FILES" ]; then
    echo -e "${RED}[FOUND]${NC}"
    echo "$ELF_FILES"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- Nuclear variants on disk ---"
NUCLEAR=$(find / -name "nuclear*" -not -path "/proc/*" -not -path "/sys/*" 2>/dev/null)
if [ -n "$NUCLEAR" ]; then
    echo -e "${RED}[FOUND]${NC} $NUCLEAR"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- Unauthorized root users ---"
awk -F: '($3==0){print $1}' /etc/passwd

echo ""
echo "--- Port 23 outbound connections ---"
P23=$(ss -tunp | grep ":23 " | grep ESTAB | wc -l)
echo "Established: $P23"

echo ""
echo "--- Firewall port 23 block ---"
iptables -L OUTPUT -n | grep "dpt:23" && echo -e "${GREEN}[BLOCKED]${NC}" || echo -e "${RED}[NOT BLOCKED]${NC}"

echo ""
echo "--- Suspicious cron entries ---"
grep -rE "wget|curl|chmod\s*777|\.x86|\.arm|nuclear|fav\.ico|bash -i" \
    /var/spool/cron/ /etc/cron.d/ /etc/crontab 2>/dev/null \
    && echo -e "${RED}[FOUND SUSPICIOUS CRONS]${NC}" || echo -e "${GREEN}[CLEAN]${NC}"

echo ""
echo "--- Webshells in public_html ---"
SHELLS=$(find /home/*/public_html -name "*.php" -type f 2>/dev/null \
    | xargs grep -l "eval.*base64_decode\|shell_exec\|passthru\|system(" 2>/dev/null \
    | head -20)
if [ -n "$SHELLS" ]; then
    echo -e "${RED}[FOUND WEBSHELLS]${NC}"
    echo "$SHELLS"
else
    echo -e "${GREEN}[CLEAN]${NC}"
fi

echo ""
echo "--- SSH authorized keys ---"
if [ -s /root/.ssh/authorized_keys ]; then
    echo -e "${YELLOW}[CHECK MANUALLY]${NC}"
    cat /root/.ssh/authorized_keys
else
    echo -e "${GREEN}[EMPTY - OK]${NC}"
fi

echo ""
echo "--- Suspicious outbound connections ---"
ss -tunp | grep ESTAB \
    | grep -v -E ":80 |:443 |:53 |:25 |:110 |:143 |:993 |:995 |:22 |:21 |:465 |:587 |127\.0\.0\.1|::1"

echo ""
echo "--- Recent logins ---"
last | head -15

# ══════════════════════════════════════════
# SECTION 2: CLEANUP
# ══════════════════════════════════════════
echo ""
echo "══════════════════════════════════════"
echo " SECTION 2: CLEANUP"
echo "══════════════════════════════════════"

echo ""
echo "--- Killing nuclear.x86 processes ---"
BEFORE=$(ps aux | grep 'nuclear' | grep -v grep | wc -l)
echo "Before: $BEFORE"
kill -9 2834 2>/dev/null
ps aux | grep 'nuclear' | grep -v grep | awk '{print $2}' | xargs -r kill -9
sleep 2
AFTER=$(ps aux | grep 'nuclear' | grep -v grep | wc -l)
echo "After: $AFTER"

echo ""
echo "--- Removing ELF binaries from temp dirs ---"
find /tmp /var/tmp /dev/shm -type f 2>/dev/null | while read f; do
    if file "$f" 2>/dev/null | grep -q ELF; then
        echo "Removed: $f"
        rm -f "$f"
    fi
done

echo ""
echo "--- Removing known malware files ---"
for f in /var/tmp/FEUP3j /var/tmp/O0e6ec /root/nuclear.x86 /root/nuclear.x86.bak; do
    if [ -f "$f" ]; then
        echo "Removed: $f"
        rm -f "$f"
    fi
done

echo ""
echo "--- Removing unauthorized root users ---"
for user in harmonny rootx; do
    if grep -q "^$user" /etc/passwd; then
        sed -i "/^$user/d" /etc/passwd
        sed -i "/^$user/d" /etc/shadow
        sed -i "/^$user/d" /etc/group
        sed -i "/^$user/d" /etc/gshadow
        echo "Removed user: $user"
    fi
done

# ══════════════════════════════════════════
# SECTION 3: HARDENING
# ══════════════════════════════════════════
echo ""
echo "══════════════════════════════════════"
echo " SECTION 3: HARDENING"
echo "══════════════════════════════════════"

echo ""
echo "--- Blocking port 23 outbound ---"
if iptables -L OUTPUT -n | grep -q "dpt:23"; then
    echo "Already blocked - OK"
else
    iptables -I OUTPUT 1 -p tcp --dport 23 -j DROP
    echo "Rule added"
fi

echo ""
echo "--- Making port 23 block permanent ---"
if ! grep -q "dpt:23" /usr/local/csf/bin/csfpost.sh 2>/dev/null; then
    echo "iptables -I OUTPUT 1 -p tcp --dport 23 -j DROP" >> /usr/local/csf/bin/csfpost.sh
    echo "Added to csfpost.sh"
else
    echo "Already in csfpost.sh - OK"
fi

echo ""
echo "--- Blocking attacker IPs ---"
for ip in 87.121.84.78 45.148.120.23 68.183.190.253 101.2.164.61 103.65.134.76; do
    if ! grep -q "$ip" /etc/csf/csf.deny 2>/dev/null; then
        csf -d "$ip" "Attacker IP" 2>/dev/null
        echo "Blocked: $ip"
    else
        echo "Already blocked: $ip"
    fi
done

echo ""
echo "--- Removing dangerous CSF allow entry ---"
if grep -q "103.7.121.36/0" /etc/csf/csf.allow; then
    sed -i '/103.7.121.36\/0/d' /etc/csf/csf.allow
    echo "Removed dangerous /0 entry"
else
    echo "Already clean - OK"
fi

echo ""
echo "--- Restarting CSF ---"
csf -r > /dev/null 2>&1 && echo "CSF restarted OK" || echo "CSF restart failed"

# ══════════════════════════════════════════
# SECTION 4: FINAL STATUS
# ══════════════════════════════════════════
echo ""
echo "══════════════════════════════════════"
echo " SECTION 4: FINAL STATUS"
echo "══════════════════════════════════════"
echo ""
echo "Nuclear processes     : $(ps aux | grep 'nuclear' | grep -v grep | wc -l)"
echo "Port 23 ESTAB         : $(ss -tunp | grep ':23 ' | grep ESTAB | wc -l)"
echo "Port 23 firewall      : $(iptables -L OUTPUT -n | grep -c 'dpt:23') rule(s)"
echo "Root users            : $(awk -F: '($3==0){print $1}' /etc/passwd | tr '\n' ' ')"
echo "ELF in /tmp           : $(find /tmp /var/tmp /dev/shm -type f 2>/dev/null | xargs file 2>/dev/null | grep -c ELF)"
echo ""
echo "Report saved: $LOG"
echo ""
echo "======================================"
echo " MANUAL STEPS STILL NEEDED:"
echo "======================================"
echo " 1. passwd root                    (change root password)"
echo " 2. Check /root/.ssh/authorized_keys (remove unknown keys)"
echo " 3. Notify hosted customers        (passwords compromised)"
echo " 4. Plan server rebuild            (only true remediation)"
echo "======================================"
echo " DONE - $(date)"
echo "======================================"
