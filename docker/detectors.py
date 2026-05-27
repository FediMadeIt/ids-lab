from scapy.all import ARP, TCP, UDP, DNS, DNSQR, Raw
from collections import defaultdict
from datetime import datetime, timedelta
import re
import math

arp_table        = {}
scan_tracker     = defaultdict(list)
syn_tracker      = defaultdict(list)
dns_tracker      = defaultdict(list)

# Alert cooldown — stops spam

COOLDOWN_SEC = 10
_last_alert = {}

def _should_alert(rule_name, key):
    now = datetime.now()
    last = _last_alert.get((rule_name, key))
    if last and (now - last).total_seconds() < COOLDOWN_SEC:
        return False
    _last_alert[(rule_name, key)] = now
    return True


# 1. ARP Spoofing


def detect_arp_spoof(pkt, alert):
    if not pkt.haslayer(ARP):
        return
    arp = pkt[ARP]
    if arp.op != 2:
        return
    ip  = arp.psrc
    mac = arp.hwsrc
    if ip in arp_table:
        if arp_table[ip] != mac:
            if _should_alert("ARP Spoofing", ip):
                alert("HIGH", "ARP Spoofing", mac, ip,
                      f"MAC changed: {arp_table[ip]} -> {mac}")
    arp_table[ip] = mac



# 2. Port Scanning (SYN, FIN, XMAS)


SCAN_THRESHOLD  = 15
SCAN_WINDOW_SEC = 3

def detect_port_scan(pkt, alert):
    if not pkt.haslayer(TCP):
        return
    tcp   = pkt[TCP]
    flags = tcp.flags
    src   = pkt.sprintf("%IP.src%")

    is_syn  = flags == 0x02
    is_fin  = flags == 0x01
    is_xmas = (flags & 0x29) == 0x29

    if not (is_syn or is_fin or is_xmas):
        return

    now = datetime.now()
    scan_tracker[src] = [
        t for t in scan_tracker[src]
        if now - t < timedelta(seconds=SCAN_WINDOW_SEC)
    ]
    scan_tracker[src].append(now)

    if len(scan_tracker[src]) >= SCAN_THRESHOLD:
        scan_type = "SYN" if is_syn else ("XMAS" if is_xmas else "FIN")
        rule = f"Port Scan ({scan_type})"
        if _should_alert(rule, src):
            alert("HIGH", rule, src, pkt.sprintf("%IP.dst%"),
                  f"{len(scan_tracker[src])} probes in {SCAN_WINDOW_SEC}s")



# 3. SYN Flood


SYN_THRESHOLD  = 20
SYN_WINDOW_SEC = 2

def detect_syn_flood(pkt, alert):
    if not pkt.haslayer(TCP):
        return
    if pkt[TCP].flags != 0x02:
        return
    dst = pkt.sprintf("%IP.dst%")
    src = pkt.sprintf("%IP.src%")
    now = datetime.now()
    syn_tracker[dst] = [
        t for t in syn_tracker[dst]
        if now - t < timedelta(seconds=SYN_WINDOW_SEC)
    ]
    syn_tracker[dst].append(now)
    if len(syn_tracker[dst]) >= SYN_THRESHOLD:
        if _should_alert("SYN Flood", dst):
            alert("HIGH", "SYN Flood", src, dst,
                  f"{len(syn_tracker[dst])} SYNs in {SYN_WINDOW_SEC}s")



# 4. DNS Exfiltration


DNS_RATE_THRESHOLD = 10
DNS_WINDOW_SEC     = 5
DNS_LEN_THRESHOLD  = 40
DNS_ENTROPY_THRESH = 3.5

def entropy(s):
    if not s:
        return 0
    freq = defaultdict(int)
    for c in s:
        freq[c] += 1
    length = len(s)
    return -sum((v/length) * math.log2(v/length) for v in freq.values())

def detect_dns_exfil(pkt, alert):
    if not (pkt.haslayer(DNS) and pkt.haslayer(DNSQR)):
        return
    if not pkt.haslayer(UDP):
        return
    if pkt[UDP].dport != 53:
        return
    src   = pkt.sprintf("%IP.src%")
    qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
    label = qname.split(".")[0]
    now   = datetime.now()
    dns_tracker[src] = [
        t for t in dns_tracker[src]
        if now - t < timedelta(seconds=DNS_WINDOW_SEC)
    ]
    dns_tracker[src].append(now)
    if len(dns_tracker[src]) >= DNS_RATE_THRESHOLD:
        if _should_alert("DNS Exfiltration (high rate)", src):
            alert("MEDIUM", "DNS Exfiltration (high rate)", src, qname,
                  f"{len(dns_tracker[src])} queries in {DNS_WINDOW_SEC}s")
        return
    if len(label) > DNS_LEN_THRESHOLD:
        if _should_alert("DNS Exfiltration (long label)", src):
            alert("MEDIUM", "DNS Exfiltration (long label)", src, qname,
                  f"Label length: {len(label)} chars")
        return
    e = entropy(label)
    if e > DNS_ENTROPY_THRESH and len(label) > 15:
        if _should_alert("DNS Exfiltration (high entropy)", src):
            alert("MEDIUM", "DNS Exfiltration (high entropy)", src, qname,
                  f"Entropy: {e:.2f}")



# 5. Payload Signatures


SIGNATURES = [
    (re.compile(rb"(?i)(union\s+select|or\s+1=1|'--|\bdrop\s+table\b|insert\s+into)"), "HIGH",   "SQLi Pattern"),
    (re.compile(rb"(?i)(/bin/sh|/bin/bash|cmd\.exe|powershell)"),                      "HIGH",   "Shell Command"),
    (re.compile(rb"(?i)(wget|curl).{0,30}(sh|bash|python)"),                           "HIGH",   "Download & Execute"),
    (re.compile(rb"(\.\./){3,}"),                                                       "MEDIUM", "Directory Traversal"),
    (re.compile(rb"(?i)<script[\s>]"),                                                  "MEDIUM", "XSS Pattern"),
]

def detect_payload_signatures(pkt, alert):
    if not pkt.haslayer(Raw):
        return
    payload = pkt[Raw].load
    src = pkt.sprintf("%IP.src%")
    dst = pkt.sprintf("%IP.dst%")
    for pattern, severity, name in SIGNATURES:
        if pattern.search(payload):
            if _should_alert(name, f"{src}->{dst}"):
                snippet = payload[:60].decode(errors="replace").replace("\n", " ")
                alert(severity, name, src, dst, f"payload: {snippet}")
