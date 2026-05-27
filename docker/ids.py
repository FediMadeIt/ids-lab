from scapy.all import sniff, get_if_list
from detectors import (
    detect_arp_spoof,
    detect_port_scan,
    detect_syn_flood,
    detect_dns_exfil,
    detect_payload_signatures,
)
from colorama import init, Fore, Style
from datetime import datetime
import argparse
import sys
import time

init(autoreset=True)

SEVERITY_COLORS = {
    "HIGH":   Fore.RED,
    "MEDIUM": Fore.YELLOW,
    "LOW":    Fore.CYAN,
}

def alert(severity, rule, src, dst, detail=""):
    color = SEVERITY_COLORS.get(severity, Fore.WHITE)
    ts = datetime.now().strftime("%H:%M:%S")
    print(
        f"{color}[{ts}] [{severity}] {rule}{Style.RESET_ALL}"
        f"  {src} -> {dst}"
        + (f"  | {detail}" if detail else ""),
        flush=True,
    )

def process_packet(pkt):
    # Wrap every detector call so one bad packet can't kill the sniffer.
    for fn in (detect_arp_spoof, detect_port_scan, detect_syn_flood,
               detect_dns_exfil, detect_payload_signatures):
        try:
            fn(pkt, alert)
        except Exception as e:
            # Print but don't crash. Useful for debugging detector bugs.
            print(f"{Fore.MAGENTA}[debug] {fn.__name__} error: {e}"
                  f"{Style.RESET_ALL}", flush=True)

def list_interfaces():
    print("\nAvailable network interfaces:")
    for i, iface in enumerate(get_if_list()):
        print(f"  [{i}] {iface}")
    print()

def main():
    parser = argparse.ArgumentParser(description="Network IDS")
    parser.add_argument("-i", "--iface", help="Network interface to sniff on")
    parser.add_argument("-l", "--list",  action="store_true", help="List interfaces")
    args = parser.parse_args()

    if args.list:
        list_interfaces()
        sys.exit(0)

    iface = args.iface
    if not iface:
        ifaces = get_if_list()
        if not ifaces:
            print("No interfaces found. Run as Administrator.")
            sys.exit(1)
        iface = ifaces[0]
        print(f"No interface specified, using: {iface}", flush=True)

    print(f"\n{Fore.GREEN}[*] IDS started on interface: {iface}{Style.RESET_ALL}", flush=True)
    print(f"{Fore.GREEN}[*] Monitoring for: ARP spoofing, port scans, SYN flood, DNS exfil, payload signatures{Style.RESET_ALL}\n", flush=True)

    # Auto-restart loop: if sniff() ever dies, restart it after a brief pause.
    # Without this, a single malformed packet can kill the IDS for good.
    while True:
        try:
            sniff(iface=iface, prn=process_packet, store=False)
            # sniff() returned normally — unusual, but just restart.
            print(f"{Fore.YELLOW}[!] Sniffer returned, restarting in 1s…{Style.RESET_ALL}", flush=True)
            time.sleep(1)
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}[*] IDS stopped.{Style.RESET_ALL}", flush=True)
            break
        except Exception as e:
            print(f"{Fore.RED}[!] Sniffer crashed: {e}{Style.RESET_ALL}", flush=True)
            print(f"{Fore.YELLOW}[*] Restarting sniffer in 1s…{Style.RESET_ALL}", flush=True)
            time.sleep(1)

if __name__ == "__main__":
    main()
