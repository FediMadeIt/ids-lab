# IDS Lab

A small network security playground built with Docker. Three containers run on a virtual network:

- **Victim** — a tiny Flask web server (10.0.0.2)
- **Attacker** — a Debian container with `nmap`, `hping3`, `curl`, `dig`, `arpspoof` (10.0.0.3)
- **IDS** — a Python sniffer that watches all traffic and prints alerts for five attack categories

A Tkinter GUI on the host lets you start the lab, launch preset attacks, and watch alerts stream in live.

## What gets detected

| Detector             | Looks for                                                   |
|----------------------|-------------------------------------------------------------|
| ARP Spoofing         | An IP address whose MAC suddenly changes                    |
| Port Scan            | 15+ SYN/FIN/XMAS probes from one source in 3 seconds        |
| SYN Flood            | 20+ SYN packets to one destination in 2 seconds             |
| DNS Exfiltration     | High query rate, long subdomains, or high-entropy labels    |
| Payload Signatures   | SQLi, shell commands, directory traversal, XSS in payloads  |

## Requirements

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (running)
- Python 3.10+ on the host (Tkinter is included with the official installer)
- ~500 MB of disk for the three container images

Tested on Windows 11 with Docker Desktop. Should work on macOS and Linux too.

## Quick start

```bash
git clone https://github.com/FediMadeIt/ids-lab.git
cd ids-lab
python launcher.py
```

On Windows you can also just double-click `IDS Lab.bat`.

Then in the GUI:

1. Click **Start lab** — the first run builds three Docker images (~2 minutes).
2. Wait until you see `[*] IDS started on interface: eth0` in the log.
3. Click any attack button. Alerts appear in the log within a second or two.
4. Click **Stop lab** when finished.

## Project layout

```
ids-lab/
├── README.md
├── docker-compose.yml          # 3-container network definition
├── launcher.py                 # Tkinter GUI
├── IDS Lab.bat                 # Windows double-click shortcut
└── docker/
    ├── Dockerfile.victim       # Python + Flask
    ├── Dockerfile.attacker     # Debian + nmap/hping3/curl/dig/arpspoof
    ├── Dockerfile.ids          # Python + scapy
    ├── victim_app.py           # Flask web server
    ├── ids.py                  # Sniffer + alert printer
    └── detectors.py            # The five detection rules
```

## How the network is wired

The IDS uses `network_mode: "service:victim"` so it shares the victim's network namespace and sees the same traffic the victim sees. Without this, the IDS would only see broadcast traffic — Docker's bridge network is effectively a switch, not a hub.

The IDS container also gets `NET_ADMIN` and `NET_RAW` capabilities, which let it sniff packets.

## Adding your own detector

1. Open `docker/detectors.py`.
2. Write a function `detect_something(pkt, alert)` that checks the packet and calls `alert(severity, rule_name, src, dst, detail)` when it finds something.
3. Import it in `docker/ids.py` and add it to the loop inside `process_packet`.
4. Rebuild: `docker compose up -d --build` (or use the launcher's Start lab button, which rebuilds automatically).

## Known limitations

- The DNS exfil attack sends queries to a host that doesn't actually run a DNS server. The `dig` output shows "connection refused" — that's expected. The IDS still sees the queries leave the network, which is what matters for detection.
- Detector thresholds are tuned for the preset demo attacks. Real-world tuning would need traffic samples from the actual environment.
- This is a learning project. Don't use it to protect anything real.

## License

MIT. Do whatever you want with it.
