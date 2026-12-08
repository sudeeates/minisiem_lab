
import subprocess
import csv
import argparse
from pathlib import Path

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"

parser = argparse.ArgumentParser(description="Mini SIEM")

group = parser.add_mutually_exclusive_group(required=True)
group.add_argument("--pcap", help="PCAP dosyasi")
group.add_argument("--interface", help="Canli analiz arayuzu")

args = parser.parse_args()

command = [
    TSHARK,
    "-T", "fields",
    "-l",
    "-E", "separator=\t",
    "-e", "frame.number",
    "-e", "frame.time",
    "-e", "_ws.col.Protocol",
    "-e", "ip.src",
    "-e", "ip.dst",
    "-e", "arp.src.proto_ipv4",
    "-e", "http.request.method"
]

if args.pcap:
    pcap = Path(args.pcap)

    if not pcap.exists():
        print("PCAP dosyasi bulunamadi!")
        raise SystemExit(1)

    command[1:1] = ["-r", str(pcap.resolve())]

else:
    command[1:1] = ["-i", args.interface]

print("\n===== MINI SIEM BASLADI =====")

if args.interface:
    print("Canli arayuz:", args.interface)
else:
    print("PCAP dosyasi:", args.pcap)

total_packets = 0
known_arp_ips = set()
alerts = []

try:
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    for line in process.stdout:
        row = next(csv.reader([line], delimiter="\t"))
        row += [""] * (7 - len(row))

        total_packets += 1

        frame_time = row[1]
        protocol = row[2]
        source = row[3]
        arp_ip = row[5]
        http_method = row[6]

        if arp_ip:
            known_arp_ips.add(arp_ip)

        if http_method:
            alert = (
                f"[LOW] PLAINTEXT_HTTP | "
                f"TIME={frame_time} | "
                f"SRC={source} | "
                f"Method={http_method}"
            )

            alerts.append(alert)
            print(alert)

        if total_packets % 10 == 0:
            print(
                "Paket:", total_packets,
                "| Bilinen ARP IP:", len(known_arp_ips),
                flush=True
            )

except KeyboardInterrupt:
    print("\nCanli analiz durduruldu.")

finally:
    if 'process' in locals():
        process.terminate()
        process.wait()

if alerts:
    with open("siem_alerts.log", "a", encoding="utf-8") as log:
        for alert in alerts:
            log.write(alert + "\n")

print("\n===== MINI SIEM RAPORU =====")
print("Total Packets :", total_packets)
print("Total Alerts  :", len(alerts))
print("Known ARP IPs :", len(known_arp_ips))
print("\n===== ANALIZ TAMAMLANDI =====")
