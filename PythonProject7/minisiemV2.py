
import argparse
import subprocess
from pathlib import Path
from collections import defaultdict, deque

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"

# Deney 5 ayarlari
WINDOW = 10
ALERT_COOLDOWN = 10
THRESHOLDS = {
    "SYN": 100,
    "ICMP": 100,
    "DNS": 100,
    "HTTP": 100,
    "PORT_SCAN": 100,
    "RST": 100,
    "BROADCAST": 100,
    "HTTP_401": 100
}


FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "_ws.col.Protocol",
    "ip.src",
    "ip.dst",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.reset",
    "icmp.type",
    "dns.qry.name",
    "tcp.dstport",
    "http.request.method",
    "http.response.code",
    "eth.dst"
]

parser = argparse.ArgumentParser(description="Mini SIEM")
group = parser.add_mutually_exclusive_group(required=True)
group.add_argument("--pcap", help="PCAP dosyasi")
group.add_argument("--interface", help="Canli analiz arayuzu")
parser.add_argument("--log", default="siem_alerts.log")

args = parser.parse_args()

command = [
    TSHARK,
    "-n",
    "-T", "fields",
    "-l",
    "-E", "separator=\t"
]

for field in FIELDS:
    command.extend(["-e", field])

if args.pcap:
    pcap = Path(args.pcap)
    if not pcap.exists():
        print("PCAP dosyasi bulunamadi!")
        raise SystemExit(1)
    command[1:1] = ["-r", str(pcap.resolve())]
else:
    command[1:1] = ["-i", args.interface]

print("\n===== MINI SIEM BASLADI =====")
print("Zaman penceresi:", WINDOW, "saniye")
print("Esikler:", THRESHOLDS)

events = defaultdict(deque)
port_events = defaultdict(deque)
last_alert = {}
alerts = []
total_packets = 0


def emit_alert(rule, source, timestamp, detail=""):
    key = (rule, source)

    previous = last_alert.get(key)

    if previous is not None and timestamp - previous < ALERT_COOLDOWN:
        return

    last_alert[key] = timestamp

    message = (
        f"[ALERT] {rule} | "
        f"SRC={source} | TIME={timestamp} | {detail}"
    )

    alerts.append(message)
    print(message, flush=True)


def check_threshold(rule, source, timestamp, detail=""):
    key = (rule, source)
    queue = events[key]

    queue.append(timestamp)

    while queue and timestamp - queue[0] > WINDOW:
        queue.popleft()

    if len(queue) >= THRESHOLDS[rule]:
        emit_alert(rule, source, timestamp,
                   f"Count={len(queue)} {detail}")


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
        row = line.rstrip("\n").split("\t")
        row += [""] * (len(FIELDS) - len(row))

        total_packets += 1

        frame_no = row[0]
        timestamp = float(row[1])
        protocol = row[2]
        source = row[3] or "UNKNOWN"
        destination = row[4]
        syn = row[5]
        ack = row[6]
        rst = row[7]
        icmp_type = row[8]
        dns_name = row[9]
        dst_port = row[10]
        http_method = row[11]
        http_code = row[12]
        eth_dst = row[13].lower()

        # SYN: Baglanti baslatma paketleri
        if syn == "1" and ack != "1":
            check_threshold("SYN", source, timestamp)

        # ICMP paketleri
        if icmp_type:
            check_threshold("ICMP", source, timestamp)

        # DNS sorgulari
        if dns_name:
            check_threshold("DNS", source, timestamp)

            if len(dns_name) > 100:
                emit_alert(
                    "LONG_DNS",
                    source,
                    timestamp,
                    f"Name={dns_name}"
                )

        # HTTP istekleri
        if http_method:
            check_threshold("HTTP", source, timestamp)

            emit_alert(
                "PLAINTEXT_HTTP",
                source,
                timestamp,
                f"Method={http_method}"
            )

        # PORT SCAN: Kaynak-hedef ciftinde farkli hedef portlari
        if syn == "1" and ack != "1" and dst_port:
            pair = (source, destination)
            queue = port_events[pair]

            queue.append((timestamp, dst_port))

            while queue and timestamp - queue[0][0] > WINDOW:
                queue.popleft()

            different_ports = {port for _, port in queue}

            if len(different_ports) >= THRESHOLDS["PORT_SCAN"]:
                emit_alert(
                    "PORT_SCAN",
                    f"{source}->{destination}",
                    timestamp,
                    f"DifferentPorts={len(different_ports)}"
                )

        # RST paketleri
        if rst == "1":
            check_threshold("RST", source, timestamp)

        # Broadcast paketleri
        if (
            eth_dst == "ff:ff:ff:ff:ff:ff"
            or destination == "255.255.255.255"
        ):
            check_threshold("BROADCAST", source, timestamp)

        # HTTP 401 yanitlari
        if http_code == "401":
            check_threshold("HTTP_401", source, timestamp)

        if total_packets % 1000 == 0:
            print("Islenen paket:", total_packets, flush=True)

    process.wait()

except KeyboardInterrupt:
    print("\nAnaliz durduruldu.")

finally:
    if "process" in locals() and process.poll() is None:
        process.terminate()
        process.wait()

# Log dosyasini kaydet
with open(args.log, "w", encoding="utf-8") as log:
    for alert in alerts:
        log.write(alert + "\n")

print("\n===== MINI SIEM RAPORU =====")
print("Total Packets :", total_packets)
print("Total Alerts  :", len(alerts))
print("Log dosyasi   :", args.log)
print("WINDOW        :", WINDOW)
print("===== ANALIZ TAMAMLANDI =====")
