"""
Checks that every capture tells exactly the story the README and QUESTIONS.md promise.
Run:  python tests/test_lab.py
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

subprocess.run([sys.executable, str(ROOT / "build_captures.py")], check=True, capture_output=True)

from scapy.all import rdpcap  # noqa: E402
from inspect_pcap import analyse  # noqa: E402

CAP = ROOT / "captures"


def findings(name):
    return analyse(rdpcap(str(CAP / name)))[1]


def check(label, condition):
    print(("PASS  " if condition else "FAIL  ") + label)
    if not condition:
        sys.exit(1)


f = findings("01_arp_who_has.pcap")
check("ARP: router answers in 0.8 ms", any("0.8 ms" in x for x in f))
check("ARP: 4 packets", len(rdpcap(str(CAP / "01_arp_who_has.pcap"))) == 4)

f = findings("02_dns_lookup.pcap")
check("DNS: first answer about 42 ms", any("41.9 ms" in x for x in f))
check("DNS: cached answer 1.6 ms", any("1.6 ms" in x for x in f))

f = findings("03_tcp_handshake.pcap")
check("Handshake: round trip 38.4 ms", any("38.4 ms" in x for x in f))
check("Handshake: no losses", not any("RETRANSMISSION" in x or "GAP" in x for x in f))

f = findings("04_packet_loss.pcap")
check("Loss: request retransmitted", any(x.startswith("#5: RETRANSMISSION") for x in f))
check("Loss: gap of 1400 bytes", any(x.startswith("#11: GAP. 1400 bytes") for x in f))
check("Loss: 5 duplicate ACKs", sum("duplicate ACK" in x for x in f) == 5)
check("Loss: missing chunk resent", any(x.startswith("#21: LATE COPY") for x in f))
print("\nAll checks passed.")
