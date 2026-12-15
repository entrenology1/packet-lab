"""
build_captures.py
-----------------
Builds the four practice captures in ./captures from scratch, packet by packet.

Nothing here touches your network. Every packet is written straight into a
.pcap file, so you can read this script like a textbook: each function below
is one real conversation, in the exact order it happens on a real Wi-Fi.

All IP addresses come from ranges reserved for documentation and home
networks (192.168.x.x, 203.0.113.x, 198.51.100.x), so nothing points at a
real person or company.

Run:  python build_captures.py
"""

from pathlib import Path

from scapy.all import (ARP, DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw,
                       wrpcap)

OUT = Path(__file__).parent / "captures"
OUT.mkdir(exist_ok=True)

# The cast of characters on our pretend home network
LAPTOP_MAC = "02:4a:7f:31:c2:9e"   # the "02" means a randomised private MAC
ROUTER_MAC = "a4:91:b1:0c:55:20"
BROADCAST = "ff:ff:ff:ff:ff:ff"
LAPTOP_IP = "192.168.1.23"
ROUTER_IP = "192.168.1.1"
SHOP_IP = "203.0.113.25"           # the web server we visit
SHOP_IPV6 = "2001:db8::25"

T0 = 1765735200.0                  # 14 Dec 2025 18:00:00 UTC, any start time works


def stamp(packets_with_times):
    """Give each packet its timestamp (seconds after T0) and return the list."""
    out = []
    for t, pkt in packets_with_times:
        pkt.time = T0 + t
        out.append(pkt)
    return out


def to_router(payload):
    return Ether(src=LAPTOP_MAC, dst=ROUTER_MAC) / payload


def from_router(payload):
    return Ether(src=ROUTER_MAC, dst=LAPTOP_MAC) / payload


# ---------------------------------------------------------------------------
# 01  ARP: "who has 192.168.1.1?"
# ---------------------------------------------------------------------------
def build_arp():
    ask = Ether(src=LAPTOP_MAC, dst=BROADCAST) / ARP(
        op=1, hwsrc=LAPTOP_MAC, psrc=LAPTOP_IP, hwdst="00:00:00:00:00:00", pdst=ROUTER_IP)
    answer = Ether(src=ROUTER_MAC, dst=LAPTOP_MAC) / ARP(
        op=2, hwsrc=ROUTER_MAC, psrc=ROUTER_IP, hwdst=LAPTOP_MAC, pdst=LAPTOP_IP)
    # A second device asks about the laptop a little later
    phone_mac, phone_ip = "02:c8:11:9a:40:7b", "192.168.1.31"
    ask2 = Ether(src=phone_mac, dst=BROADCAST) / ARP(
        op=1, hwsrc=phone_mac, psrc=phone_ip, hwdst="00:00:00:00:00:00", pdst=LAPTOP_IP)
    answer2 = Ether(src=LAPTOP_MAC, dst=phone_mac) / ARP(
        op=2, hwsrc=LAPTOP_MAC, psrc=LAPTOP_IP, hwdst=phone_mac, pdst=phone_ip)
    pkts = stamp([(0.000000, ask), (0.000842, answer), (2.410000, ask2), (2.410391, answer2)])
    wrpcap(str(OUT / "01_arp_who_has.pcap"), pkts)


# ---------------------------------------------------------------------------
# 02  DNS: turning shop.example into an address
# ---------------------------------------------------------------------------
def build_dns():
    q_a = to_router(IP(src=LAPTOP_IP, dst=ROUTER_IP) / UDP(sport=51514, dport=53) /
                    DNS(id=0x1a2b, rd=1, qd=DNSQR(qname="shop.example", qtype="A")))
    q_aaaa = to_router(IP(src=LAPTOP_IP, dst=ROUTER_IP) / UDP(sport=60211, dport=53) /
                       DNS(id=0x77c1, rd=1, qd=DNSQR(qname="shop.example", qtype="AAAA")))
    r_a = from_router(IP(src=ROUTER_IP, dst=LAPTOP_IP) / UDP(sport=53, dport=51514) /
                      DNS(id=0x1a2b, qr=1, rd=1, ra=1, qd=DNSQR(qname="shop.example", qtype="A"),
                          an=DNSRR(rrname="shop.example", type="A", ttl=300, rdata=SHOP_IP)))
    r_aaaa = from_router(IP(src=ROUTER_IP, dst=LAPTOP_IP) / UDP(sport=53, dport=60211) /
                         DNS(id=0x77c1, qr=1, rd=1, ra=1, qd=DNSQR(qname="shop.example", qtype="AAAA"),
                             an=DNSRR(rrname="shop.example", type="AAAA", ttl=300, rdata=SHOP_IPV6)))
    # A second lookup a few seconds later, answered from the router's cache: much faster
    q_again = to_router(IP(src=LAPTOP_IP, dst=ROUTER_IP) / UDP(sport=50922, dport=53) /
                        DNS(id=0x0c3d, rd=1, qd=DNSQR(qname="shop.example", qtype="A")))
    r_again = from_router(IP(src=ROUTER_IP, dst=LAPTOP_IP) / UDP(sport=53, dport=50922) /
                          DNS(id=0x0c3d, qr=1, rd=1, ra=1, qd=DNSQR(qname="shop.example", qtype="A"),
                              an=DNSRR(rrname="shop.example", type="A", ttl=296, rdata=SHOP_IP)))
    pkts = stamp([
        (0.000000, q_a), (0.000310, q_aaaa),
        (0.041874, r_a), (0.043120, r_aaaa),          # first answer: ~42 ms (router had to ask upstream)
        (4.000000, q_again), (4.001612, r_again),     # cached answer: ~1.6 ms
    ])
    wrpcap(str(OUT / "02_dns_lookup.pcap"), pkts)


# ---------------------------------------------------------------------------
# helpers for TCP conversations between the laptop and the shop server
# ---------------------------------------------------------------------------
class Conn:
    """Tracks sequence numbers so every segment carries the right SEQ and ACK."""

    def __init__(self, cport, sport=80, c_isn=1000000, s_isn=5000000):
        self.cport, self.sport = cport, sport
        self.c_seq, self.s_seq = c_isn, s_isn

    def c(self, flags, data=b"", seq=None, ack=None):
        seg = TCP(sport=self.cport, dport=self.sport, flags=flags,
                  seq=self.c_seq if seq is None else seq,
                  ack=self.s_seq if ack is None else ack, window=64240)
        p = to_router(IP(src=LAPTOP_IP, dst=SHOP_IP, ttl=64) / seg)
        return p / Raw(data) if data else p

    def s(self, flags, data=b"", seq=None, ack=None):
        seg = TCP(sport=self.sport, dport=self.cport, flags=flags,
                  seq=self.s_seq if seq is None else seq,
                  ack=self.c_seq if ack is None else ack, window=65160)
        p = from_router(IP(src=SHOP_IP, dst=LAPTOP_IP, ttl=54) / seg)
        return p / Raw(data) if data else p


REQUEST = (b"GET / HTTP/1.1\r\nHost: shop.example\r\n"
           b"User-Agent: packet-lab/1.0\r\nAccept: text/html\r\nConnection: close\r\n\r\n")
BODY = b"<!doctype html><html><body><h1>Hello from shop.example</h1></body></html>\n"
RESPONSE = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
            + str(len(BODY)).encode() + b"\r\nConnection: close\r\n\r\n" + BODY)


# ---------------------------------------------------------------------------
# 03  A clean TCP handshake, one request, one answer, a polite goodbye
# ---------------------------------------------------------------------------
def build_handshake():
    k = Conn(cport=50544)
    seq = []
    seq.append((0.000000, k.c("S", ack=0)));                 k.c_seq += 1
    seq.append((0.038412, k.s("SA")));                       k.s_seq += 1   # one round trip: 38 ms
    seq.append((0.038530, k.c("A")))
    seq.append((0.038701, k.c("PA", REQUEST)));              k.c_seq += len(REQUEST)
    seq.append((0.077150, k.s("A")))                                        # server got it
    seq.append((0.198903, k.s("PA", RESPONSE)));             k.s_seq += len(RESPONSE)  # 160 ms of server "thinking"
    seq.append((0.199010, k.c("A")))
    seq.append((0.199254, k.s("FA")));                       k.s_seq += 1
    seq.append((0.199400, k.c("FA")));                       k.c_seq += 1
    seq.append((0.237700, k.s("A")))
    wrpcap(str(OUT / "03_tcp_handshake.pcap"), stamp(seq))


# ---------------------------------------------------------------------------
# 04  The same kind of download, but the Wi-Fi drops packets
# ---------------------------------------------------------------------------
def build_loss():
    k = Conn(cport=50890, c_isn=2000000, s_isn=7000000)
    MSS = 1400
    chunks = [bytes([65 + i]) * MSS for i in range(8)]       # 8 chunks of the file, AAAA.., BBBB.., ...
    seq = []
    t = 0.0
    seq.append((t, k.c("S", ack=0)));                         k.c_seq += 1
    t += 0.041; seq.append((t, k.s("SA")));                   k.s_seq += 1
    t += 0.0001; seq.append((t, k.c("A")))

    # Problem 1: the request itself is lost on the way out. Nothing comes back,
    # so after the retransmission timer (about 300 ms here) the laptop sends it again.
    req_seq = k.c_seq
    t += 0.0002; seq.append((t, k.c("PA", REQUEST, seq=req_seq)))
    t += 0.3000; seq.append((t, k.c("PA", REQUEST, seq=req_seq)))   # same SEQ = retransmission
    k.c_seq += len(REQUEST)
    t += 0.0412; seq.append((t, k.s("A")))

    # Problem 2: the server sends 8 chunks, chunk #3 never arrives.
    start = k.s_seq
    offsets = [start + i * MSS for i in range(8)]
    t += 0.0300
    expected = start                                          # what the laptop still waits for
    for i, chunk in enumerate(chunks):
        if i == 2:
            continue                                          # lost in the air
        t += 0.0008
        seq.append((t, k.s("A", chunk, seq=offsets[i])))
        if offsets[i] == expected:
            expected += MSS
        t += 0.0001
        seq.append((t, k.c("A", ack=expected)))               # after the gap this repeats: duplicate ACKs
    # three or more duplicate ACKs make the server resend the missing chunk at once
    t += 0.0420; seq.append((t, k.s("A", chunks[2], seq=offsets[2])))
    k.s_seq = start + 8 * MSS
    t += 0.0001; seq.append((t, k.c("A", ack=k.s_seq)))       # one ACK now covers everything
    t += 0.0010; seq.append((t, k.s("FA")));                  k.s_seq += 1
    t += 0.0001; seq.append((t, k.c("FA")));                  k.c_seq += 1
    t += 0.0410; seq.append((t, k.s("A")))
    wrpcap(str(OUT / "04_packet_loss.pcap"), stamp(seq))


if __name__ == "__main__":
    build_arp()
    build_dns()
    build_handshake()
    build_loss()
    for f in sorted(OUT.glob("*.pcap")):
        print(f"wrote {f.name}")
