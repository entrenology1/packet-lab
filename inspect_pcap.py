"""
inspect_pcap.py
---------------
Reads any .pcap file and explains it in plain English: who talked to whom,
how long each answer took, and where packets went missing.

Run:  python inspect_pcap.py captures/04_packet_loss.pcap
"""

import sys
from collections import defaultdict

from scapy.all import ARP, DNS, IP, TCP, rdpcap


def ms(seconds):
    return f"{seconds * 1000:8.1f} ms"


def flag_names(tcp):
    f = str(tcp.flags)
    names = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH"}
    return ",".join(names[c] for c in "SFRPA" if c in f)


def describe(pkt):
    """One human sentence per packet."""
    if ARP in pkt:
        a = pkt[ARP]
        if a.op == 1:
            return f"ARP   {a.psrc} asks everyone: who has {a.pdst}?"
        return f"ARP   {a.psrc} answers: I am at {a.hwsrc}"
    if DNS in pkt and IP in pkt:
        d = pkt[DNS]
        name = d.qd.qname.decode().rstrip(".") if d.qd else "?"
        qtype = {1: "A", 28: "AAAA"}.get(d.qd.qtype, d.qd.qtype) if d.qd else "?"
        if d.qr == 0:
            return f"DNS   {pkt[IP].src} asks: what is the {qtype} address of {name}?"
        answers = []
        for i in range(d.ancount):
            answers.append(str(d.an[i].rdata))
        return f"DNS   {pkt[IP].src} replies: {name} = {', '.join(answers) or 'no answer'}"
    if TCP in pkt and IP in pkt:
        t = pkt[TCP]
        size = len(t.payload)
        extra = f", {size} bytes of data" if size else ""
        return (f"TCP   {pkt[IP].src}:{t.sport} -> {pkt[IP].dst}:{t.dport} "
                f"[{flag_names(t)}] seq={t.seq} ack={t.ack}{extra}")
    return pkt.summary()


def analyse(packets):
    findings = []
    start = packets[0].time

    # ARP and DNS: time between a question and its answer
    open_arp, open_dns = {}, {}
    # TCP: handshake timing, retransmissions, duplicate ACKs
    syn_time = {}
    seen_data = defaultdict(set)
    data_end = {}                      # highest byte seen so far in each direction
    last_ack = {}
    dup_count = defaultdict(int)

    for n, p in enumerate(packets, 1):
        t = p.time
        if ARP in p:
            a = p[ARP]
            if a.op == 1:
                open_arp[a.pdst] = t
            elif a.psrc in open_arp:
                findings.append(f"#{n}: ARP answer for {a.psrc} came back in {ms(t - open_arp.pop(a.psrc)).strip()}.")
        elif DNS in p:
            d = p[DNS]
            if d.qr == 0:
                open_dns[d.id] = t
            elif d.id in open_dns:
                findings.append(f"#{n}: DNS answer (id 0x{d.id:04x}) took {ms(t - open_dns.pop(d.id)).strip()}.")
        elif TCP in p and IP in p:
            tcp, ip = p[TCP], p[IP]
            flow = (ip.src, tcp.sport, ip.dst, tcp.dport)
            reverse = (ip.dst, tcp.dport, ip.src, tcp.sport)
            flags = str(tcp.flags)
            if flags == "S":
                syn_time[flow] = t
            if "S" in flags and "A" in flags and reverse in syn_time:
                findings.append(f"#{n}: handshake round trip = {ms(t - syn_time[reverse]).strip()} "
                                f"(SYN out, SYN-ACK back). This is your distance to the server.")
            size = len(tcp.payload)
            if size:
                end = data_end.get(flow)
                if tcp.seq in seen_data[flow]:
                    findings.append(f"#{n}: RETRANSMISSION. {ip.src} sent seq={tcp.seq} again, "
                                    f"so the first copy was lost or never acknowledged.")
                elif end is not None and tcp.seq > end:
                    findings.append(f"#{n}: GAP. {tcp.seq - end} bytes from {ip.src} (seq {end} onward) "
                                    f"never arrived. A packet was lost before it reached you.")
                elif end is not None and tcp.seq < end:
                    findings.append(f"#{n}: LATE COPY. {ip.src} resent the missing bytes at seq={tcp.seq}. "
                                    f"This is the retransmission that fills the gap.")
                seen_data[flow].add(tcp.seq)
                data_end[flow] = max(end or 0, tcp.seq + size)
            elif flags == "A":
                if last_ack.get(flow) == tcp.ack:
                    dup_count[flow] += 1
                    findings.append(f"#{n}: duplicate ACK #{dup_count[flow]} from {ip.src}: "
                                    f"still waiting for byte {tcp.ack}. Something before it is missing.")
                else:
                    dup_count[flow] = 0
                last_ack[flow] = tcp.ack

    return start, findings


def main():
    if len(sys.argv) != 2:
        print("usage: python inspect_pcap.py <file.pcap>")
        sys.exit(1)
    packets = rdpcap(sys.argv[1])
    start, findings = analyse(packets)

    print(f"\n{len(packets)} packets in {sys.argv[1]}\n")
    print("  #      time   what happened")
    for n, p in enumerate(packets, 1):
        print(f"{n:3} {ms(p.time - start)}   {describe(p)}")

    print("\nWhat this capture tells you:")
    for line in findings or ["nothing unusual: no lost packets, no repeated data."]:
        print("  - " + line)
    print()


if __name__ == "__main__":
    main()
