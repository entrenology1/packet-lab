# Packet Lab: see what really happens on your Wi-Fi

This repository is the hands-on part of the Entrenology roadmap **"How to see everything happening on your Wi-Fi in 30 days"**. It gives you four small packet captures and two short Python scripts, so you can stop reading about networking and start watching it.

Every capture tells one complete story, from the first packet to the last. Open it in Wireshark, answer the questions in `QUESTIONS.md`, and you will have read a real network conversation the way a network engineer does.

## What is inside

| File | What it shows |
|------|---------------|
| `captures/01_arp_who_has.pcap` | Your laptop shouting "who has 192.168.1.1?" to the whole Wi-Fi, and the router answering in under a millisecond. |
| `captures/02_dns_lookup.pcap` | A name being turned into an address, first slowly from upstream, then fast from the router's cache. |
| `captures/03_tcp_handshake.pcap` | A clean SYN, SYN-ACK, ACK handshake, one web request, one answer and a polite goodbye. |
| `captures/04_packet_loss.pcap` | The same kind of download on a bad Wi-Fi: a lost request, a missing chunk, duplicate ACKs and two retransmissions. |
| `inspect_pcap.py` | Reads any capture and explains it in plain English, with timings. |
| `where_does_time_go.py` | Makes one real HTTPS request and times DNS, TCP, TLS and the server separately. |
| `build_captures.py` | Rebuilds all four captures packet by packet. Read it to see exactly how each one was made. |
| `tests/test_lab.py` | Checks that every capture still tells the exact story described in QUESTIONS.md. |

## Start in under two minutes

You need Python 3.9 or newer, and Wireshark from [wireshark.org](https://www.wireshark.org).

```bash
git clone https://github.com/entrenology1/packet-lab.git
cd packet-lab
pip install -r requirements.txt
python inspect_pcap.py captures/03_tcp_handshake.pcap
```

If the `captures` folder is ever empty, run `python build_captures.py` and the four files appear in about a second.

You should see every packet listed with its timing, followed by a short summary. On the handshake capture the summary tells you the round trip was 38.4 ms, which is the time it takes a packet to reach the server and come back.

Now open the same file in Wireshark (File, then Open) and compare. The script and Wireshark should agree on every number.

## The live test

```bash
python where_does_time_go.py example.com
```

Start a Wireshark capture on your Wi-Fi first, run the script, then stop the capture. Type `dns || tls.handshake.type == 1` into the Wireshark filter bar and you will find the DNS question and the encrypted connection that the script just created. The script prints how many milliseconds each stage took, so you can see which one is slowing you down.

## The rules

Only capture traffic on networks you own or have written permission to test. Watching other people's traffic without permission is illegal in most countries, and everything you need to learn is already inside your own traffic and these files.

The captures use only addresses reserved for documentation and home networks, so nothing in them belongs to a real person or company.

## Licence

MIT. Use it, change it, teach with it.
