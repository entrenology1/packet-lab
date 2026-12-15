# Guided questions

Open each capture in Wireshark and answer the questions before you open the answers. Every answer can be found on screen. If you get stuck, run `python inspect_pcap.py` on the same file and read its summary.

## 01_arp_who_has.pcap

1. Packet 1 is sent to `ff:ff:ff:ff:ff:ff`. What does that address mean, and why does the laptop have to use it?
2. How many milliseconds did the router take to answer?
3. Wireshark shows a company name next to the router's MAC address but not next to the laptop's. Why?

<details><summary>Answers</summary>

1. It is the broadcast address, so every device on the Wi-Fi receives the frame. The laptop has to shout because it does not yet know which hardware address belongs to 192.168.1.1. That is the exact question ARP exists to answer.
2. 0.842 ms. Look at the Time column for packet 2.
3. The first half of a MAC address normally identifies the manufacturer, and Wireshark looks it up in a list. The laptop's address starts with `02`, which marks it as a randomised private address. Phones and laptops now invent a new one for each Wi-Fi network so that you cannot be tracked between networks, so there is no manufacturer to show.
</details>

## 02_dns_lookup.pcap

1. Which filter shows only the answers and hides the questions?
2. Why are there two questions about the same name in packets 1 and 2?
3. The first answer took about 42 ms and the last one took 1.6 ms. Why is the second lookup so much faster?

<details><summary>Answers</summary>

1. `dns.flags.response == 1`
2. Packet 1 asks for the IPv4 address (type A) and packet 2 asks for the IPv6 address (type AAAA). Modern devices ask for both at the same time and use whichever works best.
3. The router remembered the first answer for the number of seconds in its TTL (300). The second time it answered from memory instead of asking a server out on the internet. Look at the TTL in packet 6: it has dropped to 296 because four seconds have passed.
</details>

## 03_tcp_handshake.pcap

1. Find the three packets of the handshake. What is the round-trip time between the laptop and the server?
2. How long did the server take between receiving the request and sending the answer?
3. Right-click packet 4, choose Follow, then TCP Stream. What do you see, and why could you read it?

<details><summary>Answers</summary>

1. Packets 1, 2 and 3. The SYN-ACK arrives 38.4 ms after the SYN, so the round trip is about 38 ms.
2. The request left at 38.7 ms, the server acknowledged it at 77.2 ms, and the answer arrived at 198.9 ms. Subtract one round trip from that gap and the server spent about 120 ms thinking. That part is the server's fault, not the network's.
3. You see the whole web request and the whole web page in plain text, because this capture uses plain HTTP on port 80. On a real HTTPS site this window would show unreadable encrypted bytes.
</details>

## 04_packet_loss.pcap

1. Type `tcp.analysis.flags` into the filter bar. Which packets light up, and what does each label mean?
2. Packet 5 is a copy of packet 4. How long did the laptop wait before sending it again?
3. Which chunk of the file never arrived the first time, and how did the server find out it was missing?

<details><summary>Answers</summary>

1. Packet 5 is a retransmission, packet 11 says a previous segment was not captured, packets 12 to 20 are duplicate ACKs, and packet 21 is the retransmission of the missing chunk.
2. 300 ms. Nothing came back for the first copy, so the retransmission timer ran out and the laptop sent the request again.
3. The third chunk, starting at relative sequence number 2801. The laptop kept answering "I still need byte 2801" (the duplicate ACKs). After three of those, the server resends the missing chunk straight away instead of waiting for a timer. This is called fast retransmit, and it is the clearest fingerprint of a weak Wi-Fi signal you will ever see.
</details>
