"""
where_does_time_go.py
---------------------
The safe traffic generator. It makes ONE normal HTTPS request to a website you
choose and times every stage separately, the same stages you will see in
Wireshark:

  1. DNS      turning the name into an IP address
  2. TCP      the SYN, SYN-ACK, ACK handshake
  3. TLS      agreeing on encryption keys
  4. Server   from sending the request to the first byte of the answer

It only talks to the site you name, exactly like a browser would.
Start a Wireshark capture first, then run it, and find each stage in the capture.

Run:  python where_does_time_go.py example.com
"""

import socket
import ssl
import sys
import time


def measure(host, port=443):
    t0 = time.perf_counter()
    ip = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
    t_dns = time.perf_counter()

    raw = socket.create_connection((ip, port), timeout=10)
    t_tcp = time.perf_counter()

    ctx = ssl.create_default_context()
    tls = ctx.wrap_socket(raw, server_hostname=host)
    t_tls = time.perf_counter()

    tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    first = tls.recv(1)
    t_first = time.perf_counter()
    status = (first + tls.recv(200)).split(b"\r\n")[0].decode(errors="replace")
    version = tls.version()
    tls.close()

    return ip, version, status, [
        ("DNS lookup", t_dns - t0),
        ("TCP handshake", t_tcp - t_dns),
        ("TLS handshake", t_tls - t_tcp),
        ("Server answer", t_first - t_tls),
    ]


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    ip, version, status, stages = measure(host)
    total = sum(s for _, s in stages)

    print(f"\n{host}  ->  {ip}   ({version}, {status})\n")
    for name, secs in stages:
        bar = "#" * max(1, round(40 * secs / total))
        print(f"  {name:<14} {secs * 1000:7.1f} ms  {bar}")
    print(f"  {'Total':<14} {total * 1000:7.1f} ms\n")

    slowest = max(stages, key=lambda s: s[1])[0]
    advice = {
        "DNS lookup": "Your DNS server is the bottleneck. Run it twice: a fast second run means caching works.",
        "TCP handshake": "Distance or weak Wi-Fi. The handshake is pure round-trip time, so the server is far or your signal is poor.",
        "TLS handshake": "Encryption setup costs at least one extra round trip. TLS 1.3 needs one, TLS 1.2 needed two.",
        "Server answer": "The network is fine. The server itself is slow to think, so the fix is on their side.",
    }
    print("Biggest stage: " + slowest)
    print(advice[slowest] + "\n")


if __name__ == "__main__":
    main()
