"""End-to-end checks against a running metrrguard-dns on 127.0.0.1:5353."""
import socket, struct, sys, time
from dnslib import DNSRecord, QTYPE, RCODE

SERVER = ("127.0.0.1", 5353)
fails = 0

def udp(name, qtype="A", edns=True):
    q = DNSRecord.question(name, qtype)
    if edns:
        q.add_ar(__import__("dnslib").EDNS0(udp_len=1232))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    s.sendto(q.pack(), SERVER)
    data, _ = s.recvfrom(65535)
    r = DNSRecord.parse(data)
    assert r.header.id == q.header.id, "id mismatch"
    return r

def tcp(name, qtype="A"):
    q = DNSRecord.question(name, qtype).pack()
    s = socket.create_connection(SERVER, timeout=5)
    s.sendall(struct.pack(">H", len(q)) + q)
    n = struct.unpack(">H", s.recv(2))[0]
    buf = b""
    while len(buf) < n:
        buf += s.recv(n - len(buf))
    return DNSRecord.parse(buf)

def check(label, cond, detail=""):
    global fails
    print(("PASS " if cond else "FAIL ") + label + ("" if cond else f"  -> {detail}"))
    if not cond:
        fails += 1

def ips(r):
    return [str(a.rdata) for a in r.rr]

r = udp("www.example.com"); check("normal A forwarded", ips(r) == ["93.184.216.34"], r)
r = udp("www.example.com", "AAAA"); check("normal AAAA forwarded", ips(r) == ["2606:2800:220:1::1"], r)
r = udp("ad.g.doubleclick.net"); check("listed domain blocked with 0.0.0.0", ips(r) == ["0.0.0.0"], r)
r = udp("ad.g.doubleclick.net", "AAAA"); check("blocked AAAA gets ::", ips(r) == ["::"], r)
r = udp("ad.g.doubleclick.net", "MX"); check("blocked MX gets empty NOERROR", r.header.rcode == RCODE.NOERROR and not r.rr, r)
r = udp("Ad.G.DoubleClick.NET"); check("case-insensitive block", ips(r) == ["0.0.0.0"], r)
r = udp("allowed.g.doubleclick.net"); check("user @@ allow beats list block", ips(r) == ["93.184.216.34"], r)
r = udp("mytracker.example.net"); check("user block rule", ips(r) == ["0.0.0.0"], r)
r = udp("nas.home"); check("dnsrewrite answers LAN IP", ips(r) == ["192.168.1.20"], r)
r = udp("cloaked.example.org"); check("CNAME cloaking blocked", ips(r) == ["0.0.0.0"], r)
r = udp("use-application-dns.net"); check("Firefox canary NXDOMAIN", r.header.rcode == RCODE.NXDOMAIN, r)
r = udp("nx.example.org"); check("NXDOMAIN passed through", r.header.rcode == RCODE.NXDOMAIN, r)
r = tcp("www.example.com"); check("TCP works", ips(r) == ["93.184.216.34"], r)
r = tcp("ad.g.doubleclick.net"); check("TCP block", ips(r) == ["0.0.0.0"], r)

# Cache: the counter TXT has TTL 0 so it must not be cached; A answers must be.
a = udp("count.test", "TXT"); b = udp("count.test", "TXT")
check("TTL 0 not cached", str(a.rr[0].rdata) != str(b.rr[0].rdata), (a.rr, b.rr))
udp("cache.example.org"); time.sleep(1.2); r = udp("cache.example.org")
check("cached answer TTL counts down", r.rr and r.rr[0].ttl < 300, r)

# Truncation: big TXT without EDNS over UDP must come back with TC set; TCP gets all of it.
r = udp("big.example.org", "TXT", edns=False); check("UDP truncates big answer (TC)", r.header.tc == 1 and not r.rr, r.header)
r = tcp("big.example.org", "TXT"); check("TCP returns full big answer", len(r.rr) == 40, len(r.rr))

print(f"\n{'ALL PASSED' if fails == 0 else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
