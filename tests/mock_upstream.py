"""Fake upstream DNS server for testing MetrrGuard (UDP, port given on the command line)."""
import socket, sys
from dnslib import DNSRecord, RR, A, AAAA, CNAME, SOA, QTYPE, RCODE

port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", port))
count = 0
while True:
    data, addr = s.recvfrom(4096)
    q = DNSRecord.parse(data)
    count += 1
    name = str(q.q.qname).rstrip(".").lower()
    r = q.reply()
    if name == "count.test":
        r.add_answer(RR(q.q.qname, QTYPE.TXT, rdata=__import__("dnslib").TXT(str(count)), ttl=0))
    elif name.startswith("nx."):
        r.header.rcode = RCODE.NXDOMAIN
        r.add_auth(RR("test.", QTYPE.SOA, rdata=SOA("ns.test.", "h.test.", (1, 2, 3, 4, 120)), ttl=300))
    elif name == "cloaked.example.org":
        r.add_answer(RR(q.q.qname, QTYPE.CNAME, rdata=CNAME("metrics.g.doubleclick.net."), ttl=300))
        r.add_answer(RR("metrics.g.doubleclick.net.", QTYPE.A, rdata=A("10.9.9.9"), ttl=300))
    elif name == "big.example.org" and q.q.qtype == QTYPE.TXT:
        for i in range(40):
            r.add_answer(RR(q.q.qname, QTYPE.TXT, rdata=__import__("dnslib").TXT("x" * 60 + str(i)), ttl=300))
    elif q.q.qtype == QTYPE.A:
        r.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=300))
    elif q.q.qtype == QTYPE.AAAA:
        r.add_answer(RR(q.q.qname, QTYPE.AAAA, rdata=AAAA("2606:2800:220:1::1"), ttl=300))
    s.sendto(r.pack(), addr)
