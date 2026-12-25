"""Control-API checks against a running metrrguard-dns (uses tests/test-config.toml).

Run run_e2e.py first so the log has some rows.
"""
import json, os, socket, sys, time, urllib.request, urllib.error
from dnslib import DNSRecord

HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = open(os.path.join(HERE, "api.token")).read().strip()
BASE = "http://127.0.0.1:47853"
fails = 0


def call(method, path, body=None, token=TOKEN, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if data:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def dns(name):
    q = DNSRecord.question(name)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    s.sendto(q.pack(), ("127.0.0.1", 5353))
    return [str(a.rdata) for a in DNSRecord.parse(s.recv(4096)).rr]


def wait_dns(name, want, timeout=10):
    """Poll until `name` resolves to `want` (rule changes rebuild the filter in the background)."""
    end = time.time() + timeout
    got = None
    while time.time() < end:
        got = dns(name)
        if got == want:
            return True
        time.sleep(0.2)
    return False


def check(label, cond, detail=""):
    global fails
    print(("PASS " if cond else "FAIL ") + label + ("" if cond else f"  -> {detail}"))
    if not cond:
        fails += 1


code, _ = call("GET", "/api/status", token=None)
check("no token -> 401", code == 401, code)
code, _ = call("GET", "/api/status", token="wrong")
check("wrong token -> 401", code == 401, code)
code, _ = call("GET", "/api/status", headers={"Origin": "https://evil.example"})
check("web page origin -> 401", code == 401, code)

code, st = call("GET", "/api/status")
check("status ok", code == 200 and st["protection"]["filtering"] is True, st)
check("status shows filter size", st["filter"]["domains"] > 100000, st.get("filter"))

time.sleep(1)  # let the log writer flush
code, s = call("GET", "/api/stats?hours=24")
check("stats has totals", code == 200 and s["total"] > 10 and s["blocked"] > 3, s)
check("stats has 24 hourly buckets", len(s["hourly"]) == 24 and s["hourly"][-1]["total"] > 0)
check("top blocked includes doubleclick", any("doubleclick" in t["name"] for t in s["top_blocked"]), s["top_blocked"])

code, rows = call("GET", "/api/log?result=blocked&limit=5")
check("log filter blocked", code == 200 and rows and all(r["result"] == "blocked" for r in rows), rows[:1])
code, rows = call("GET", "/api/log?search=example.com&limit=50")
check("log search", code == 200 and rows and all("example.com" in r["domain"] for r in rows))

# Pause, then resume
call("POST", "/api/protection", {"pause_minutes": 5})
check("paused: listed domain resolves", dns("ad.g.doubleclick.net") == ["93.184.216.34"])
code, st = call("GET", "/api/status")
check("status shows pause", st["protection"]["paused_until"] > 0 and not st["protection"]["filtering"])
call("POST", "/api/protection", {"pause_minutes": 0})
check("resumed: blocked again", dns("ad.g.doubleclick.net") == ["0.0.0.0"])

# Quick rules from the log
call("POST", "/api/rules/quick", {"domain": "quick.example.com", "action": "block"})
check("quick block applies", wait_dns("quick.example.com", ["0.0.0.0"]))
call("POST", "/api/rules/quick", {"domain": "ad.g.doubleclick.net", "action": "allow"})
check("quick allow applies", wait_dns("ad.g.doubleclick.net", ["93.184.216.34"]))
code, ch = call("GET", "/api/check?domain=ad.g.doubleclick.net")
check("check shows user exception", ch["verdict"] == "allow" and ch["source"] == "User rules", ch)
call("POST", "/api/rules/quick", {"domain": "ad.g.doubleclick.net", "action": "remove"})
call("POST", "/api/rules/quick", {"domain": "quick.example.com", "action": "remove"})
check("quick remove applies", wait_dns("ad.g.doubleclick.net", ["0.0.0.0"]) and wait_dns("quick.example.com", ["93.184.216.34"]))
code, r = call("POST", "/api/rules/quick", {"domain": "not a domain", "action": "block"})
check("bad domain refused", code == 400, code)

# Rules editor
code, r = call("GET", "/api/rules")
original = r["text"]
code, r = call("PUT", "/api/rules", {"text": original + "||editor.example.com^\nexample.com##.ad\n"})
check("rules save reports browser-only line", code == 200 and len(r["unsupported"]) == 1, r)
check("edited rule applies", wait_dns("editor.example.com", ["0.0.0.0"]))
call("PUT", "/api/rules", {"text": original})
wait_dns("editor.example.com", ["93.184.216.34"])

# Lists
code, l = call("GET", "/api/lists")
check("lists show rule counts", code == 200 and l["lists"][0]["rules"] > 100000, l)
call("PUT", "/api/lists/0", {"enabled": False})
check("disabling list stops blocking", wait_dns("ad.g.doubleclick.net", ["93.184.216.34"]))
call("PUT", "/api/lists/0", {"enabled": True})
check("re-enabling list blocks again", wait_dns("ad.g.doubleclick.net", ["0.0.0.0"]))

# Settings
code, s = call("GET", "/api/settings")
check("settings readable", code == 200 and s["block_response"] == "zero", s)
call("PUT", "/api/settings", {"block_response": "nxdomain"})
q = DNSRecord.question("ad.g.doubleclick.net"); sock = socket.socket(2, 2); sock.settimeout(3)
sock.sendto(q.pack(), ("127.0.0.1", 5353)); rc = DNSRecord.parse(sock.recv(4096)).header.rcode
check("nxdomain block mode applies live", rc == 3, rc)
call("PUT", "/api/settings", {"block_response": "zero"})
code, r = call("PUT", "/api/settings", {"upstreams": [{"name": "x", "url": "ftp://bad"}]})
check("bad upstream refused", code == 400, (code, r))
code, s = call("GET", "/api/settings")
check("bad upstream not saved", s["upstreams"][-1]["name"] == "Mock", s["upstreams"])

print(f"\n{'ALL PASSED' if fails == 0 else str(fails) + ' FAILED'}")
sys.exit(1 if fails else 0)
