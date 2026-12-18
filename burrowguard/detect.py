"""Log signatures of live attacks, read incrementally every tripwire run.

Each detector turns new log lines into events keyed by (rule, ip); a finding fires when the events
in the last 10 minutes cross the rule's threshold, then the key cools down for 6 hours.

A finding is a dict:
  rule, severity, service   whistle fields
  ip, indicators            optional, public attacker data only
  count, window
  share                     "auto" (safe to whistle), "ask" (owner decides) or "never"
  block                     True if the local firewall may block ip in contain mode
  detail                    text for the owner chat (redacted, never sent to a colony)
"""
import functools
import ipaddress
import os
import re
import subprocess
import time
from collections import defaultdict

from .redact import redact
from .util import open_regular, run

WINDOW = 600
COOLDOWN = 6 * 3600
MAX_EVENTS = 200
MAX_KEYS = 2000
MAX_FINDINGS = 20

# The address is taken from the end of the line: sshd puts the user name (attacker text) before it.
SSH_FAIL = re.compile(r"(?:Failed (?:password|publickey|keyboard-interactive/pam) for|Invalid user).* from (\S+) port \d+"
                      r"(?: ssh2)?(?: \[preauth\])?(?::.*)?$")
SSH_OK = re.compile(r"^Accepted (\S+) for (\S+) from (\S+) port \d+ \S+(?:: (\S+ \S+).*)?$")
NGINX = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"')
PROBE = re.compile(
    r"\.\./|%2e%2e|%252e|/etc/passwd|/\.env\b|/\.git/|/\.aws|/\.ssh|/wp-(?:login|admin|content|includes)|"
    r"xmlrpc\.php|/cgi-bin/|/actuator|/vendor/phpunit|eval-stdin|\$\{jndi|\$%7bjndi|<script|%3cscript|"
    r"union(?:\s|%20|\+)+select|/boaform|/hnap1|/manager/html|/solr/|/phpmyadmin|/server-status|"
    r"/\.ds_store|/owa/|/autodiscover|/remote/login|/geoserver|/console/|/_ignition|/telescope|"
    r"\.(?:php|asp|aspx|jsp|cgi)(?:$|\?)", re.I)
LND_REST = re.compile(r"^/v[12]/(?:getinfo|balance|channels|newaddress|payreq|invoices?|transactions|graph|"
                      r"macaroon|unlockwallet|initwallet|genseed|router|state)\b", re.I)
SCANNER_UA = re.compile(r"sqlmap|nuclei|nikto|zgrab|masscan|nmap|gobuster|ffuf|dirbuster|wpscan|feroxbuster|"
                        r"httpx|l9explore|censys|shodan", re.I)
RPC_FAIL = re.compile(r"ThreadRPCServer incorrect password attempt from (\S+?)(?::\d+)?$")
ADMIN = re.compile(r"/admin\b|first_install|/topup|/rtl/api/|/api/v1/(?:users|wallet)|/graphql|/lndg/|"
                   r"/api/v1/payments|/withdraw", re.I)
LND_AUTH = re.compile(r"cannot get macaroon|verification failed|invalid macaroon|macaroon .*(?:expired|revoked)|"
                      r"permission denied|signature mismatch", re.I)


def _trusted(cfg, ip):
    try:
        a = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n, strict=False) for n in cfg["network"]["trusted_nets"])


def read_new(path, st, key, max_bytes=8 << 20):
    """Lines appended to path since the last call (follows rotation by inode). First call reads nothing."""
    f = open_regular(path)
    if not f:
        return []
    with f:
        s = os.fstat(f.fileno())  # the file we read, not whatever the path names a moment later
        ino, off = st.get(key, (None, None))
        if off is None:
            st[key] = (s.st_ino, s.st_size)
            return []
        if ino != s.st_ino or s.st_size < off:
            off = 0
        skip = s.st_size - off > max_bytes
        if skip:
            off = s.st_size - max_bytes
        f.seek(off)
        data = f.read(s.st_size - off)
    end = data.rfind(b"\n") + 1
    st[key] = (s.st_ino, off + end)
    data = data[:end]
    if skip:
        data = data[data.find(b"\n") + 1:]  # we started mid-line
    return [l.decode(errors="replace") for l in data.split(b"\n")[:-1]]


def journal(since, *args, cursor=None):
    """(lines, cursor). After a cursor the read is exact; --since @t overlaps the previous run."""
    where = [f"--after-cursor={cursor}"] if cursor else ["--since", f"@{int(since)}"]
    try:
        p = subprocess.run(["journalctl", "-q", "--no-pager", "-o", "cat", "--show-cursor", *where, *args],
                           capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return [], cursor
    if p.returncode and cursor:  # cursor vacuumed away: fall back to time once
        return journal(since, *args)
    lines = p.stdout.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if lines and lines[-1].startswith("-- cursor: "):
        return lines[:-1], lines[-1][len("-- cursor: "):]
    return lines, cursor


class Detector:
    def __init__(self, cfg, st, now=None):
        self.cfg, self.st, self.now = cfg, st, now or time.time()
        self.d = cfg["detect"]
        self.events = defaultdict(list)       # (rule, ip) -> [(t, indicator)]
        self.findings = []

    def add(self, rule, ip, ind=None):
        self.events[(rule, ip)].append((self.now, ind))

    def run(self, since):
        self.ssh(since)
        self.nginx()
        self.bitcoind()
        self.lnd()
        return self.evaluate()

    # sources
    def ssh(self, since):
        known = self.st.setdefault("ssh_keys", [])
        lines, self.st["ssh_cursor"] = journal(since, "_COMM=sshd", "_COMM=sshd-session", "_UID=0",
                                               cursor=self.st.get("ssh_cursor"))
        for line in lines:
            m = SSH_OK.search(line)
            if m:
                how, user, ip, fp = m.groups()
                new_key = how == "publickey" and fp and fp not in known
                if new_key:
                    known.append(fp)
                if not _trusted(self.cfg, ip) or (new_key and len(known) > 1):
                    why = "from an untrusted address" if not _trusted(self.cfg, ip) else "with a new key"
                    self.findings.append(dict(
                        rule="ssh-login", severity="high", service="sshd", ip=ip, indicators=[],
                        count=1, window=0, share="never", block=False,
                        detail=f"SSH login {user} {why}: {ip} ({how}{', ' + fp if fp else ''})"))
                continue
            m = SSH_FAIL.search(line)
            if m and not _trusted(self.cfg, m.group(1)):
                self.add("ssh-bruteforce", m.group(1))

    @functools.cached_property
    def proxied(self):
        """True when nginx rewrites the client address from a header (Cloudflare, real_ip)."""
        mode = self.d["nginx_client_ip"]
        if mode != "auto":
            return mode == "proxy"
        return bool(run(["grep", "-RlE", r"^\s*(set_real_ip_from|real_ip_header)", "/etc/nginx"],
                        check=False).strip())

    def nginx(self):
        d = self.d["nginx_dir"]
        try:
            names = sorted(n for n in os.listdir(d) if re.fullmatch(r"[\w.-]*access[\w.-]*\.log", n))
        except OSError:
            return
        for n in names:
            for line in read_new(os.path.join(d, n), self.st.setdefault("offsets", {}), "nginx:" + n):
                m = NGINX.match(line)
                if not m or _trusted(self.cfg, m.group(1)):
                    continue
                ip, method, path, status, ua = m.groups()
                bare = path.split("?", 1)[0]
                if (method not in ("GET", "HEAD", "OPTIONS") and status.startswith("2") and ADMIN.search(bare)
                        and self._once(f"admin-write|{bare[:100]}", 3600)):
                    self.findings.append(dict(
                        rule="admin-write", severity="medium", service="nginx", ip=None, indicators=[],
                        count=1, window=0, share="never", block=False,
                        detail=f"{status} {method} {redact(bare)[:100]} from {ip} ({n}). Was this you?"))
                if self.proxied:
                    ip = ""  # the logged address came from a header: never block or share it
                if LND_REST.match(bare):
                    self.add("lnd-rest-probe", ip, f"path:{bare[:100]}")
                elif PROBE.search(path) or SCANNER_UA.search(ua):
                    ind = f"path:{bare[:100]}" if PROBE.search(path) else f"ua:{ua[:80]}"
                    self.add("web-exploit-probe", ip, ind)
                    # Success needs the probe in the path: a query string on any 200 page is free to send.
                    if (status.startswith("2") and PROBE.search(bare)
                            and self._once(f"web-exploit-success|{bare[:100]}", COOLDOWN)):
                        self.findings.append(dict(
                            rule="web-exploit-success", severity="critical", service="nginx", ip=ip or None,
                            indicators=[f"path:{bare[:100]}"], count=1, window=0, share="ask", block=bool(ip),
                            detail=f"{status} for exploit-looking {method} {redact(bare)[:120]} from {ip} ({n})"))
                if method not in ("GET", "HEAD", "OPTIONS") and "/api/" in bare and status.startswith("2"):
                    self.add("api-write-burst", ip, f"method:{method}")

    def _once(self, key, ttl):
        """True the first time key is seen within ttl seconds (findings that bypass evaluate)."""
        cool = self.st.setdefault("cooldown", {})
        if len(self.findings) >= MAX_FINDINGS or cool.get(key, 0) > self.now:
            return False
        cool[key] = self.now + ttl
        return True

    def bitcoind(self):
        for line in read_new(self.d["bitcoind_log"], self.st.setdefault("offsets", {}), "bitcoind"):
            m = RPC_FAIL.search(line)
            if m and not _trusted(self.cfg, m.group(1)):
                self.add("rpc-auth-fail", m.group(1).strip("[]"))

    def lnd(self):
        n = sum(1 for line in read_new(self.d["lnd_log"], self.st.setdefault("offsets", {}), "lnd")
                if LND_AUTH.search(line))
        for _ in range(n):
            self.add("lnd-auth-fail", "")

    # thresholds
    RULES = {  # rule: (severity, service, threshold key or fixed, share, block)
        "ssh-bruteforce": ("medium", "sshd", "ssh_fail_threshold", "auto", True),
        "web-exploit-probe": ("medium", "nginx", "web_probe_threshold", "auto", True),
        "lnd-rest-probe": ("high", "lnd", 1, "auto", True),
        "api-write-burst": ("medium", "nginx", "api_write_threshold", "ask", False),
        "rpc-auth-fail": ("high", "bitcoind", "rpc_fail_threshold", "auto", True),
        "lnd-auth-fail": ("high", "lnd", 10, "ask", False),
    }

    def evaluate(self):
        hist = self.st.setdefault("events", {})
        cool = self.st.setdefault("cooldown", {})
        for (rule, ip), evs in self.events.items():
            k = f"{rule}|{ip}"
            if cool.get(k, 0) > self.now:
                hist.pop(k, None)
                continue
            hist[k] = ([e for e in hist.get(k, []) if e[0] > self.now - WINDOW]
                       + [list(e) for e in evs])[-MAX_EVENTS:]
        for k in list(hist):
            hist[k] = [e for e in hist[k] if e[0] > self.now - WINDOW]
            if not hist[k]:
                del hist[k]
        if len(hist) > MAX_KEYS:
            for k in sorted(hist, key=lambda x: len(hist[x]))[:len(hist) - MAX_KEYS]:
                del hist[k]
        for k in list(hist):
            rule, ip = k.split("|", 1)
            sev, svc, thr, share, blk = self.RULES[rule]
            thr = self.d[thr] if isinstance(thr, str) else thr
            if len(hist[k]) < thr or cool.get(k, 0) > self.now or len(self.findings) >= MAX_FINDINGS:
                continue
            cool[k] = self.now + COOLDOWN
            inds = []
            for _, i in hist[k]:
                if i and i not in inds:
                    inds.append(i)
            self.findings.append(dict(
                rule=rule, severity=sev, service=svc, ip=ip or None, indicators=inds[:5], count=len(hist[k]),
                window=WINDOW, share=share, block=blk and bool(ip),
                detail=f"{rule}: {len(hist[k])} events in 10 min" + (f" from {ip}" if ip else "") +
                       ("" if not inds else " e.g. " + ", ".join(redact(i)[:80] for i in inds[:3]))))
        for k in [k for k, t in cool.items() if t <= self.now]:
            del cool[k]
        return self.findings
