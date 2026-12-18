"""Whistles: the structured alert a sentry posts to a colony, and the strict parser for peers' ones.

A whistle is an ordinary chat message. The human lines are rendered from the record; the last line,
`bg1 {json}`, is the record. Receivers read only that line and drop anything that does not validate.
"""
import ipaddress
import json
import re
import secrets
import time

from .redact import public_safe

VERSION = 1
MARK = "bg1 "
SEVERITIES = ("info", "low", "medium", "high", "critical")
SERVICES = ("system", "sshd", "nginx", "lnd", "cln", "bitcoind", "lnbits", "btcpay", "thunderhub", "rtl",
            "lndg", "electrs", "fulcrum", "mempool", "tor", "tailscale", "lit", "nostr-relay", "other")
ACTIONS = ("observed", "blocked", "contained")
IND_PREFIXES = ("path:", "ua:", "port:", "cve:", "ver:", "method:")
RULE_RX = re.compile(r"^[a-z0-9-]{3,40}$")
ID_RX = re.compile(r"^[0-9a-f]{16}$")
IND_RX = re.compile(r"^[\x20-\x7e]{3,120}$")
MAX_SKEW = 3600
NAT64 = ipaddress.ip_network("64:ff9b::/96")


def global_ip(ip):
    """The address if it is public unicast, else None."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address):
        if a.scope_id is not None:  # "%zone" takes any text, and nft would parse it
            return None
        if a.ipv4_mapped:
            a = a.ipv4_mapped
        elif a in NAT64:
            return None
    return str(a) if a.is_global and not (a.is_multicast or a.is_reserved) else None


def make(rule, severity, service, ip=None, indicators=(), count=1, window=0, action="observed",
         private_terms=(), now=None):
    """Build a record from a finding. Indicators that are not public-safe are dropped, not rewritten."""
    rec = {"v": VERSION, "id": secrets.token_hex(8), "r": rule, "s": severity, "svc": service,
           "n": int(count), "w": int(window), "t": int(now or time.time()), "act": action}
    if ip and global_ip(ip):
        rec["ip"] = global_ip(ip)
    inds = [i for i in indicators if i.startswith(IND_PREFIXES) and IND_RX.fullmatch(i)
            and public_safe(i, private_terms)][:5]
    if inds:
        rec["ind"] = inds
    if validate(rec, now=now) is None:
        raise ValueError(f"invalid whistle for rule {rule!r}")
    return rec


def render(rec):
    """Message text: human lines from the record only, then the record line."""
    head = f"🦫 whistle · {rec['s']} · {rec['r']} · {rec['svc']}"
    body = f"{rec['n']}x in {rec['w'] // 60} min" if rec["w"] else f"{rec['n']}x"
    if "ip" in rec:
        body += f" from {rec['ip']}"
    lines = [head, body]
    lines += [f"  {i}" for i in rec.get("ind", [])]
    lines.append(f"Action here: {rec['act']}")
    lines.append(MARK + json.dumps(rec, separators=(",", ":"), sort_keys=True))
    return "\n".join(lines)


def validate(rec, now=None):
    """Return rec if every field is well formed, else None. Unknown keys reject the record."""
    now = now or time.time()
    try:
        if not isinstance(rec, dict) or set(rec) - {"v", "id", "r", "s", "svc", "n", "w", "t", "act", "ip", "ind"}:
            return None
        if type(rec["v"]) is not int or rec["v"] != VERSION or not ID_RX.fullmatch(rec["id"]) or not RULE_RX.fullmatch(rec["r"]):
            return None
        if rec["s"] not in SEVERITIES or rec["svc"] not in SERVICES or rec["act"] not in ACTIONS:
            return None
        for k, hi in (("n", 10_000_000), ("w", 7 * 86400), ("t", 2 ** 40)):
            if type(rec[k]) is not int or not 0 <= rec[k] <= hi:
                return None
        if abs(rec["t"] - now) > MAX_SKEW:
            return None
        if "ip" in rec and (not isinstance(rec["ip"], str) or global_ip(rec["ip"]) != rec["ip"]):
            return None
        if "ind" in rec:
            inds = rec["ind"]
            if not isinstance(inds, list) or not 1 <= len(inds) <= 5 or not all(
                    isinstance(i, str) and IND_RX.fullmatch(i) and i.startswith(IND_PREFIXES) for i in inds):
                return None
    except (KeyError, TypeError):
        return None
    return rec


def parse(text, now=None):
    """The validated record in a chat message, or None. Only the last line counts."""
    if not isinstance(text, str) or len(text) > 4000:
        return None
    last = text.rstrip().rsplit("\n", 1)[-1]
    if not last.startswith(MARK) or len(last) > 1500:
        return None
    try:
        return validate(json.loads(last[len(MARK):]), now=now)
    except ValueError:
        return None
