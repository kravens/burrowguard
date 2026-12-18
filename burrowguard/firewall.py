"""Time-limited IP blocks, with guards so neither an attacker nor a colony member can cut the node off.

A block refuses NEW inbound connections from an address. Replies to connections this node opens
still pass (ufw accepts ESTABLISHED before user rules; the nft chain matches ct state new), so a
blocked Lightning peer, relay or Tor guard can still be reached from here and no channel is lost.
A block is also refused for private/reserved addresses, never_block ranges and any address this
node has an established TCP connection with right now.

Blocks are recorded in blocks.json and expired by the tripwire run. ufw (RaspiBlitz) or an own
nftables table.
"""
import ipaddress
import shutil
import subprocess
import time

from .util import locked, log, run
from .whistle import global_ip

NFT_TABLE = "burrowguard"


def backend(cfg):
    fw = cfg["network"]["firewall"]
    if fw != "auto":
        return fw
    if shutil.which("ufw") and "Status: active" in run(["ufw", "status"], check=False):
        return "ufw"
    return "nft" if shutil.which("nft") else "none"


def connected_peers():
    """Remote addresses of established TCP connections."""
    out = set()
    for line in run(["ss", "-Htn", "state", "established"], check=False).splitlines():
        parts = line.split()
        if len(parts) >= 4:
            addr = parts[-1].rsplit(":", 1)[0].strip("[]").split("%", 1)[0]
            out.add(global_ip(addr) or addr)
    return out


def why_not(cfg, ip, peers=None):
    """Reason this IP must not be blocked, or None."""
    g = global_ip(ip)
    if not g:
        return "not a public address"
    a = ipaddress.ip_address(g)
    for n in cfg["network"]["trusted_nets"] + cfg["network"]["never_block"]:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return f"in protected range {n}"
        except ValueError:
            continue
    if g in (peers if peers is not None else connected_peers()):
        return "an established peer of this node"
    return None


def _ufw_first(rule):
    """Put a ufw rule ahead of the allows. `prepend` (ufw 0.36+) also works for IPv6, where `insert 1`
    is refused once IPv4 rules exist; `insert 1` fails on an empty ruleset, where appending is first."""
    for cmd in (["ufw", "prepend", *rule], ["ufw", "insert", "1", *rule]):
        if not subprocess.run(cmd, capture_output=True).returncode:
            return
    run(["ufw", *rule], check=False)


def _apply(fw, ip, on):
    v6 = ":" in ip
    if fw == "ufw":
        if on:
            _ufw_first(["deny", "from", ip, "comment", "burrowguard"])
        else:
            run(["ufw", "delete", "deny", "from", ip], check=False)
    elif fw == "nft":
        if on and subprocess.run(["nft", "list", "table", "inet", NFT_TABLE], capture_output=True).returncode:
            run(["nft", "-f", "-"], input=(
                f"table inet {NFT_TABLE} {{\n"
                f" set b4 {{ type ipv4_addr; flags timeout; }}\n set b6 {{ type ipv6_addr; flags timeout; }}\n"
                f" chain in {{ type filter hook input priority -5; ct state new ip saddr @b4 drop;"
                f" ct state new ip6 saddr @b6 drop; }}\n}}\n"),
                check=False)
        el = f"{{ {ip} }}"
        run(["nft", "add" if on else "delete", "element", "inet", NFT_TABLE, "b6" if v6 else "b4", el],
            check=False)


def block(cfg, ip, ttl, reason, source):
    """Block ip for ttl seconds. Returns (True, '') or (False, why)."""
    ttl = max(60, min(int(ttl), cfg["colony"]["max_block_ttl"]))
    why = why_not(cfg, ip)
    if why:
        return False, why
    ip = global_ip(ip)
    fw = backend(cfg)
    if fw == "none":
        return False, "no firewall"
    with locked("blocks.json", {}) as blocks:
        new = ip not in blocks
        blocks[ip] = {"until": int(time.time()) + ttl, "reason": reason[:120], "source": source[:80],
                      "fw": fw}
    if new:
        _apply(fw, ip, True)
        log(f"blocked {ip} for {ttl}s: {reason[:120]}")
    return True, ""


def unblock(ip):
    ip = global_ip(ip) or ip  # blocks are stored normalized (::ffff:a.b.c.d is a.b.c.d)
    with locked("blocks.json", {}) as blocks:
        b = blocks.pop(ip, None)
    if b:
        _apply(b["fw"], ip, False)
    return bool(b)


def expire(now=None):
    now = now or time.time()
    with locked("blocks.json", {}) as blocks:
        gone = {ip: b for ip, b in blocks.items() if b["until"] <= now}
        for ip in gone:
            del blocks[ip]
    for ip, b in gone.items():
        _apply(b["fw"], ip, False)
    return sorted(gone)


def ports(cfg, close):
    """Refuse (close=True) or allow again new non-loopback connections to the contain.close_ports."""
    fw, ps = backend(cfg), [int(p) for p in cfg["contain"]["close_ports"]]
    for p in ps:
        rule = ["deny", "proto", "tcp", "to", "any", "port", str(p)]
        if fw == "ufw":
            _ufw_first(rule) if close else run(["ufw", "delete", *rule], check=False)
        elif fw == "nft":
            if close:
                run(["nft", "-f", "-"], input=(
                    f"table inet {NFT_TABLE}_trip {{\n chain in {{ type filter hook input priority -6;"
                    f" iif lo accept; ct state new tcp dport {{ {', '.join(map(str, ps))} }} drop; }}\n}}\n"),
                    check=False)
            else:
                run(["nft", "delete", "table", "inet", f"{NFT_TABLE}_trip"], check=False)
            break
    return fw, ps
