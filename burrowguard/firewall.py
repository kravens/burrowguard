"""Time-limited IP blocks, with guards so neither an attacker nor a colony member can cut the node off.

A block refuses NEW inbound connections from an address. Replies to connections this node opens
still pass (ufw accepts ESTABLISHED before user rules; the nft chain matches ct state new), so a
blocked Lightning peer, relay or Tor guard can still be reached from here and no channel is lost.
A block is also refused for private/reserved addresses, never_block ranges and any address this
node has an established TCP connection with right now.

On a trip, contain.close_ports blocks non-loopback traffic to the RPC ports: nft drops all outside
traffic to those ports, while ufw refuses new connections only.

Blocks are recorded in blocks.json and expired by the tripwire run. ufw (RaspiBlitz) or an own
nftables table.
"""
import ipaddress
import shutil
import subprocess
import time

from .util import load, locked, log, run, set_member
from .whistle import global_ip

NFT_TABLE = "burrowguard"
MAX_BLOCKS = 500
ALLOW = "allow.json"  # addresses the owner unblocked for good: never blocked again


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
    for n in cfg["network"]["trusted_nets"] + cfg["network"]["never_block"] + load(ALLOW, []):
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return f"in protected range {n}"
        except ValueError:
            continue
    if g in (peers if peers is not None else connected_peers()):
        return "an established peer of this node"
    return None


def _ok(cmd, input=None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, input=input, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _ufw_first(rule):
    """Put a ufw rule ahead of the allows. `prepend` (ufw 0.36+) also works for IPv6, where `insert 1`
    is refused once IPv4 rules exist; `insert 1` fails on an empty ruleset, where appending is first."""
    for cmd in (["ufw", "prepend", *rule], ["ufw", "insert", "1", *rule], ["ufw", *rule]):
        if _ok(cmd):
            return True
    return False


def _nft_sync(blocks):
    """Make the kernel table hold exactly the nft blocks in blocks.json. One transaction, safe to
    repeat: it also restores the table after a reboot or a ruleset flush."""
    ips = [ip for ip, b in blocks.items() if b["fw"] == "nft"]
    sets = "".join(
        f" set {name} {{ type {typ};" + (f" elements = {{ {', '.join(el)} }};" if el else "") + " }\n"
        for name, typ, el in (("b4", "ipv4_addr", [i for i in ips if ":" not in i]),
                              ("b6", "ipv6_addr", [i for i in ips if ":" in i])))
    return _ok(["nft", "-f", "-"], input=(
        f"table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\ntable inet {NFT_TABLE} {{\n{sets}"
        " chain in { type filter hook input priority -5; ct state new ip saddr @b4 drop;"
        " ct state new ip6 saddr @b6 drop; }\n}\n"))


def _apply(fw, ip, on, blocks):
    """Make the firewall match blocks.json (already updated) for ip. ufw changes one rule; nft rewrites
    the whole table, which is the same command for a block, an unblock and an expiry."""
    if fw == "nft":
        return _nft_sync(blocks)
    if on:
        return _ufw_first(["deny", "from", ip, "comment", "burrowguard"])
    return _ok(["ufw", "delete", "deny", "from", ip])


def block(cfg, ip, ttl, reason, source):
    """Block ip for ttl seconds (capped). Returns (ok, why_not)."""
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
        if new and len(blocks) >= MAX_BLOCKS:
            return False, "block table full"
        blocks[ip] = {"until": int(time.time()) + ttl, "reason": reason[:120], "source": source[:80],
                      "fw": fw}
        if new and not _apply(fw, ip, True, blocks):
            del blocks[ip]
            return False, "firewall command failed"
    if new:
        log(f"blocked {ip} for {ttl}s: {reason[:120]}")
    return True, ""


def unblock(ip):
    ip = global_ip(ip) or ip  # blocks are stored normalized (::ffff:a.b.c.d is a.b.c.d)
    with locked("blocks.json", {}) as blocks:
        b = blocks.pop(ip, None)
        if b and not _apply(b["fw"], ip, False, blocks):
            blocks[ip] = b
            return False
        return bool(b)


def allow(ip):
    """The owner unblocks ip for good: on the never-block list, and its block lifted. Returns (ok, why_not)."""
    g = global_ip(ip)
    if not g:
        return False, "not a public address"
    if not set_member(ALLOW, g, True, MAX_BLOCKS):
        return False, "the never-block list is full"
    unblock(g)
    if g in load("blocks.json", {}):
        return False, "on the never-block list, but the firewall command failed: blocked until it expires"
    return True, ""


def disallow(ip):
    """Take ip off the never-block list."""
    set_member(ALLOW, global_ip(ip) or ip, False, MAX_BLOCKS)


def expire(now=None):
    """Remove the blocks that ran out; a block whose firewall command failed stays for the next run."""
    now = now or time.time()
    with locked("blocks.json", {}) as blocks:
        gone = {ip: b for ip, b in blocks.items() if b["until"] <= now}
        for ip in gone:
            del blocks[ip]
        kept = {ip: b for ip, b in gone.items() if b["fw"] == "ufw" and not _apply("ufw", ip, False, blocks)}
        if any(b["fw"] == "nft" for b in gone.values()) and not _nft_sync(blocks):
            kept |= {ip: b for ip, b in gone.items() if b["fw"] == "nft"}
        blocks.update(kept)
    return sorted(set(gone) - set(kept))


def restore(cfg):
    """nft tables live in memory: load the blocks again after a reboot or a ruleset flush.
    ufw rules persist, so ufw needs nothing."""
    if backend(cfg) == "nft":
        with locked("blocks.json", {}) as blocks:
            _nft_sync(blocks)


def ports(cfg, close):
    """Close (close=True) or reopen contain.close_ports to non-loopback traffic.
    nft drops all outside traffic to these ports; ufw refuses new connections only."""
    fw, ps = backend(cfg), [int(p) for p in cfg["contain"]["close_ports"]]
    done = []
    if fw == "ufw":
        for p in ps:
            rule = ["deny", "proto", "tcp", "to", "any", "port", str(p)]
            if (_ufw_first(rule) if close else _ok(["ufw", "delete", *rule])):
                done.append(p)
    elif fw == "nft" and ps:
        if close:
            script = (
                f"table inet {NFT_TABLE}_trip\ndelete table inet {NFT_TABLE}_trip\n"
                f"table inet {NFT_TABLE}_trip {{\n chain in {{ type filter hook input priority -6;"
                f" iif lo accept; tcp dport {{ {', '.join(map(str, ps))} }} drop; }}\n}}\n")
            if _ok(["nft", "-f", "-"], input=script):
                done = ps
        elif _ok(["nft", "delete", "table", "inet", f"{NFT_TABLE}_trip"]):
            done = ps
    return fw, done
