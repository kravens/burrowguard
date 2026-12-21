"""The colony: whistles out to the colony groups, peers' whistles in.

Out: findings become whistles (whistle.make drops anything not public-safe). share=auto findings go
out at once within max_whistles_per_hour; share=ask ones wait for the owner's `share <id>`.

In: a peer whistle is data. It can never run anything. Its only automatic effect is a firewall
block of a public IP, when sentries of at least peer_block_quorum distinct owners (people the owner
follows, who vouch for their sentries in their burrowguard list) reported that IP within 6 hours.
Whistles about a service this node runs are told to the owner.
"""
import re
import secrets
import subprocess
import time

from . import firewall, notify, whistle, wot
from .nostr import hex_npub
from .util import load, locked, log, run, save

REPORT_WINDOW = 6 * 3600
OWNER_NOTES_PER_HOUR = 10
PEER_NOTES_PER_HOUR = 3
MAX_PENDING = 50
SEV = {s: i for i, s in enumerate(whistle.SEVERITIES)}


def vouchers(w, reports, now):
    """(sentries, people) behind the reports of one IP: within the window, vouched in the current graph."""
    sentries = {r[1] for r in reports if r[0] > now - REPORT_WINDOW and wot.owners(w, r[1])}
    return sentries, set().union(*(wot.owners(w, k) for k in sentries))


def version_indicators(svc):
    v = load("versions.json", {}).get(svc)
    return [f"ver:{svc} {v}"[:120]] if v else []


def summary(rec):
    """A whistle record on one line: rule · service · address · indicators."""
    return " · ".join([rec["r"], rec["svc"]] + ([rec["ip"]] if "ip" in rec else []) + rec.get("ind", []))


def _post(cfg, tr, groups, rec):
    text = whistle.render(rec)
    return sum(tr.send(g, text, key=f"whistle-{rec['id']}-{g[:8]}") for g in groups)


def outgoing(cfg, findings, tr):
    """Whistle shareable findings. Returns lines for the owner chat."""
    c = cfg["colony"]
    try:
        groups = tr.ids()["colony_groups"] if c["share"] != "off" else []
    except Exception as e:  # noqa: BLE001 - the tripwire must finish its run
        log(f"colony unreachable: {e}")
        return ["(colony unreachable: whistles not sent)"]
    if not groups:
        return []
    now = int(time.time())
    terms = cfg["node"]["private_terms"]
    lines, to_send = [], []
    with locked("colony.json", {}) as st:
        sent = [t for t in st.get("sent", []) if t > now - 3600]
        pending = {k: v for k, v in st.get("pending", {}).items() if v["at"] > now - 86400}
        for f in findings:
            if f["share"] == "never":
                continue
            try:
                rec = whistle.make(f["rule"], f["severity"], f["service"], ip=f.get("ip"),
                                   indicators=f.get("indicators", []), count=f["count"], window=f["window"],
                                   action=f.get("action", "observed"), private_terms=terms, now=now)
            except ValueError as e:
                log(f"whistle dropped: {e}")
                continue
            if c["share"] == "auto" and f["share"] == "auto" and len(sent) < c["max_whistles_per_hour"]:
                sent.append(now)
                to_send.append(rec)
            else:
                pid = secrets.token_hex(2)
                pending[pid] = {"at": now, "rec": rec}
                lines.append(f"Whistle to the colony? `share {pid}` sends: {summary(rec)}")
        st["sent"], st["pending"] = sent, dict(list(pending.items())[-MAX_PENDING:])
    for rec in to_send:
        if _post(cfg, tr, groups, rec):
            lines.append(f"Whistled to the colony: {rec['r']}" + (f" {rec['ip']}" if "ip" in rec else ""))
    return lines


def share(cfg, pid, tr):
    """Owner approved a pending whistle."""
    with locked("colony.json", {}) as st:
        item = st.get("pending", {}).get(pid)
    if not item:
        return "No pending whistle with that id (they expire after 24 h)."
    rec = dict(item["rec"], t=int(time.time()), id=secrets.token_hex(8))
    if whistle.validate(rec) is None:
        return "That whistle no longer validates; not sent."
    n = _post(cfg, tr, tr.ids()["colony_groups"], rec)
    if not n:
        return f"Sending failed; `share {pid}` again later (journal: burrowguard-chat)."
    with locked("colony.json", {}) as st:
        st.get("pending", {}).pop(pid, None)
    return f"Whistled to {n} colony group(s)."


def heartbeat(cfg, tr):
    """Daily 'still here' so peers notice a sentry that went silent."""
    groups = tr.ids()["colony_groups"] if cfg["colony"]["share"] != "off" else []
    if groups:
        _post(cfg, tr, groups, whistle.make("heartbeat", "info", "system", count=0))


def incoming(cfg, ev, ids, tr, now=None):
    """Handle one colony message. Returns a short log line or None."""
    rec = whistle.parse(ev["text"], now=now)
    if not rec or ev["self"] or ev["sender"] == ids["account"]:
        return None
    now = now or time.time()
    w = wot.get()
    who = wot.owners(w, ev["sender"])
    c = cfg["colony"]
    note = blocked = None
    blocked_note = ""
    with locked("colony.json", {}) as st:
        peer = st.setdefault("peers", {}).setdefault(ev["sender"], {"hour": [], "last": 0})
        peer["hour"] = [t for t in peer["hour"] if t > now - 3600]
        if len(peer["hour"]) >= c["peer_max_per_hour"]:
            return f"rate-limited whistle from {ev['sender'][:12]}"
        peer["hour"].append(now)
        peer["last"] = now
        if not who:
            return f"ignored whistle from unvouched {ev['sender'][:12]}: {rec['r']}"
        if rec["r"] == "heartbeat":
            return None
        ip = rec.get("ip")
        if ip and SEV[rec["s"]] >= SEV["medium"] and rec["r"] != "test":
            reps = st.setdefault("reports", {})
            reps[ip] = [r for r in reps.get(ip, []) if r[0] > now - REPORT_WINDOW] + [[now, ev["sender"]]]
            # Owners from the current graph: a revoked sentry's earlier reports stop counting.
            sentries, people = vouchers(w, reps[ip], now)
            recent = {k: v for k, v in st.get("blocked", {}).items() if v > now - c["block_ttl"]}
            # Quorum is people, and the reports must come from at least two nodes: one sentry that
            # two people vouch for is still one witness.
            if (c["accept_peer_blocks"] and cfg["contain"]["mode"] == "contain" and len(sentries) >= 2
                    and len(people) >= c["peer_block_quorum"] and ip not in recent):
                blocked = (ip, len(people))
            for k in [k for k, v in reps.items() if all(r[0] <= now - REPORT_WINDOW for r in v)]:
                del reps[k]
        mine = set(load("versions.json", {})) | {"sshd", "nginx", "system"}
        if rec["svc"] in mine and SEV[rec["s"]] >= SEV["high"]:
            notes = [t for t in st.get("owner_notes", []) if t > now - 3600]
            mine_notes = [t for t in peer.get("notes", []) if t > now - 3600]
            if len(notes) < OWNER_NOTES_PER_HOUR and len(mine_notes) < PEER_NOTES_PER_HOUR:
                peer["notes"], st["owner_notes"], note = mine_notes + [now], notes + [now], rec
    if blocked:
        ok, why = firewall.block(cfg, blocked[0], c["block_ttl"], f"colony quorum {blocked[1]}", "colony")
        if not ok:
            blocked_note = f"Not blocked here: {why}. "
        if ok:
            with locked("colony.json", {}) as st:
                st.setdefault("blocked", {})[blocked[0]] = int(now)
                st["blocked"] = {k: v for k, v in st["blocked"].items() if v > now - c["block_ttl"]}
        log(f"colony quorum for {blocked[0]} ({blocked[1]} owners): {'blocked' if ok else why}")
        blocked = blocked if ok else None
    if note:
        vouch = ", ".join(hex_npub(p)[:16] + "…" for p in sorted(who)[:2])
        local = load("versions.json", {}).get(rec["svc"])
        notify.owner(cfg, (
            f"🦫 Colony whistle ({rec['s']}): {rec['r']} on {rec['svc']}"
            + (f" from {rec['ip']}" if "ip" in rec else "") + f", {rec['n']}x, their action: {rec['act']}.\n"
            + "".join(f"  {i}\n" for i in rec.get("ind", []))
            + f"Sentry vouched for by {vouch}.\n"
            + (f"You run {rec['svc']} {local}. " if local else "")
            + (f"Blocked {blocked[0]} here for {c['block_ttl'] // 3600}h (quorum {blocked[1]})." if blocked else
               blocked_note + "Ask me to check, or `block <ip>`.")), tr=tr)
    return f"whistle {rec['r']} from {ev['sender'][:12]} ({len(who)} owner(s))"


def silent_peers(now=None):
    """Vouched sentries not heard from for over 48 h (they whistle a heartbeat daily)."""
    now = now or time.time()
    w = wot.get()
    peers = load("colony.json", {}).get("peers", {})
    return sorted(k for k, p in peers.items() if wot.owners(w, k) and now - p.get("last", 0) > 48 * 3600)


def overview(now=None):
    """The colony as data, for the dashboard: every sentry heard or vouched for, the addresses reported
    within the window, and the whistles that wait for the owner."""
    now = now or time.time()
    w, st = wot.get(), load("colony.json", {})
    heard, silent = st.get("peers", {}), set(silent_peers(now))
    sentries = [{"key": k, "owners": sorted(wot.owners(w, k)), "last": heard.get(k, {}).get("last", 0),
                 "silent": k in silent} for k in set(heard) | set(w["sentries"] if w else ())]
    sentries.sort(key=lambda s: (not s["owners"], -s["last"], s["key"]))
    reports = []
    for ip, rs in st.get("reports", {}).items():
        by_sentries, by_people = vouchers(w, rs, now)
        reports.append({"ip": ip, "sentries": len(by_sentries), "owners": len(by_people)})
    return {"sentries": sentries, "reports": reports,
            "pending": [{"id": k, "text": summary(v["rec"])} for k, v in st.get("pending", {}).items()]}


def versions(cfg):
    """Record local service versions (daily), for whistle indicators and peer matching."""
    out = {}
    for svc, cmd in cfg["versions"].items():
        try:
            txt = run(cmd, timeout=20, check=False).strip().splitlines()
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            continue
        if txt:
            m = re.search(r"\d+\.\d+(?:\.\d+)?(?:[-.\w]*)?", txt[0])
            if m:
                out[svc] = m.group(0)[:40]
    save("versions.json", out)
    return out
