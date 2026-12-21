"""Web of trust from Nostr: the owner's follows are people; each person vouches for their own sentries.

People    the owner, every key in the owner's follow list (kind 3), and the keys the owner added with
          `peer <npub>` (peers.json), for a runner the owner trusts but does not follow.
Vouch     a person lists their sentry keys in a NIP-51 follow set: kind 30000, d tag "burrowguard".
          A plain follow is not a vouch: people follow anyone, so kind 3 alone would let one account
          make any number of "trusted" sentries.
Owners    a sentry's owners are the people whose burrowguard list names it. Quorum counts owners.

Events are signature-checked (nostr.event_valid). A newer cached event is never replaced by an older
one, so a relay that serves a stale list cannot undo a revocation that was already seen.
"""
import time

from . import nostr
from .util import load, log, save, set_member

LIST_D = "burrowguard"
MAX_PEOPLE = 1000
PEERS = "peers.json"  # people the owner added: `peer <npub>`
MAX_AGE = 7 * 86_400  # older than this: trust nobody rather than an old graph


def _newer(cache, kind, ev):
    k = f"{kind}:{ev['pubkey']}"
    if cache.get(k, {}).get("created_at", -1) > ev["created_at"]:
        return cache[k]
    cache[k] = {"created_at": ev["created_at"], "p": nostr.follows(ev)}
    return cache[k]


def refresh(cfg, latest=nostr.latest):
    owner = nostr.npub_hex(cfg["node"]["owner_npub"])
    relays = cfg["colony"]["relays"]
    old = load("wot.json", {}) or {}
    cache = old.get("events", {})
    got = latest(relays, [owner], 3)
    if owner in got:
        _newer(cache, 3, got[owner])
    if f"3:{owner}" not in cache:
        raise RuntimeError("owner follow list not found on the relays")
    follows = sorted(set(cache[f"3:{owner}"]["p"]) - {owner})
    if len(follows) > MAX_PEOPLE:
        log(f"wot: {len(follows)} follows, keeping first {MAX_PEOPLE}")
    people = [owner] + follows[:MAX_PEOPLE]
    people += [p for p in load(PEERS, []) if p not in people]
    for ev in latest(relays, people, 30000, d=LIST_D).values():
        _newer(cache, 30000, ev)
    sentries = {}
    for p in people:
        for s in cache.get(f"30000:{p}", {}).get("p", []):
            sentries.setdefault(s, []).append(p)
    cache = {k: v for k, v in cache.items() if k.split(":", 1)[1] in people}
    wot = {"at": int(time.time()), "owner": owner, "people": people, "sentries": sentries, "events": cache}
    save("wot.json", wot)
    log(f"wot: {len(people)} people, {len(sentries)} vouched sentries")
    return wot


def set_peer(key, on):
    """Add or remove a person the owner trusts without a follow. Counts from the next refresh."""
    return set_member(PEERS, key, on, MAX_PEOPLE)


def get():
    wot = load("wot.json", None)
    if not wot or time.time() - wot.get("at", 0) > MAX_AGE:
        return None
    return wot


def owners(wot, key):
    """The people who vouch for this sentry key (empty if none)."""
    return set(wot["sentries"].get(key.lower(), [])) if wot and key else set()


def is_person(wot, key):
    return bool(wot and key and key.lower() in wot["people"])
