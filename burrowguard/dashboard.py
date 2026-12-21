"""The owner's dashboard: a WSGI app served by gunicorn on loopback and Tailscale only.

Who gets in: a request from network.trusted_nets, under a Host that is an IP address in those nets,
`localhost` or a name in dashboard.hosts (so a web page that rebinds its name to this node cannot
reach it), holding a session. A session starts when the browser signs a one-time challenge with the
owner's Nostr key (a NIP-07 extension, kind 27235 as in NIP-98) for exactly this page's address. The
network is the first factor, the key the second. Every login is told to the owner chat.

The page shows the colony and does what the owner chat's fixed verbs do, plus the never-block list. It never reaches the AI or a shell.
"""
import http
import http.cookies
import ipaddress
import json
import os
import secrets
import shutil
import time
import urllib.parse

from . import chat, colony, config, firewall, nostr, notify, releases, tripwire, wot
from .transport import Transport
from .util import load, log

KIND = 27235  # NIP-98 HTTP auth
SESSION_TTL = 12 * 3600
CHALLENGE_TTL = 300
MAX_CHALLENGES = 100
MAX_FAILS = 10  # failed logins a minute, all clients together: each one costs a signature check
MAX_BODY = 16384
MAX_SENTRIES = 500

# Held in this process only: `burrowguard dashboard` starts exactly one gunicorn worker.
SESSIONS, CHALLENGES, FAILS = {}, {}, []
_cfg = None
COOKIE = "bg={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}"

with open(os.path.join(os.path.dirname(__file__), "dashboard.html"), encoding="utf-8") as _f:
    PAGE = _f.read()


def net_ok(cfg, addr):
    try:
        a = ipaddress.ip_address(addr)
        a = getattr(a, "ipv4_mapped", None) or a
        return any(a in ipaddress.ip_network(n, strict=False) for n in cfg["network"]["trusted_nets"])
    except ValueError:
        return False


def host_ok(cfg, host):
    try:
        name = urllib.parse.urlsplit("//" + host).hostname or ""
    except ValueError:
        return False
    return name == "localhost" or name in cfg["dashboard"]["hosts"] or net_ok(cfg, name)


def signature_error(cfg, ev, host, path, now):
    """Why this event is not the owner's fresh signature for `path` on this page, or None. A signature
    for one path is worth nothing on another. The signature is checked last: it costs the most."""
    if not isinstance(ev, dict) or not isinstance(ev.get("tags"), list):
        return "not an event"
    tags = {t[0]: t[1] for t in ev["tags"] if isinstance(t, list) and len(t) == 2
            and all(isinstance(x, str) for x in t)}
    if ev.get("kind") != KIND or ev.get("pubkey") != nostr.npub_hex(cfg["node"]["owner_npub"]):
        return "not the owner's key"
    if type(ev.get("created_at")) is not int or abs(now - ev["created_at"]) > CHALLENGE_TTL:
        return "the event's time is off: check this device's clock"
    u = urllib.parse.urlsplit(tags.get("u", ""))
    if u.netloc != host or u.path != path or tags.get("method") != "POST":
        return "signed for another page"
    if CHALLENGES.pop(tags.get("challenge"), 0) < now:  # one use, whatever the signature turns out to be
        return "challenge unknown or expired: try again"
    return None if nostr.event_valid(ev) else "bad signature"


def state(cfg):
    """Everything the page shows."""
    tr = Transport(cfg)
    o, w, npub = chat.Owner(cfg, tr), wot.get(), nostr.hex_npub
    try:
        ids = tr.ids()
    except Exception as e:  # noqa: BLE001 - White Noise down must not blank the page
        log(f"dashboard: sentry account unreadable: {e}")
        ids = {"account": "", "colony_groups": []}
    col = colony.overview()
    col["sentries"] = [{**s, "key": npub(s["key"]), "owners": [npub(p) for p in s["owners"]]}
                       for s in col["sentries"][:MAX_SENTRIES]]
    rel, local = load("releases.json", {}), load("versions.json", {})
    return {
        **col,
        "latch": tripwire.latch_state()[0], "mode": cfg["contain"]["mode"],
        "status": o.status(), "alerts": o.alerts(), "verdict": load("last-verdict.json", None),
        "blocks": [{"ip": ip, **b} for ip, b in load("blocks.json", {}).items()],
        "allow": load(firewall.ALLOW, []), "groups": ids["colony_groups"],
        "owner": npub(nostr.npub_hex(cfg["node"]["owner_npub"])),
        "self": npub(ids["account"]) if ids["account"] else "",
        "people": len(w["people"]) if w else None, "wot_at": w["at"] if w else 0,
        "peers": [npub(k) for k in load(wot.PEERS, [])],
        "software": [{"name": n, "running": local.get(n, ""), **rel.get(n, {}).get("latest", {})}
                     for n in sorted(set(local) | set(rel))],
    }


# ---------------------------------------------------------------- actions
def _allow(cfg, tr, ip):
    ok, why = firewall.allow(ip)
    return f"{ip} unblocked and never blocked again." if ok else f"Not done: {why}."


def _disallow(cfg, tr, ip):
    firewall.disallow(ip)
    return f"{ip} can be blocked again."


def _releases(cfg, tr, _):
    return f"Checked: {len(releases.check(cfg, tr=tr))} new release(s) sent to the owner chat."


# Exactly as in the owner chat.
CHAT_VERBS = ("block", "unblock", "share", "contain", "wot", "join", "leave", "peer", "unpeer")
ACTIONS = {"allow": _allow, "disallow": _disallow, "releases": _releases}


def act(cfg, verb, args):
    """One owner action; returns a line for the page."""
    tr = Transport(cfg)
    if verb in CHAT_VERBS:
        return chat.Owner(cfg, tr).verb(verb, args) or "Missing argument."
    if verb in ACTIONS:
        return ACTIONS[verb](cfg, tr, args[0] if args else "")
    return "Unknown action."


# ---------------------------------------------------------------- requests
def _challenge(now):
    while len(CHALLENGES) >= MAX_CHALLENGES:
        CHALLENGES.pop(next(iter(CHALLENGES)), None)
    c = secrets.token_hex(16)
    CHALLENGES[c] = now + CHALLENGE_TTL
    return {"challenge": c, "kind": KIND}


def _json_body(env):
    """The request's JSON object ({} when there is none), or None if it is not one."""
    try:
        n = int(env.get("CONTENT_LENGTH") or 0)
        body = json.loads(env["wsgi.input"].read(n)) if 0 < n <= MAX_BODY else {}
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _login(cfg, event, host, remote, now):
    FAILS[:] = [t for t in FAILS if t > now - 60]
    if len(FAILS) >= MAX_FAILS:
        return 429, {"error": "too many failed logins: wait a minute"}, []
    why = signature_error(cfg, event, host, "/api/login", now)
    if why:
        FAILS.append(now)
        log(f"dashboard: login refused from {remote}: {why}")
        return 401, {"error": why}, []
    sid = secrets.token_urlsafe(32)
    SESSIONS[sid] = now + SESSION_TTL
    log(f"dashboard: login from {remote}")
    notify.owner(cfg, f"🖥️ Dashboard login from {remote}. Not you? Send `contain`, then check the node.")
    return 200, {"ok": True}, [("Set-Cookie", COOKIE.format(sid, SESSION_TTL))]


def _session(env):
    """The caller's session id if it is a live one, else None."""
    try:
        c = http.cookies.SimpleCookie(env.get("HTTP_COOKIE", "")).get("bg")
    except http.cookies.CookieError:
        return None
    return c.value if c and c.value in SESSIONS else None


def handle(cfg, env):
    """(status code, JSON-able body or the page, extra headers) for one request."""
    now = time.time()
    host, remote = env.get("HTTP_HOST", ""), env.get("REMOTE_ADDR", "")
    route = (env.get("REQUEST_METHOD", ""), env.get("PATH_INFO", ""))
    if not net_ok(cfg, remote) or not host_ok(cfg, host):
        return 403, {"error": "forbidden"}, []
    for d in (SESSIONS, CHALLENGES):
        for k in [k for k, exp in list(d.items()) if exp < now]:
            d.pop(k, None)
    if route == ("GET", "/"):
        return 200, PAGE, []
    if route == ("GET", "/api/challenge"):
        return 200, _challenge(now), []
    body = {}
    if route[0] == "POST":
        # A page of another site cannot post here: no cookie crosses (SameSite) and the Origin differs.
        if urllib.parse.urlsplit(env.get("HTTP_ORIGIN", "")).netloc != host:
            return 403, {"error": "forbidden"}, []
        body = _json_body(env)
        if body is None:
            return 400, {"error": "bad request"}, []
    if route == ("POST", "/api/login"):
        return _login(cfg, body.get("event"), host, remote, now)
    sid = _session(env)
    if not sid:
        return 401, {"error": "sign in"}, []
    if route == ("GET", "/api/state"):
        return 200, state(cfg), []
    if route == ("POST", "/api/logout"):
        SESSIONS.pop(sid, None)
        return 200, {"ok": True}, [("Set-Cookie", COOKIE.format("", 0))]
    if route == ("POST", "/api/rearm"):
        # Re-arming undoes containment: a session cookie (12 h) is not enough, it takes a signature now.
        why = signature_error(cfg, body.get("event"), host, "/api/rearm", now)
        if why:
            log(f"dashboard: rearm refused from {remote}: {why}")
            return 401, {"error": why}, []
        started = tripwire.rearm(cfg)
        log(f"dashboard: rearm from {remote}")
        notify.owner(cfg, "🖥️ Re-armed from the dashboard.")
        return 200, {"message": "Re-armed. Payments so far are acknowledged. "
                                f"Started: {', '.join(started) or 'none'}."}, []
    if route == ("POST", "/api/act"):
        verb, args = body.get("verb"), body.get("args", [])
        if not isinstance(verb, str) or not isinstance(args, list) or not all(isinstance(x, str) for x in args):
            return 400, {"error": "bad request"}, []
        args = [x[:200] for x in args[:3]]
        log(f"dashboard: {verb[:20]!r} {args!r} from {remote}")
        return 200, {"message": act(cfg, verb, args)}, []
    return 404, {"error": "not found"}, []


def app(environ, start_response):

    global _cfg
    try:
        _cfg = _cfg or config.load()
        code, body, headers = handle(_cfg, environ)
    except Exception as e:  # noqa: BLE001
        log(f"dashboard error: {type(e).__name__}: {e}")
        code, body, headers = 500, {"error": "internal error (see the journal)"}, []
    nonce = secrets.token_urlsafe(16)
    if isinstance(body, str):
        out, ctype = body.replace("{{nonce}}", nonce).encode(), "text/html; charset=utf-8"
    else:
        out, ctype = json.dumps(body).encode(), "application/json"
    start_response(f"{code} {http.HTTPStatus(code).phrase}", headers + [
        ("Content-Type", ctype), ("Content-Length", str(len(out))), ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
        ("Content-Security-Policy", f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                                    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")])
    return [out]


def binds(cfg):
    """dashboard.bind, refused unless every address is in network.trusted_nets: the page is plain HTTP
    and runs as root, so `0.0.0.0` or a public address must be a start-up error, not a habit."""
    out = cfg["dashboard"]["bind"]
    for b in out:
        try:
            host = urllib.parse.urlsplit("//" + b).hostname or ""
        except ValueError:
            host = ""
        if not net_ok(cfg, host):
            raise ValueError(f"dashboard.bind {b!r}: not an address in network.trusted_nets")
    if not out:
        raise ValueError("dashboard.bind is empty")
    return out


def serve(cfg):
    """`burrowguard dashboard`: gunicorn on dashboard.bind, as root (the firewall and the latch need it)."""
    if not shutil.which("gunicorn"):
        raise SystemExit("gunicorn not found: sudo apt install gunicorn")
    try:
        args = [x for b in binds(cfg) for x in ("--bind", b)]
    except ValueError as e:
        raise SystemExit(str(e))
    lib = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # One worker: sessions and challenges live in its memory.
    os.execvp("gunicorn", ["gunicorn", "--workers", "1", "--threads", "4", "--timeout", "120",
                           "--pythonpath", lib, *args, "burrowguard.dashboard:app"])
