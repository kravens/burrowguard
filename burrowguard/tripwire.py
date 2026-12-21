"""The tripwire: every minute, as root. Deterministic; no AI, no network except White Noise.

Money checks trip (contain): Lightning net outflow, balance drop, fees, LNbits ledger and wallet
ownership, a tripwire that went blind while lnd runs. Log signatures never trip: an outsider can
write any log line, so they only alert, block an IP locally and whistle.
"""
import datetime as dt
import hashlib
import json
import os
import re
import sqlite3
import stat
import subprocess
import time

from . import colony, detect, firewall, notify
from .redact import redact
from .transport import Transport
from .util import STATE, load, locked, log, open_regular, run, save, tail_lines

LATCH = os.path.join(STATE, "TRIPPED")
OBSERVED = os.path.join(STATE, "OBSERVED")
HASH_MAX = 64 << 20
SQLITE_TIMEOUT = 20
MAX_LIST = 100_000


def lncli(cfg, *args, timeout=40):
    return json.loads(run(["lncli", *args], user=cfg["lnd"]["user"], timeout=timeout))


def towers(cfg):
    """Watchtowers with a session for some policy, or None when lnd's wtclient cannot be read (off,
    or lnd down). Active alone is not enough: a tower that never answered stays a candidate."""
    try:
        ts = lncli(cfg, "wtclient", "towers", timeout=10).get("towers", [])
    except Exception:  # noqa: BLE001
        return None
    return sum(1 for t in ts if any(s.get("active_session_candidate") and int(s.get("num_sessions", 0)) > 0
                                    for s in t.get("session_info", [])))


def tower_line(cfg):
    """One line on whether a breach is answered while lnd is down."""
    n = towers(cfg)
    if n is None:
        return "Watchtowers: unknown (lnd unreadable or wtclient off)."
    if n:
        return f"Watchtowers: {n} with sessions, so a tower can answer a breach while lnd is down."
    return ("Watchtowers: none with sessions. While lnd is down nothing answers a breach: set "
            "wtclient.active=true in lnd.conf, restart lnd, then `lncli wtclient add <pubkey>@<host>:9911`.")


def latch_state():
    """('tripped' | 'observed' | 'armed', the marker's text). Both markers hold until `rearm`."""
    for state, path in (("tripped", LATCH), ("observed", OBSERVED)):
        try:
            with open(path) as f:
                return state, f.read(400).strip()
        except OSError:
            pass
    return "armed", ""


def payments(cfg, now):
    """Payments created in the last 48 h (lncli lists the newest first). A full list is a cut list:
    raise, so a flood of failed payments counts as a blind tripwire instead of hiding older ones."""
    pays = lncli(cfg, "listpayments", "--include_incomplete=true", "--creation_date_start",
                 str(now - 48 * 3600), "--max_payments", str(MAX_LIST))["payments"]
    if len(pays) >= MAX_LIST:
        raise RuntimeError(f"payment list cut at {MAX_LIST:,} in 48 h; after checking: "
                           "lncli deletepayments --failed_payments_only")
    return pays


# ---------------------------------------------------------------- money
def net_outflow(cfg, now):
    """Sats that left via LN in the last 1h and 24h minus settled invoices, and fees paid in 1h."""
    start = str(now - 48 * 3600)
    pays = payments(cfg, now)
    invs = lncli(cfg, "listinvoices", "--creation_date_start", start, "--max_invoices", "100000")["invoices"]
    acked = set(load("acked.json", []))  # payment hashes the owner confirmed via `burrowguard rearm`
    pays = [p for p in pays if p.get("payment_hash") not in acked and p["status"] in ("SUCCEEDED", "IN_FLIGHT")]
    # A payment counts when it settles, not when it was created: a hold invoice can settle a day later.
    # In-flight HTLCs are locked funds and count now; a failure drops them again.
    when = lambda p: now if p["status"] == "IN_FLIGHT" else max(
        [int(p["creation_date"])] + [int(h.get("resolve_time_ns") or 0) // 10**9 for h in p.get("htlcs", [])])
    out = {1: 0, 24: 0}
    for h in out:
        t0 = now - h * 3600
        out[h] += sum(int(p["value_sat"]) + int(p["fee_sat"]) for p in pays if when(p) >= t0)
        out[h] -= sum(int(i["amt_paid_sat"]) for i in invs
                      if i["state"] == "SETTLED" and int(i["settle_date"]) >= t0)
    out["fees_1h"] = sum(int(p["fee_sat"]) for p in pays if when(p) >= now - 3600)
    return out


def balance_total(cfg):
    """On-chain + channel local + limbo + pending-open local: drops whatever the mechanism."""
    w = lncli(cfg, "walletbalance")
    c = lncli(cfg, "channelbalance")
    p = lncli(cfg, "pendingchannels")
    local = c.get("local_balance", {})
    local = int(local.get("sat", 0)) if isinstance(local, dict) else int(c.get("balance", 0))
    opening = sum(int(x.get("channel", {}).get("local_balance", 0)) for x in p.get("pending_open_channels", []))
    total = int(w.get("total_balance", 0)) + local + int(p.get("total_limbo_balance", 0)) + opening
    # A close in the mempool is in limbo and, once the wallet sees its output, in unconfirmed_balance
    # too. Count it once, or its confirmation reads as a drop of the whole channel.
    closing = {x["closing_txid"]: int(x.get("limbo_balance", 0)) for x in p.get("waiting_close_channels", [])
               if x.get("closing_txid")}
    if closing and int(w.get("unconfirmed_balance", 0)):
        seen = {}
        for u in lncli(cfg, "listunspent", "--unconfirmed_only").get("utxos", []):
            op = u.get("outpoint")
            txid = op.get("txid_str", "") if isinstance(op, dict) else str(op or "").split(":")[0]
            if txid in closing:
                seen[txid] = seen.get(txid, 0) + int(u.get("amount_sat", 0))
        total -= sum(min(v, closing[t]) for t, v in seen.items())
    return total


def balance_drop(st, total, now):
    """Record a sample; return the drop from the highest sample in the last 1h and 24h."""
    samples = [s for s in st.get("balance", []) if s[0] > now - 86400] + [[now, total]]
    st["balance"] = samples[-1500:]
    hi = lambda h: max((b for t, b in samples if t >= now - h * 3600), default=total)
    return {1: hi(1) - total, 24: hi(24) - total}


def _sqlite_release(db_path):
    """Give WAL side files that root created back to the database owner: a root-owned 0600 -shm left
    behind (UMask=0077) stops LNbits from opening its database after a rearm."""
    try:
        d = os.stat(db_path)
    except OSError:
        return
    for suffix in ("-shm", "-wal"):
        try:
            fd = os.open(db_path + suffix, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            continue
        try:
            s = os.fstat(fd)
            if stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == os.geteuid() != d.st_uid:
                os.fchown(fd, d.st_uid, d.st_gid)
                os.fchmod(fd, stat.S_IMODE(d.st_mode) & 0o666)   # never setuid or exec bits
        except OSError:
            pass
        finally:
            os.close(fd)


def lnbits_check(cfg, now, st):
    """LNbits ledger and wallet ownership. Returns (trip reason or None, alerts). Never reads keys out."""
    lb = cfg["lnbits"]
    acked = st.get("lnbits_acked_at", 0)  # set by rearm: payments before it were confirmed by the owner
    since = lambda secs: max(now - secs, acked)
    env = ""
    f = open_regular(lb["env"])
    if f:
        try:
            with f:
                env = f.read(1 << 20).decode(errors="replace")
        except OSError:
            pass
    envv = lambda k: (re.findall(rf'^[ \t]*{k}[ \t]*=[ \t]*["\']?(-?\w*)', env, re.M) or [""])[-1]
    db = sqlite3.connect(f"file:{lb['db']}?mode=ro", uri=True, timeout=20)
    end = time.monotonic() + SQLITE_TIMEOUT
    db.set_progress_handler(lambda: time.monotonic() > end, 10_000)
    try:
        def setting(k, default):
            r = db.execute("SELECT value FROM system_settings WHERE id = ?", (k,)).fetchone()
            try:
                return json.loads(r[0]) if r and r[0] else default
            except ValueError:
                return default
        users = {setting("super_user", "")} | set(setting("lnbits_admin_users", []) or [])
        owners = {setting("lnbits_service_fee_wallet", ""), envv("LNBITS_SERVICE_FEE_WALLET")}
        owners |= {r[0] for r in db.execute(
            f"SELECT id FROM wallets WHERE user IN ({','.join('?' * len(users))})", list(users))}
        owners.discard("")
        ph = ",".join("?" * len(owners))
        owner_1h = -(db.execute(f"SELECT SUM(amount) FROM apipayments WHERE wallet_id IN ({ph}) AND amount < 0 "
                                "AND status = 'success' AND time >= ?", [*owners, since(3600)]).fetchone()[0] or 0) // 1000
        limits = [int(envv("LNBITS_WALLET_LIMIT_DAILY_MAX_WITHDRAW") or 0),
                  int(setting("lnbits_wallet_limit_daily_max_withdraw", 0) or 0)]
        limit = max(limits) if min(limits) >= 0 else 0
        over = []
        if limit > 0:
            daystart = max(now - now % 86400, acked)
            over = db.execute("SELECT w.name, -SUM(p.amount) / 1000 s FROM apipayments p JOIN wallets w ON w.id = p.wallet_id "
                              "WHERE p.amount < 0 AND p.status = 'success' AND p.time >= ? GROUP BY p.wallet_id "
                              "HAVING s > ? ORDER BY s DESC LIMIT 5", (daystart, limit * 1.01)).fetchall()
        # Mass assignment class: an existing wallet's owner or keys change. Hashes only, never keys.
        wallets = {r[0]: hashlib.sha256(f"{r[1]}|{r[2]}|{r[3]}".encode()).hexdigest()[:16]
                   for r in db.execute('SELECT id, "user", adminkey, inkey FROM wallets')}
        admins = hashlib.sha256(json.dumps(sorted(users)).encode()).hexdigest()[:16]
    finally:
        db.close()
        _sqlite_release(lb["db"])
    st["lnbits_owner_1h"] = owner_1h
    old, old_admins = st.get("lnbits_wallets"), st.get("lnbits_admins")
    st["lnbits_wallets"], st["lnbits_admins"] = wallets, admins
    if old:
        moved = [w for w in wallets if w in old and old[w] != wallets[w]]
        if moved:
            return f"LNbits: owner or keys of {len(moved)} existing wallet(s) changed", []
    if owner_1h > lb["owner_trip_1h"]:
        return f"LNbits owner wallets (fee/admin) sent {owner_1h:,} sats in 1h (limit {lb['owner_trip_1h']:,})", []
    if over:
        return ("LNbits daily withdraw limit bypassed: " + ", ".join(
            f"wallet '{redact(str(n))[:30]}' {v:,} sats today (limit {limit:,})" for n, v in over)), []
    alerts = []
    if old_admins and old_admins != admins:
        alerts.append("LNbits super user / admin users changed. Was this you?")
    if owner_1h >= lb["owner_alert_1h"] and now - st.get("lnbits_owner_alerted", 0) > 3600:
        st["lnbits_owner_alerted"] = now
        alerts.append(f"LNbits owner wallets (fee/admin) sent {owner_1h:,} sats in 1h. Was this you? "
                      f"Trips at {lb['owner_trip_1h']:,}.")
    return None, alerts


# ---------------------------------------------------------------- containment
def unit_active(u):
    return subprocess.run(["systemctl", "is-active", "--quiet", u]).returncode == 0


def evidence(cfg, reason, d):
    os.makedirs(d, mode=0o700, exist_ok=True)
    with open(os.path.join(d, "reason.txt"), "w") as f:
        f.write(reason + "\n")
    try:
        with open(os.path.join(d, "payments.json"), "w") as f:
            json.dump(payments(cfg, int(time.time())), f)
    except Exception as e:  # noqa: BLE001
        log(f"evidence: payments {e}")
    if cfg["lnbits"]["enabled"]:
        try:
            src = sqlite3.connect(f"file:{cfg['lnbits']['db']}?mode=ro", uri=True, timeout=20)
            dst = sqlite3.connect(os.path.join(d, "lnbits.sqlite3"))
            src.backup(dst)
            src.close(), dst.close()
        except sqlite3.Error as e:
            log(f"evidence: lnbits {e}")
        _sqlite_release(cfg["lnbits"]["db"])
    nd = cfg["detect"]["nginx_dir"]
    for n in (os.listdir(nd) if os.path.isdir(nd) else []):
        if n.endswith(".log"):
            lines = tail_lines(os.path.join(nd, n), 5000, max_bytes=16 << 20)
            with open(os.path.join(d, f"nginx-{n}"), "w") as f:
                f.write("".join(l + "\n" for l in lines))


def contain(cfg):
    """Stop and mask the spend units, close the RPC ports. Safe to repeat: the latched run calls it every
    minute, because runtime masks and nft tables are gone after a reboot. Returns (stopped, closed)."""
    stopped = [u for u in cfg["contain"]["spend_units"] if unit_active(u)]
    for u in cfg["contain"]["spend_units"]:
        # Inactive units too: one still starting, or started by a timer, must not come up.
        subprocess.run(["systemctl", "mask", "--runtime", "--now", u], capture_output=True)
    return stopped, firewall.ports(cfg, close=True)[1]


def trip(cfg, reason, tr=None):
    """Contain: stop spend apps, close the remote RPC ports, revoke listed macaroons. Latches.
    False if already tripped or observed."""
    if latch_state()[0] != "armed":
        return False
    observe = cfg["contain"]["mode"] != "contain"
    mark = OBSERVED if observe else LATCH
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(mark, "w") as f:
        f.write(f"{dt.datetime.now():%F %T} {reason}\n")
        f.flush()
        os.fsync(f.fileno())
    stopped, revoked, closed = [], [], []
    if not observe:
        stopped, closed = contain(cfg)
        for mid in cfg["contain"]["macaroon_ids"]:
            try:
                lncli(cfg, "deletemacaroonid", str(int(mid)), timeout=10)
                revoked.append(str(mid))
            except Exception as e:  # noqa: BLE001
                log(f"deletemacaroonid {mid}: {e}")
    ev = os.path.join(STATE, "evidence", time.strftime("%Y%m%dT%H%M%S"))
    log(f"TRIPPED: {reason}; stopped {stopped}, revoked {revoked}, closed {closed}")
    svc = "lnbits" if reason.startswith("LNbits") else "lnd"
    shared = colony.outgoing(cfg, [dict(
        rule="node-contained", severity="critical", service=svc, ip=None,
        indicators=colony.version_indicators(svc), count=1, window=0, share="ask", block=False,
        action="observed" if observe else "contained", detail=f"tripwire: {reason}")], tr=tr)
    notify.owner(cfg, (
        f"🚨 BURROWGUARD TRIPWIRE FIRED\n{reason}\n\n"
        + ("Observe mode: nothing was stopped.\n" if observe else
           f"Stopped: {', '.join(stopped) or 'none'}\n"
           f"Closed ports to the outside: {', '.join(map(str, closed)) or 'none'}\n"
           + (f"Revoked macaroon ids: {', '.join(revoked)}\n" if revoked else ""))
        + f"lnd and bitcoind keep running. Evidence: {ev}\n"
        "Investigate before re-arming: `rearm` here, or sudo burrowguard rearm.\n"
        "Stopping lnd as well blocks every spend, but long lnd downtime makes peers force-close channels "
        "and misses breaches: keep it short." + "".join("\n" + x for x in shared)),
        key="trip-" + str(int(time.time())), tr=tr)
    try:
        evidence(cfg, reason, ev)
    except Exception as e:  # noqa: BLE001 - the owner already heard about the trip
        log(f"evidence failed: {e}")
    return True


def rearm(cfg):
    """Owner confirmed: ack every payment so far, clear the latch, start the spend apps, reopen ports."""
    with locked("state.json", {}) as st:  # waits for a running tripwire, which would save its old state
        if cfg["lnd"]["enabled"]:
            try:
                pays = payments(cfg, int(time.time()))
                save("acked.json", [p["payment_hash"] for p in pays if p["status"] in ("SUCCEEDED", "IN_FLIGHT")])
            except Exception as e:  # noqa: BLE001 - lnd down must not keep the node contained
                log(f"rearm: payments not acked ({e}); LN outflow may trip again")
        st.pop("balance", None)
        st["lnbits_acked_at"] = int(time.time())  # LNbits payments so far are acked too
    for path in (LATCH, OBSERVED):
        if os.path.exists(path):
            os.remove(path)
    started = []
    for u in cfg["contain"]["spend_units"]:
        subprocess.run(["systemctl", "unmask", "--runtime", u], capture_output=True)
        if subprocess.run(["systemctl", "is-enabled", "--quiet", u]).returncode == 0:
            subprocess.run(["systemctl", "start", "--no-block", u], capture_output=True)
            started.append(u)
    firewall.ports(cfg, close=False)
    return started


# ---------------------------------------------------------------- integrity
def file_hashes(cfg, cache):
    """sha256 of watched files. Re-hashes only when size, mtime, ctime or inode change (ctime cannot
    be set back without root changing the clock), so big binaries in /usr/local/bin stay cheap."""
    ig = cfg["integrity"]
    paths = list(ig["files"])
    for d in ig["dirs"]:  # recursive: catches unit drop-ins (*.service.d) and enable symlinks (*.wants)
        for root, dirs, files in os.walk(d):
            paths += [os.path.join(root, n) for n in files + [x for x in dirs if os.path.islink(os.path.join(root, x))]]
    if ig["home_authorized_keys"] and os.path.isdir("/home"):
        paths += [f"/home/{u}/.ssh/authorized_keys" for u in sorted(os.listdir("/home"))]
    out, new_cache = {}, {}
    for p in paths:
        try:
            if os.path.islink(p):
                out[p] = "link:" + os.readlink(p)
                continue
            f = open_regular(p)
            if not f:
                continue
            with f:
                s = os.fstat(f.fileno())
                sig = f"{s.st_size}:{s.st_mtime_ns}:{s.st_ctime_ns}:{s.st_ino}"
                if cache.get(p, [None])[0] == sig:
                    out[p] = cache[p][1]
                elif s.st_size > HASH_MAX:
                    out[p] = "unhashed:" + sig          # any change still alerts: ctime cannot be set back
                else:
                    h, left = hashlib.sha256(), s.st_size   # never past the size we saw: the file may be growing
                    while left > 0 and (chunk := f.read(min(left, 1 << 20))):
                        h.update(chunk)
                        left -= len(chunk)
                    out[p] = h.hexdigest()
                new_cache[p] = [sig, out[p]]
        except OSError:
            pass
    cache.clear()
    cache.update(new_cache)
    return out


def listeners():
    out = set()
    for line in run(["ss", "-Hltnp"], check=False).splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proc = re.search(r'\(\("([^"]+)"', line)
        out.add(f"{parts[3]} {proc.group(1) if proc else '?'}")
    return sorted(out)


def exposed(cfg, socks):
    """Sensitive ports bound to every interface or to a public address. Only the bind address is read,
    not the firewall: a firewall may still keep the outside away."""
    bad = []
    for s in socks:
        addr, _, proc = s.partition(" ")
        host, _, port = addr.rpartition(":")
        host = host.strip("[]").split("%")[0]
        if port.isdigit() and int(port) in cfg["detect"]["exposed_ports"]:
            if host in ("*", "0.0.0.0", "::") or not detect._trusted(cfg, host):
                bad.append(f"{port} ({proc}) on {host}")
    return bad


# ---------------------------------------------------------------- the run
def run_once(cfg):
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with locked("state.json", {}) as st:  # rearm takes this lock too
        _run_once(cfg, st)


def _run_once(cfg, st):
    now = int(time.time())
    tr = Transport(cfg)
    firewall.restore(cfg)
    if os.path.exists(LATCH) and cfg["contain"]["mode"] == "contain":
        stopped, _ = contain(cfg)
        if stopped:
            log(f"latched: re-stopped {', '.join(stopped)}")
    alerts = []

    if cfg["lnd"]["enabled"]:
        ln = cfg["lnd"]
        try:
            out = net_outflow(cfg, now)
            drop = balance_drop(st, balance_total(cfg), now)
            st["last_net"], st["last_drop"] = out, drop
            reason = None
            if out[1] > ln["trip_net_1h"]:
                reason = f"LN net outflow {out[1]:,} sats in 1h (limit {ln['trip_net_1h']:,})"
            elif out[24] > ln["trip_net_24h"]:
                reason = f"LN net outflow {out[24]:,} sats in 24h (limit {ln['trip_net_24h']:,})"
            elif drop[1] > ln["trip_drop_1h"]:
                reason = f"Node balance dropped {drop[1]:,} sats in 1h (limit {ln['trip_drop_1h']:,})"
            elif drop[24] > ln["trip_drop_24h"]:
                reason = f"Node balance dropped {drop[24]:,} sats in 24h (limit {ln['trip_drop_24h']:,})"
            elif out["fees_1h"] > ln["trip_fees_1h"]:
                reason = f"LN fees paid {out['fees_1h']:,} sats in 1h (limit {ln['trip_fees_1h']:,})"
            if reason:
                trip(cfg, reason, tr)

            txs = lncli(cfg, "listchaintxns", "--start_height",
                        str(max(0, int(lncli(cfg, "getinfo")["block_height"]) - 6)), "--end_height", "-1")
            seen = list(st.get("chain_seen", []))  # oldest first
            for t in txs.get("transactions", []):
                amt = int(t["amount"])
                if t["tx_hash"] in seen or amt >= 0:
                    continue
                seen.append(t["tx_hash"])
                if -amt >= ln["onchain_alert_sats"]:
                    alerts.append(f"On-chain spend {-amt:,} sats, label '{redact(t.get('label', ''))[:40]}', "
                                  f"tx {t['tx_hash'][:16]}. Was this you? (channel opens included)")
            st["chain_seen"] = seen[-500:]

            ids = sorted(lncli(cfg, "listmacaroonids").get("root_key_ids", []))
            if "macaroon_ids" in st and ids != st["macaroon_ids"]:
                alerts.append(f"LND macaroon root key ids changed: {st['macaroon_ids']} -> {ids}. A macaroon "
                              "with a new root key was baked or one was revoked (root key 0 bakes do not show).")
            st["macaroon_ids"] = ids
            st["lnd_errors"] = st["lnd_blind"] = 0
        except Exception as e:  # noqa: BLE001
            st["lnd_errors"] = st.get("lnd_errors", 0) + 1
            log(f"lnd check failed ({st['lnd_errors']}): {e}")
            # Blind while lnd runs: someone may be flooding it to hide a drain. Contain. Counted only
            # while lnd is active, so a maintenance stop does not use up the count.
            st["lnd_blind"] = st.get("lnd_blind", 0) + 1 if unit_active("lnd") else 0
            if st["lnd_blind"] == ln["blind_trip_runs"]:
                trip(cfg, f"Tripwire blind: lnd runs but cannot be read for {st['lnd_blind']} runs ({e})", tr)
            if st["lnd_errors"] == 15:
                alerts.append(f"Tripwire cannot read LND for 15 min: {e}")

    if cfg["lnbits"]["enabled"]:
        try:
            reason, a = lnbits_check(cfg, now, st)
            if reason:
                trip(cfg, reason, tr)
            alerts += a
            st["lnbits_errors"] = 0
        except Exception as e:  # noqa: BLE001
            st["lnbits_errors"] = st.get("lnbits_errors", 0) + 1
            log(f"lnbits check failed ({st['lnbits_errors']}): {type(e).__name__}")
            if st["lnbits_errors"] == 15:
                alerts.append(f"Tripwire cannot read the LNbits ledger for 15 min ({type(e).__name__}).")

    hashes = file_hashes(cfg, st.setdefault("hash_cache", {}))
    old = st.get("hashes") if st.get("hash_v") == 3 else None
    st["hash_v"] = 3
    if old is not None:
        changed = sorted(p for p in set(old) | set(hashes) if old.get(p) != hashes.get(p))
        if changed:
            alerts.append("Watched files changed: " + ", ".join(changed[:15]))
            st.setdefault("changes", []).append([now, changed[:15]])
    st["hashes"] = hashes

    socks = listeners()
    if "ports" in st:
        new = sorted(set(socks) - set(st["ports"]) - set(st.get("ports_seen", [])))
        if new:
            alerts.append("New listening sockets: " + "; ".join(new[:10]))
            st.setdefault("changes", []).append([now, new[:10]])
        seen = st.get("ports_seen", [])
        st["ports_seen"] = (seen + [x for x in socks if x not in seen])[-300:]  # oldest dropped first
    st["ports"] = socks
    bad = exposed(cfg, socks)
    if bad and bad != st.get("exposed"):
        alerts.append("Sensitive ports not bound to loopback or a private address (only a firewall keeps "
                      "the outside away): " + "; ".join(bad[:8]))
    st["exposed"] = bad

    findings = detect.Detector(cfg, st.setdefault("detect", {}), now).run(st.get("last_run", now - 120))
    for f in findings:
        if f["block"] and f["ip"] and cfg["detect"]["block_local"] and cfg["contain"]["mode"] == "contain":
            ok, why = firewall.block(cfg, f["ip"], cfg["colony"]["block_ttl"], f["rule"], "local")
            f["action"] = "blocked" if ok else "observed"
            f["detail"] += f" — blocked {cfg['colony']['block_ttl'] // 3600}h" if ok else f" — not blocked: {why}"
    if findings:
        alerts += [f"[{f['severity']}] {f['detail']}" for f in findings]
        alerts += colony.outgoing(cfg, findings, tr=tr)
    for ip in firewall.expire(now):
        log(f"block expired: {ip}")

    st["changes"] = [c for c in st.get("changes", []) if c[0] > now - 7 * 86400]
    st["last_run"] = now
    if alerts:
        log("ALERT " + " | ".join(alerts))
        notify.owner(cfg, "⚠️ burrowguard alert\n" + "\n".join(f"- {a}" for a in alerts) +
                     ("" if os.path.exists(LATCH) else "\n\nSpend apps keep running."), tr=tr)
