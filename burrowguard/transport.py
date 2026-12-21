"""White Noise transport: send to and read from Marmot groups as the sentry's account.

The account (its Nostr key and MLS state) lives in its own home, owned by an unprivileged user. Root
never touches the socket: it re-runs `burrowguard _transport <op>` as that user (JSON on stdin and
stdout), so the signing key and the group keys stay with that user.

Backends:
  wn-agent  MDK 0.19 agent connector, control socket `marmot.agent-control.v2`.
  wn        MDK 0.24+ `wn` CLI talking to its `wnd` daemon.
"""
import json
import os
import socket
import subprocess
import sys
import time
import uuid

from .util import as_user, current_user, log

SELF = os.environ.get("BURROWGUARD_SELF", "/usr/local/sbin/burrowguard")


class Error(RuntimeError):
    pass


def _account_files(t):
    """Account and owner chat ids from the transport config, falling back to nodewatch-style files."""
    acct, owner_group = t["account"], t["owner_group"]
    for name in ("bootstrap.json", "notify.json"):
        try:
            with open(os.path.join(t["home"], name)) as f:
                d = json.load(f)
        except (OSError, ValueError):
            continue
        acct = acct or d.get("account_id_hex", "")
        owner_group = owner_group or d.get("group_id_hex", "") if name == "notify.json" else owner_group
    return acct.lower(), owner_group.lower()


class Transport:
    def __init__(self, cfg):
        self.t = cfg["transport"]
        self.user = self.t["user"]

    # ------------------------------------------------------------ root side
    def _as_user(self):
        return self.user and self.user != current_user()

    def call(self, op, timeout=45, **kw):
        """Run op as the transport user. The timeout keeps the tripwire inside its systemd limit."""
        if not self._as_user():
            return getattr(self, "do_" + op)(**kw)
        # The [transport] section goes over stdin: the transport user cannot read /etc/burrowguard.
        p = subprocess.run(as_user(self.user, [SELF, "_transport", op]), input=json.dumps({"t": self.t, "kw": kw}),
                           capture_output=True, text=True, timeout=timeout)
        if p.returncode:
            raise Error(f"{op}: {p.stderr.strip()[-300:]}")
        return json.loads(p.stdout)

    def ids(self):
        """Account, owner chat and colony groups (config plus those joined from the owner chat)."""
        r = self.call("ids")
        from .util import load
        r["colony_groups"] = sorted(set(r["colony_groups"]) | {g for g in load("colonies.json", [])
                                                               if g != r["owner_group"]})
        return r

    def direct(self, group):
        try:
            return bool(self.call("direct", group=group))
        except Exception as e:  # noqa: BLE001 - unknown means no
            log(f"group check failed: {e}")
            return False

    def send(self, group, text, key=None):
        try:
            return bool(self.call("send", group=group, text=text, key=key))
        except Exception as e:  # noqa: BLE001 - callers fall back to the outbox
            log(f"send failed: {e}")
            return False

    def events(self):
        """Yield inbound messages from every group of the account, forever (reconnects)."""
        if not self._as_user():
            yield from self.do_events()
            return
        p = subprocess.Popen(as_user(self.user, [SELF, "_transport", "events"]), stdout=subprocess.PIPE,
                             stdin=subprocess.PIPE, text=True)
        p.stdin.write(json.dumps({"t": self.t, "kw": {}}))
        p.stdin.close()
        for line in p.stdout:
            try:
                yield json.loads(line)
            except ValueError:
                continue
        raise Error("event stream ended")

    # ------------------------------------------------------------ user side (runs as the transport user)
    def do_ids(self):
        acct, owner_group = _account_files(self.t)
        if not acct and self.t["backend"] == "wn":
            acct = _whoami(self._wn("whoami"))
        return {"account": acct, "owner_group": owner_group,
                "colony_groups": [g.lower() for g in self.t["colony_groups"]]}

    def do_send(self, group, text, key=None):
        acct = self.do_ids()["account"]
        if self.t["backend"] == "wn-agent":
            r = self._req({"type": "send_final", "account_id_hex": acct, "group_id_hex": group, "text": text,
                           "reply_to_message_id_hex": None, "idempotency_key": key})
            if r.get("type") != "final_sent":
                raise Error(f"{r.get('code')} {r.get('message')}")
            return True
        self._wn("--account", acct, "messages", "send", "--group", group, "--", text)
        return True

    def do_events(self):
        acct = self.do_ids()["account"]
        while True:
            try:
                if self.t["backend"] == "wn-agent":
                    yield from self._agent_events(acct)
                else:
                    yield from self._wn_events(acct)
            except OSError as e:
                print(f"subscribe: {e}", file=sys.stderr, flush=True)
            time.sleep(5)

    def do_allowlist(self, want):
        """Make the invite allowlist exactly `want` (hex keys). wn-agent only."""
        acct = self.do_ids()["account"]
        if self.t["backend"] != "wn-agent":
            return {"added": 0, "removed": 0, "skipped": "backend has no invite allowlist"}
        have = self._req({"type": "allowlist_list", "account_id_hex": acct})
        cur = {w.lower() for w in _hexes(have)} - {acct}  # the reply also names our own account
        want = {w.lower() for w in want}
        added, removed = sorted(want - cur), sorted(cur - want)
        for w in added:
            self._req({"type": "allowlist_add", "account_id_hex": acct, "welcomer_account_id_hex": w})
        for w in removed:
            self._req({"type": "allowlist_remove", "account_id_hex": acct, "welcomer_account_id_hex": w})
        after = self._req({"type": "allowlist_list", "account_id_hex": acct})
        cur = {w.lower() for w in _hexes(after)} - {acct}
        if cur != want:
            raise Error("invite allowlist not applied")
        return {"added": len(added), "removed": len(removed)}

    def do_direct(self, group):
        """True if the group has exactly two members (the sentry and one person)."""
        acct = self.do_ids()["account"]
        if self.t["backend"] == "wn-agent":
            r = self._req({"type": "group_info", "account_id_hex": acct, "group_id_hex": group})
            return r.get("type") == "group_info" and r.get("member_count") == 2 and bool(r.get("is_direct"))
        r = self._wn("--account", acct, "groups", "members", group)
        members = r.get("members", r) if isinstance(r, dict) else r
        return isinstance(members, list) and len(members) == 2

    def do_group_create(self, name, members, description=""):
        acct = self.do_ids()["account"]
        if self.t["backend"] == "wn-agent":
            r = self._req({"type": "group_create", "account_id_hex": acct, "name": name, "members": members,
                           "description": description or None, "relays": None})
            if r.get("type") != "group_created":
                raise Error(f"{r.get('code')} {r.get('message')}")
            return r["group_id_hex"]
        r = self._wn("--account", acct, "groups", "create", name, *members, "--description", description)
        return r.get("group_id") or r.get("group_id_hex")

    def do_owner_chat(self, owner):
        """Create the two-person owner chat and record its id in <home>/notify.json, where do_ids reads
        it: the owner does not have to copy it into the config."""
        g = self.do_group_create("burrowguard", [owner], "sentry ↔ owner")
        path = os.path.join(self.t["home"], "notify.json")
        try:
            with open(path) as f:
                d = json.load(f)
        except (OSError, ValueError):
            d = {}
        with open(os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({**d, "group_id_hex": g}, f)
        os.replace(path + ".tmp", path)
        return g

    # wn-agent control socket
    def _req(self, req, timeout=40):
        req = {"marmot_agent_control": "marmot.agent-control.v2", "id": uuid.uuid4().hex, **req}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(self.t["socket"])
            s.sendall(json.dumps(req).encode() + b"\n")
            return json.loads(s.makefile("rb").readline(1 << 20))

    def _agent_events(self, acct):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.t["socket"])
            s.sendall(json.dumps({"marmot_agent_control": "marmot.agent-control.v2", "id": "events",
                                  "type": "subscribe_inbound", "account_id_hex": acct,
                                  "group_id_hex": None}).encode() + b"\n")
            for line in s.makefile("rb"):
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev.get("type") != "inbound_message":
                    continue
                m = ev.get("message") or {}
                snd = m.get("sender") or {}
                yield {"group": str(ev.get("group_id_hex", "")).lower(), "id": m.get("message_id_hex"),
                       "sender": str(snd.get("account_id_hex", "")).lower(), "self": bool(snd.get("is_self")),
                       "text": m.get("text") or "", "at": m.get("recorded_at")}

    # wn CLI
    def _wn(self, *args, timeout=40):
        cmd = [self.t["binary"], "--json", "--home", self.t["home"], "--socket", self.t["socket"],
               "--secret-store", "file", *args]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        if p.returncode:
            raise Error(f"wn {args[2:4] if len(args) > 3 else args[:1]}: {(p.stderr or p.stdout).strip()[-300:]}")
        out = json.loads(p.stdout or "{}")
        return out.get("result", out) if isinstance(out, dict) else out

    def _wn_events(self, acct):
        """`wn messages subscribe` without a group watches every group of the account."""
        cmd = [self.t["binary"], "--json", "--home", self.t["home"], "--socket", self.t["socket"], "--secret-store", "file",
               "--account", acct, "messages", "subscribe", "--kind", "9", "--limit", "0"]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True) as p:
            for line in p.stdout:
                ev = _wn_message(line, acct)
                if ev:
                    yield ev
        raise OSError("wn subscription ended")


def _whoami(r):
    """The account id from `wn whoami`: one account, or nothing when there are several to choose from."""
    accts = r.get("accounts") if isinstance(r, dict) and "accounts" in r else [r]
    return accts[0].get("account_id", "") if len(accts) == 1 and isinstance(accts[0], dict) else ""


def _hexes(obj):
    """Every 64-char hex string in a JSON reply (the allowlist reply shape varies by version)."""
    out = []
    if isinstance(obj, dict):
        for v in obj.values():
            out += _hexes(v)
    elif isinstance(obj, list):
        for v in obj:
            out += _hexes(v)
    elif isinstance(obj, str) and len(obj) == 64 and all(c in "0123456789abcdefABCDEF" for c in obj):
        out.append(obj)
    return out


def _wn_message(line, acct):
    """A received chat message from a `wn --json messages subscribe` line, or None."""
    try:
        ev = json.loads(line)
    except ValueError:
        return None
    res = ev.get("result") if isinstance(ev, dict) else None
    m = res.get("message") if isinstance(res, dict) and res.get("type") == "message" else None
    if not isinstance(m, dict) or m.get("kind") != 9 or res.get("trigger") == "InitialMessage":
        return None
    sender = str(m.get("from") or "").lower()
    return {"group": str(m.get("group_id") or "").lower(), "id": m.get("message_id"), "sender": sender,
            "self": m.get("direction") == "sent" or sender == acct, "text": m.get("plaintext") or "",
            "at": m.get("recorded_at")}


def main(op):
    """`burrowguard _transport <op>`: the user side of Transport.call (JSON in, JSON out)."""
    if op not in ("ids", "send", "direct", "allowlist", "group_create", "owner_chat", "events"):
        sys.exit(f"unknown transport op {op}")
    req = json.loads(sys.stdin.read() or "{}")
    tr = Transport({"transport": req["t"]})
    tr.user = ""  # we are the transport user now
    if op == "events":
        for ev in tr.do_events():
            print(json.dumps(ev), flush=True)
        return
    print(json.dumps(getattr(tr, "do_" + op)(**req.get("kw", {}))))
