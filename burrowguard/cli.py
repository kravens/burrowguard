"""burrowguard: a sentry for Bitcoin and Lightning nodes that whistles to its colony over White Noise.

Every command runs as root and reads /etc/burrowguard/config.toml (or BURROWGUARD_CONFIG).

  burrowguard tripwire        every minute: money checks, integrity, log signatures, colony out
  burrowguard chat            long-running: owner chat and colony listener
  burrowguard review          daily: AI log review, versions, colony heartbeat
  burrowguard wot             hourly: refresh the web of trust, set the invite allowlist
  burrowguard releases        hourly: tell the owner about new releases of the node's software
  burrowguard dashboard       long-running: the owner's web page (gunicorn), Nostr login
  burrowguard rearm           clear a trip (acks payments so far, starts spend apps, reopens ports)
  burrowguard status          print the owner-chat status
  burrowguard digest          print the redacted digest the review would send
  burrowguard notify TEXT     send TEXT to the owner chat
  burrowguard owner-chat      one-time: create the owner chat with node.owner_npub
  burrowguard whistle-test    send a test whistle (rule `test`) to the colony groups
"""
import json
import os
import sys

from . import config


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    cmd = argv[0] if argv else ""
    if cmd == "_transport":  # runs as the transport user
        from . import transport
        return transport.main(argv[1])
    if cmd in ("", "help", "--help"):
        print(__doc__)
        return 0
    if os.getuid() != 0:
        sys.exit("run as root")
    cfg = config.load()
    if cmd == "notify":
        from . import notify
        return 0 if notify.owner(cfg, " ".join(argv[1:]) or sys.stdin.read()) else 1
    if cmd == "owner-chat":
        from .nostr import npub_hex
        from .transport import Transport
        tr = Transport(cfg)
        ids = tr.ids()
        if ids["owner_group"]:
            sys.exit(f"owner chat already set ({ids['owner_group'][:12]}…); refusing to create a second one")
        g = tr.call("group_create", name="burrowguard", members=[npub_hex(cfg["node"]["owner_npub"])],
                    description="sentry ↔ owner", timeout=180)
        print(f"owner chat created: {g}\nput it in /etc/burrowguard/config.toml as transport.owner_group, "
              "then accept the invite in White Noise")
        return 0
    if cmd == "tripwire":
        from . import tripwire
        tripwire.run_once(cfg)
    elif cmd == "chat":
        from . import chat
        chat.main(cfg)
    elif cmd == "review":
        from . import review
        review.review(cfg)
    elif cmd == "digest":
        from . import review
        print(review.digest(cfg))
    elif cmd == "wot":
        from . import wot
        from .transport import Transport
        w = wot.refresh(cfg)
        from .nostr import npub_hex
        allow = [w["owner"]] + [npub_hex(n) for n in cfg["colony"]["inviters"]]
        print(json.dumps(Transport(cfg).call("allowlist", want=allow)))
    elif cmd == "releases":
        from . import releases
        print("\n\n".join(releases.check(cfg)) or "no new releases")
    elif cmd == "dashboard":
        from . import dashboard
        dashboard.serve(cfg)
    elif cmd == "rearm":
        from . import tripwire
        print("started:", ", ".join(tripwire.rearm(cfg)) or "none")
    elif cmd == "status":
        from . import chat
        from .transport import Transport
        print(chat.Owner(cfg, Transport(cfg)).status())
    elif cmd == "whistle-test":
        from . import colony
        from .transport import Transport
        print("\n".join(colony.outgoing(cfg, [dict(
            rule="test", severity="info", service="system", ip=None, indicators=[], count=1, window=0,
            share="auto", block=False, detail="test")], Transport(cfg))) or "no colony groups")
    else:
        print(__doc__)
        return 2
    return 0
