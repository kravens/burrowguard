# Changelog

What an upgrade changes on your node. Read the entry before `git pull && sudo ./install.sh`.

## 0.2.0 (2026-12-21)

**New units**
- `burrowguard-releases.timer` (hourly, enabled by the installer): release notifications.
- `burrowguard-dashboard.service` (not enabled): the owner's web page. Runs as root, needs gunicorn.
  See docs/setup.md, section 6.

**New network traffic**
- Hourly, one request per repo in `releases.repos` to `api.github.com`, without a login.
  `releases.enabled = false` turns it off.

**New config keys**
- `[releases]`: `enabled`, `repos`, `prereleases`.
- `[dashboard]`: `bind`, `hosts`.

**New in the owner chat**
- Release messages: a new GitHub release of lnd, Bitcoin Core or anything in `releases.repos`,
  with the version you run.
- `peer <npub>` and `unpeer <npub>`: trust a runner you do not follow on Nostr.
- `join` takes a whole group id as well as a prefix from `groups`.
- A message on every dashboard login and re-arm.

**Behaviour that changed**
- `status` names the net-outflow limits and the balance-drop limits on separate lines.
- The exposed-port alert now reads "not bound to loopback or a private address": it reads the bind
  address, not the firewall.
- `burrowguard owner-chat` records the chat id itself (`notify.json` in the sentry's home). No
  config edit; `transport.owner_group` still overrides it.
- With `lnd.enabled = false` the lnd defaults in `releases.repos` and `[versions]` are dropped.
- People added with `peer` count as people in the web of trust, next to your follows.
- Addresses unblocked "for good" on the dashboard are never blocked again, by a detector or by the
  colony.

**Installer**
- Restarts `burrowguard-chat` and `burrowguard-dashboard` if they run, so an upgrade takes effect.
- Shows test output only when a test fails (the tests log made-up trips and alerts).
- Does not enable `burrowguard-wnd` when `/usr/local/bin/wnd` is missing.

## 0.1.0 (2026-12-18)

First public version: tripwire, detectors, colony whistles, web of trust, daily AI review, owner chat.
