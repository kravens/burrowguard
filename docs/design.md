# Burrowguard design

Marmots post a sentry. When it sees a predator it whistles, and the whole colony dives for cover.
Burrowguard does that for Bitcoin and Lightning nodes: each node runs a sentry that watches its own
logs and money flows, contains what it can on its own, and whistles to a colony of nodes whose
runners trust each other, over an end-to-end encrypted White Noise (Marmot/MLS) group.

## Goals

1. Protect the funds on one node with deterministic checks that need no AI and no network.
2. Contain without asking when money is at risk, and only then.
3. Share what is safe to share, fast, as small structured records.
4. Let peers learn from each other without letting peers control each other.
5. Only the owner commands their own sentry, and only in the owner's two-person chat with it.

## What trips, what only alerts

A trip contains: it runtime-masks the spend apps, blocks non-loopback traffic to the RPC ports
(LND REST 8080, gRPC 10009, bitcoind 8332; loopback keeps working — nft drops all outside traffic
to those ports, while ufw refuses new connections only), deletes listed macaroon root keys, copies
evidence, and latches. lnd and bitcoind keep running, so no channel is force-closed. A systemd
drop-in (`ConditionPathExists=!TRIPPED`) keeps spend apps down across reboots. In `observe` mode a
trip writes `OBSERVED` instead of `TRIPPED`, so alerts fire once without holding spend apps down.
The daily review reports how many watchtowers hold a session in lnd's wtclient: if the owner stops
lnd as well, only a tower answers a channel breach. The trip alert leaves this out, so no extra lncli
call stands between containment and the alert.

Trips are numbers read from lncli and sqlite, never log text, because an outsider can write any log
line and must not be able to take a node's shop offline:

| Check | Source |
| --- | --- |
| LN net outflow over 1 h / 24 h | `lncli listpayments` minus settled invoices |
| balance drop over 1 h / 24 h, whatever the mechanism (hold invoices, `--push_amt`, closes to a foreign address, sweeps) | `walletbalance` + `channelbalance` local + `pendingchannels` limbo and opening |
| fees paid in 1 h | `listpayments` |
| LNbits owner wallets spending, daily withdraw limit bypassed, an existing wallet's owner or keys changed (the mass-assignment class) | LNbits sqlite, read-only, hashes only |
| tripwire blind while lnd runs (someone flooding it to hide a drain) | three failed runs in a row with `lnd` active |

Alerts (owner chat, never a trip): on-chain spends, macaroon root key changes, LNbits admin
changes, watched files changed (stat-cached SHA-256, ctime included), new listening sockets,
sensitive ports bound to a public address, SSH logins from outside the trusted nets or with a new
key, admin-surface writes from outside, and the log signatures below.

## Log signatures

Read incrementally every minute; a finding fires when events per (rule, IP) in 10 minutes cross a
threshold, then cools down 6 h.

| Rule | Source | Local action |
| --- | --- | --- |
| `ssh-bruteforce` | journald `_COMM=sshd` `_UID=0` (not the sender-set tag), address taken from the end of the line | block 24 h |
| `web-exploit-probe`, `lnd-rest-probe` | nginx access logs | block 24 h |
| `web-exploit-success` (2xx on an exploit path) | nginx | block, owner decides on sharing |
| `api-write-burst`, `admin-write` | nginx | alert only |
| `rpc-auth-fail` | bitcoind `debug.log` | block 24 h |
| `lnd-auth-fail` | `lnd.log` | alert |

When nginx takes the client address from a header (`real_ip`, Cloudflare), nginx findings carry no
IP at all: a forged header must not make honest sentries frame an innocent address. Work and state
are bounded at 20 findings per run and 500 active firewall blocks.

## Chats

| Chat | Members | What goes there |
| --- | --- | --- |
| Owner chat | the owner and their sentry | everything: alerts with details, the daily AI review, chat with the AI, held whistles, colony news about services this node runs |
| Colony | runners and their sentries | whistles (structured, redacted), people talking |

The sentry obeys only the owner's key, only in the pinned owner group, and only while that group
has exactly two members. In a colony it only posts and reads whistles; nothing said there is a
command. With the `wn-agent` backend, only the owner (and `colony.inviters`) may add the sentry to
a group; on `wn` anyone can add the sentry to a group, and a group is only treated as a colony
after the owner sends `join` or lists it in `transport.colony_groups`.

## Trust

People are the owner, the keys in the owner's follow list (kind 3) and the peers the owner added
(`peer <npub>` in the owner chat, or the dashboard). A follow is not a vouch:
people follow anyone, so a follow list alone would let one account make any number of trusted
sentries. Each person vouches for their own sentries in a NIP-51 follow set: kind 30000 with
`d` = `burrowguard`. A sentry's owners are the people who list it.

Events are signature-checked locally (BIP-340, standard library only). A cached newer event is never
replaced by an older one, so a relay serving a stale list cannot undo a revocation. The graph is
refreshed hourly and on the owner's `wot`; it is ignored after a week without a refresh.

## Whistles

A whistle is a chat message (kind 9) so people can read it in White Noise. Its last line carries
the record:

```
🦫 whistle · high · ssh-bruteforce · sshd
412x in 10 min from 45.155.205.7
Action here: blocked
bg1 {"act":"blocked","id":"9f2c41a07be3d511","ip":"45.155.205.7","n":412,"r":"ssh-bruteforce","s":"high","svc":"sshd","t":1797000000,"v":1,"w":600}
```

The human lines are rendered from the record. A receiver reads only the `bg1` line and validates
every field: version, rule id, severity and service from fixed sets, `ip` a global unicast address,
at most 5 indicators of at most 120 printable ASCII characters with a fixed prefix (`path:`, `ua:`,
`port:`, `cve:`, `ver:`, `method:`), bounded counts, time within an hour. Unknown keys reject it.

Outgoing whistles are built from findings, never from free text. An indicator that is not already
clean (secret words, long hex or base64, addresses, extended keys, onions, emails, node pubkeys,
txids, the owner's private terms) is dropped whole, not rewritten. SSH logins never leave the node
(the owner travels); exploit successes and trips wait for the owner's `share <id>`.

## Acting on a peer's whistle

A peer whistle is data and never runs anything. Its only automatic effect is a firewall block of a
public IP, when sentries of `peer_block_quorum` (default 2) distinct owners reported that IP within
6 hours, from at least two different sentries (one node that two people vouch for is one witness),
at medium severity or above, and only in `contain` mode. Owners are looked up in the current trust
graph when the quorum is counted, so a revoked sentry's earlier reports stop counting. A block refuses new inbound connections only; replies to connections this node opens still
pass, so a blocked Lightning peer, relay or Tor guard stays reachable and no channel is lost. Never
blocked: private, loopback, link-local, CGNAT/Tailscale and reserved ranges, `never_block`, and any
address this node has an established connection with. Blocks expire (24 h default, 7 days max).

A high or critical whistle about a service this node runs goes to the owner, with the local
version. A peer is read at most 30 whistles an hour; a node sends at most 6 an hour on its own.

Every sentry whistles a daily heartbeat; the daily review names vouched sentries silent for more
than 48 hours (a relay or an attacker may be muting them).

## Releases

Every hour the GitHub releases of `releases.repos` are read without a login. A tag not seen before
goes to the owner chat once, with the version running here and a mark when the notes use security
words. That mark is a hint and its absence proves nothing: security fixes often ship without a
word in the notes, so every release is told. The first run of a repo only records what is there,
and at most three tags per repo are told per run. Tags that are not plain version text are dropped,
the link is built on the node from the repo and the tag, and links inside the notes are masked.
Release notes never reach the AI or the colony.

## Dashboard

`burrowguard dashboard` serves one page with gunicorn, as root (the firewall and the latch need it),
on `dashboard.bind`: loopback by default, plus the Tailscale address the owner adds. It refuses to
start on an address outside `network.trusted_nets` (`0.0.0.0`, a public address, a name). Plain HTTP,
so not a LAN address either, and no reverse proxy in front (the page checks the caller's address),
except `tailscale serve`, which only lets the tailnet through and adds HTTPS (never `funnel`).

A request is served only when all of these hold:

1. it comes from `network.trusted_nets`;
2. its `Host` is an IP address in those nets, `localhost` or a name in `dashboard.hosts`, so a web
   page that rebinds its own name to the node is refused;
3. for anything but the page itself and the login, it holds a session cookie (HttpOnly,
   SameSite=Strict, 12 h, kept in the one worker's memory, so a restart signs everyone out);
4. for a POST, its `Origin` is the page itself.

A session starts with a Nostr signature. The page asks for a one-time challenge (5 min), has the
browser's NIP-07 signer sign a kind 27235 event (as in NIP-98) with the tags `u` = this page's own
login address, `method` = `POST` and the challenge, and posts it. The node checks the owner's key,
the time, the address, the challenge (used up even when the signature turns out bad), and last the
BIP-340 signature. Failed logins are capped at 10 a minute, and every login is told to the owner
chat with the caller's address. A browser without a signer can paste an event signed elsewhere.
Being on the tailnet is the first factor, the owner's key the second.

Re-arming undoes containment, so the session is not enough for it: the page has the key sign a new
challenge for `/api/rearm`, as the chat asks for a one-time code. A signature made for the login is
refused there, and the other way round.

The page runs the owner chat's fixed verbs (`block`, `unblock`, `share`, `contain`, `join`,
`leave`, `wot`, `peer`, `unpeer`) and edits one list the chat does not have:

- **Never blocked** (`allow.json`): an address the owner unblocked for good. It is treated like
  `network.never_block`, so no detector and no colony quorum blocks it again.

**Peers** (`peers.json`, the chat's `peer <npub>` / `unpeer <npub>`) are people the owner trusts
without following them on Nostr. They count as people in the web of trust; their sentries still
count only through their own vouch list.

The page draws the colony as a graph: the owner, the people the owner trusts, and the sentries they
vouch for, with silent and unvouched sentries marked.

It never reaches the AI or a shell. Everything from the node is put on the page as text, and a
content security policy allows only the page's own script.

## AI

The AI is pluggable: Claude Code headless with no tools, any OpenAI-compatible endpoint (local
models on the node or the LAN, or a hosted provider), or any command. It reads redacted data
between random untrusted markers and returns JSON, which is checked against the schema on the node
whichever model wrote it; its words go only to the owner chat. A deterministic
prompt-injection detector overrides a "clean" verdict. Peer whistles are never given to the AI as
instructions. In the owner chat the AI runs an allowlist of read-only commands itself; every argument
of those is checked against a per-command allowlist, because flags such as `ss -K`, `journalctl -D`
or `bitcoin-cli -rpcconnect` would write files, kill connections or send credentials out. Anything else
is a fixed verb the owner sends (`block`, `unblock`, `contain`, `rearm`, `share`), unless the owner
turns on `ai.approved_shell`: then the AI may propose commands that are shown whole (refused if long
or containing a URL) and run only after `yes <code>`. The spend/secret refusal list is a speed bump,
not a boundary; the approval code is the boundary.

## Transport

The sentry's account and its MLS state live in their own home, owned by an unprivileged user. Root
never touches the socket: it re-runs `burrowguard _transport <op>` as that user and hands it the
`[transport]` section on stdin (the transport user cannot read `/etc/burrowguard`).

- `wn-agent`: MDK 0.19 agent connector control socket (`marmot.agent-control.v2`).
- `wn`: MDK 0.24+ `wn` CLI and its `wnd` daemon.

## Not yet

From the design review, deliberately left for later: LNbits credits without a matching settled
invoice; BTCPay database checks (admin roles, API keys, payout processors); Tor ephemeral onions via
the control port; an LND RPC middleware that refuses spends while latched.
