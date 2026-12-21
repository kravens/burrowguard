<p align="center"><img src="docs/art/banner.svg" alt="Burrowguard: pixel-art hoary marmot on its mound, head thrown back, screaming the alarm, guarding the Bitcoin Core, LND and RaspiBlitz logos" width="100%"></p>

<details><summary>Plain-text banner</summary>

```text
                                                  %#+#**+=-:-++@
                                                %****#####=-:--=*    AAALND!
                                               #++==++**###:=*##-@          )
                                             @#+-==+*++**##*##++:%      )    )
                                            %**=:====+*#######**-+  )    )  )
                                           @=--::-==+**###*OOO+=.+   )  )
                                          @*-:::-==++**####*-:-..+  )
                                          #.:::-=++++*######*+=:.=@
                                         #..:::-=+=-=+++****#+=:..%
                                         +..:-:-=+:--======+*+=-..=@
                                         +.:::------:-=-=--==+-...+@
                                         +.:::--::::::-::-:--=-:..#@
                                        @-:::::::::-:::::::--:-:..:@
                                        @:::::-::::-:--:::--:--=:..+
                                        @=:----:-:--:---.:==-==+-..*
                                        %==+=-------::-=.:===+*#*..@
                                        #=+++=----:::-==:-==-+%%#=%
                                       @=-+***+===----+*:-+==*#**%
                                      @#--===+****+**###*-***###%
                                      %+==++==+*+*##%%##*++**=--*
                                      *+++=+==+++++**###**+==:.-%
                                 _/|  ****+++++=+=++***+===-=:.@
                                /_ /  *###***+++++=+**++=+--*--@
  .-----.                        //   *#####*++++=++**+=+*=+*=*
 /  |_|  \                     .oOo.  ##%%###****++****=++=+-=%
 |  |_)  |   _    _  _ ___    (oOoOo) #####%##*#**+***+++++:#@
 |  |_)  |  | |  | \| |   \   (OoOoO) #****####*******++=+=+@
 \  | |  /  | |__| .` | |) |   (oOo)  *++****#******#*++*=:+
  '-----'   |____|_|\_|___/     `o'   #*+**+***+++**#**+==:*
,,\|/,,..,,\|/,,,,..,,,,,\|/,,..,,\|/,,..,,,,\|/,,..,,\|/,,,..,,\|/,,

           ___ _   _ ___ ___  _____      _____ _   _  _   ___ ___
          | _ ) | | | _ \ _ \/ _ \ \    / / __| | | |/_\ | _ \   \
          | _ \ |_| |   /   / (_) \ \/\/ / (_ | |_| / _ \|   / |) |
          |___/\___/|_|_\_|_\\___/ \_/\_/ \___|\___/_/ \_\_|_\___/

                         the underground keeps watch
```

</details>

# Burrowguard 🦫

**A sentry for Bitcoin and Lightning nodes that whistles to its colony over White Noise.**

Marmots post a sentry. When it sees a predator it whistles and the whole colony dives for cover.
Burrowguard puts a sentry on your node. It watches the money and the logs every minute and contains
a drain without waiting for you. It talks to you in an end-to-end encrypted
[White Noise](https://whitenoise.chat) chat, and it whistles to a colony of node runners you trust,
so their nodes block the same attacker before it reaches them.

```
            your phone (White Noise)                         friends' phones
                 │  owner chat: details, AI, commands             │
                 ▼                                                ▼
   ┌──────── your node ────────┐   colony group (MLS)   ┌──── their nodes ────┐
   │ tripwire  ── contain      │ ◀──── whistles ──────▶ │ sentries            │
   │ detectors ── block IP     │   structured, redacted │ quorum-gated blocks │
   │ review (any AI, no tools) │                        │                     │
   └───────────────────────────┘                        └─────────────────────┘
```

## What it does

- **Trips on money, not on words.** Net Lightning outflow, a balance drop by any mechanism, fees,
  LNbits owner wallets, LNbits daily limits being bypassed, a wallet's owner or keys changing under
  it (the mass-assignment class), and a tripwire that goes blind while lnd runs. A trip stops the
  spend apps, closes LND REST/gRPC and bitcoind RPC to the outside, revokes listed macaroons, keeps
  evidence and latches across reboots. lnd and bitcoind keep running: no force closes.
- **Catches attacks in the logs.** SSH brute force and logins with new keys, web exploit probes and
  successes, scans for exposed LND REST, bitcoind RPC password guessing, macaroon failures,
  admin-surface writes, changed system files, new listening ports, RPC ports bound to the internet.
- **Whistles to the colony.** Findings go out as small validated records: rule, service, attacker
  IP, short indicators. Never keys, addresses, amounts, txids, hostnames or log lines.
- **Learns from the colony without obeying it.** A peer's whistle can only make your firewall refuse
  new inbound connections from a public IP, and only when sentries of two different people you
  follow agree. Never your peers, never outbound, never a command.
- **Answers only you.** In your two-person chat with it: `status`, `blocks`, `colony`,
  `block <ip>`, `contain`, `rearm`, or plain questions to the AI, which can run read-only checks.
- **Reviews the day.** A redacted 24 h digest goes to the AI of your choice without tools: Claude,
  a hosted provider, or a local model on the node or your LAN (Ollama, LM Studio, llama.cpp, vLLM).
  Its answer is schema-checked on the node, and prompt-injection attempts in your logs are flagged
  deterministically.

- **Tells you about releases.** New GitHub releases of lnd, Bitcoin Core and whatever else you list
  reach your chat within the hour, next to the version you run, marked when the notes speak of
  security.
- **Has a dashboard, for you only.** A page on loopback and your Tailscale address: the colony, the
  blocks and their undo, peers, held whistles, contain and re-arm. You sign in by signing a
  challenge with your Nostr key in the browser.

Trust comes from Nostr: people you follow vouch for their own sentries in a NIP-51 list
(`kind 30000`, `d=burrowguard`), and everything is signature-checked on the node.

## Requirements

Debian 12+ / Raspberry Pi OS / RaspiBlitz, Python 3.11+ (standard library only), systemd, ufw or
nftables, a White Noise account for the sentry (MDK `wn`/`wnd`, or the MDK 0.19 agent connector),
gunicorn for the dashboard (`apt install gunicorn`; optional),
optionally an AI for the review and chat: Claude Code, any OpenAI-compatible endpoint (local or
hosted), or any command.

## Install

```sh
sudo ./install.sh                  # then docs/setup.md
sudo ./install.sh --from-nodewatch # take over an existing nodewatch install
```

- [docs/setup.md](docs/setup.md): install, the sentry's account, the owner chat
- [docs/colony.md](docs/colony.md): vouch for your sentry, start or join a colony
- [docs/design.md](docs/design.md): what trips, what alerts, trust, whistle format, threat model

## Tests

```sh
python3 -m unittest discover -s tests
```

## Status

Young. It grew out of a single-node tripwire that watches a production RaspiBlitz. Run it in `observe` mode first and tune the thresholds to your node.

MIT licence.
