# Setup

## 1. Install

```sh
git clone https://github.com/kravens/burrowguard && cd burrowguard
sudo ./install.sh
sudo nano /etc/burrowguard/config.toml
```

The installer runs the test suite, installs to `/usr/local/lib/burrowguard`, writes the systemd
units and starts the tripwire, the daily review and the hourly web-of-trust refresh. The tripwire
starts in the mode the config says; set `contain.mode = "observe"` for the first days while you tune
thresholds against your node's normal traffic.

## 2. Give the sentry a White Noise account

The sentry needs its own Nostr key and MLS state, owned by the transport user (default
`burrowguard`), never by root.

### MDK 0.24+ (`transport.backend = "wn"`)

Build `wn` and `wnd` from [MDK](https://github.com/marmot-protocol/mdk) (Rust; release builds need a
few GB of RAM, so build on a desktop for arm64 if the Pi is small):

```sh
cargo install --path crates/cli --locked --bins --root /usr/local
sudo systemctl enable --now burrowguard-wnd.service
sudo -u burrowguard wn --home /var/lib/burrowguard-wn --socket /var/lib/burrowguard-wn/dev/wnd.sock \
  --secret-store file create-identity
```

### MDK 0.19 agent connector (`transport.backend = "wn-agent"`)

This is what existing nodewatch installs run (`install-wn-agent.sh`); `install.sh --from-nodewatch`
reuses that account, its owner chat and its latch.

## 3. Owner chat

```sh
sudo burrowguard owner-chat
```

Accept the invite in White Noise. The sentry remembers the chat's id (in `notify.json` in its own
home; `transport.owner_group` in the config overrides it). Then:

```sh
sudo systemctl enable --now burrowguard-chat.service
sudo burrowguard wot        # loads your follows and sets who may invite the sentry
```

Send `help` in the owner chat.

## 4. AI (optional)

The daily review and the owner chat can use any model. Set `ai.backend` in the config:

- `claude` (default): log in to Claude Code as `ai.user` (`claude`, then `/login`). It runs as
  `claude -p` with no tools, no settings and no MCP servers.
- `openai`: any OpenAI-compatible endpoint. On the node or the LAN: Ollama
  (`url = "http://127.0.0.1:11434/v1"`), LM Studio (`:1234/v1`), llama.cpp `llama-server`, vLLM or
  LocalAI, with no key. Hosted: OpenAI, OpenRouter, Groq, Mistral and others, with the key in a
  root-only file named by `api_key_file`. Plain `http://` is refused for public addresses, and
  redirects are not followed, so the key cannot leak to another host.
- `command`: any program that reads the prompt on stdin and prints one JSON object, run as
  `ai.user`. Example: `command = ["llm", "-m", "mistral-small"]`.

Every answer is checked against the expected JSON schema whichever model gave it; an answer that
does not fit is refused. A model on your own hardware keeps the redacted digest at home; a hosted
one receives it. Turn the AI off with `ai.enabled = false`: the tripwire, detectors and colony do
not need it.

## 5. Release notifications

On by default: `burrowguard-releases.timer` checks GitHub hourly and tells the owner chat about new
releases of lnd and Bitcoin Core. List what else you run in `[releases] repos` (it replaces the
default list). `sudo burrowguard releases` checks now; the first check only records what exists.

## 6. Dashboard (optional)

```sh
sudo apt install gunicorn
sudo nano /etc/burrowguard/config.toml     # [dashboard] bind: add "<tailscale ip>:8377" (tailscale ip -4)
sudo systemctl enable --now burrowguard-dashboard.service
```

Open `http://<tailscale ip>:8377` (or `http://127.0.0.1:8377` on the node) in a browser that holds
your owner key in a NIP-07 signer (nos2x, Alby and others) and choose "Sign in with Nostr". Without a
signer the page shows the event to sign elsewhere and takes the signed event back.

Keep it on loopback and Tailscale: the page is plain HTTP and the service runs as root. It refuses
to start on `0.0.0.0` or a public address; do not use a LAN address and do not put nginx in front of
it. Every login is announced in the owner chat.

A Tailscale address in `dashboard.bind` must exist when the service starts: it waits and retries
until Tailscale is up, and it stops starting if that address ever changes. Tested with gunicorn 27;
Debian 12 ships 20.1, which takes the same options.

### HTTPS with `tailscale serve`

Tailscale can put a real certificate in front of the page, on the node's MagicDNS name. Leave
`dashboard.bind` at loopback only (so no Tailscale address to keep in the config), then:

```sh
sudo tailscale serve --bg 8377             # https://<node>.<tailnet>.ts.net -> 127.0.0.1:8377
```

and list that name: `hosts = ["<node>.<tailnet>.ts.net"]` under `[dashboard]`. Open the `https://`
address; `sudo tailscale serve --https=443 off` stops it.

Never `tailscale funnel` this port. Behind Serve every request reaches the page from `127.0.0.1`, so
the page can no longer tell who is on the tailnet: Tailscale decides that. Funnel would let the whole
internet through, with only the Nostr signature left.

## Upgrading

Read [CHANGELOG.md](../CHANGELOG.md) for what the new version changes (units, network traffic, config
keys), then `git pull && sudo ./install.sh`. Config and state are kept.
