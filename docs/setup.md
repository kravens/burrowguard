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

Accept the invite in White Noise, put the printed id in `transport.owner_group`, then:

```sh
sudo systemctl enable --now burrowguard-chat.service
sudo burrowguard wot        # loads your follows and sets who may invite the sentry
```

Send `help` in the owner chat.

## 4. AI (optional)

Log in to Claude Code as `ai.user` (`claude`, then `/login`). The daily review and the chat call
`claude -p` with no tools and no settings. Turn it off with `ai.enabled = false`.

## Upgrading

`git pull && sudo ./install.sh`. Config and state are kept.
