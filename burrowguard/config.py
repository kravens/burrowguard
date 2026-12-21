"""Settings: /etc/burrowguard/config.toml over these defaults (a RaspiBlitz-shaped node)."""
import copy
import os
import tomllib

PATH = os.environ.get("BURROWGUARD_CONFIG", "/etc/burrowguard/config.toml")

DEFAULTS = {
    "node": {
        "owner_npub": "",
        "description": "a Raspberry Pi Bitcoin Lightning node",
        "context": "",                  # extra facts for the AI, e.g. past incidents and what runs here
        # Never leave the box inside a whistle: hostnames, domains, onion, node alias, LAN names.
        "private_terms": [],
    },
    "transport": {
        "backend": "wn-agent",          # "wn-agent" (MDK 0.19 control socket) or "wn" (MDK 0.24+ CLI)
        "user": "burrowguard",          # system user that owns the White Noise account home
        "home": "/var/lib/burrowguard-wn",
        "socket": "",                   # default: <home>/dev/wn-agent.sock or <home>/dev/wnd.sock
        "binary": "",                   # default: wn-agent or wn on PATH
        "account": "",                  # account id hex; default from <home>/bootstrap.json
        "owner_group": "",              # owner chat group id hex; default from <home>/notify.json
        "colony_groups": [],            # colony group ids hex
    },
    "lnd": {
        "enabled": True,
        "user": "admin",                # lncli runs as this user with its default macaroon
        "trip_net_1h": 1_500_000,
        "trip_net_24h": 3_000_000,
        "onchain_alert_sats": 50_000,
        "trip_drop_1h": 1_500_000,      # drop of wallet + channel local + limbo balance (any mechanism)
        "trip_drop_24h": 3_000_000,
        "trip_fees_1h": 50_000,         # routing fees paid on our own payments
        "blind_trip_runs": 3,           # lnd active but unreadable this many runs in a row: trip
    },
    "lnbits": {
        "enabled": False,
        "db": "/mnt/hdd/app-data/LNBits/database.sqlite3",
        "env": "/home/lnbits/lnbits/.env",
        "owner_trip_1h": 300_000,
        "owner_alert_1h": 50_000,
    },
    "contain": {
        "mode": "contain",              # "contain" stops spend units on a trip, "observe" only alerts
        "spend_units": ["lnbits", "thunderhub", "btcpayserver", "rtl", "lndg-controller"],
        # On a trip: block non-loopback traffic to these ports (LND REST/gRPC, bitcoind RPC);
        # nft drops all outside traffic, ufw refuses new connections only.
        "close_ports": [8080, 10009, 8332],
        # On a trip: `lncli deletemacaroonid` for these root key ids (bake one per app to use this).
        "macaroon_ids": [],
    },
    "integrity": {
        "files": ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config",
                  "/etc/crontab", "/root/.ssh/authorized_keys", "/etc/ld.so.preload", "/etc/hosts",
                  "/etc/pam.d/sshd", "/etc/pam.d/common-auth", "/mnt/hdd/lnd/lnd.conf",
                 "/mnt/hdd/bitcoin/bitcoin.conf"],
        "dirs": ["/etc/sudoers.d", "/etc/cron.d", "/var/spool/cron/crontabs", "/etc/systemd/system",
                 "/etc/ssh/sshd_config.d", "/etc/profile.d", "/usr/local/bin", "/usr/local/sbin", "/etc/nginx", "/etc/tor"],
        "home_authorized_keys": True,
    },
    "network": {
        "trusted_nets": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                         "100.64.0.0/10", "::1/128", "fd7a:115c:a1e0::/48", "fe80::/10"],
        "never_block": [],              # e.g. Cloudflare ranges when nginx sits behind Cloudflare
        "firewall": "auto",             # "ufw", "nft", "none" or "auto"
    },
    "detect": {
        "nginx_dir": "/var/log/nginx",
        "nginx_client_ip": "auto",      # "tcp", "proxy" (Cloudflare/real_ip: never block or share) or "auto"
        "exposed_ports": [8080, 10009, 8332, 3000, 3010, 8889, 5000],  # alert if bound to a public address
        "bitcoind_log": "/mnt/hdd/bitcoin/debug.log",
        "lnd_log": "/mnt/hdd/lnd/logs/bitcoin/mainnet/lnd.log",
        "ssh_fail_threshold": 20,       # failed SSH auths per IP per 10 min
        "web_probe_threshold": 8,       # exploit-probe requests per IP per 10 min
        "api_write_threshold": 120,     # non-GET API requests per IP per 10 min
        "rpc_fail_threshold": 5,        # bitcoind RPC bad passwords per IP per 10 min
        "block_local": True,            # block IPs that cross a threshold here (mode contain)
    },
    "colony": {
        "share": "auto",                # "auto", "ask" (owner says `share <id>`) or "off"
        "max_whistles_per_hour": 6,
        "accept_peer_blocks": True,
        "peer_block_quorum": 2,         # distinct owners whose sentries reported the IP within 6 h
        "block_ttl": 86_400,
        "max_block_ttl": 7 * 86_400,
        "peer_max_per_hour": 30,
        "inviters": [],                 # npubs besides the owner who may add the sentry to a group
        "relays": ["wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net",
                   "wss://relay.nostr.band"],
    },
    "versions": {                       # service -> command printing its version (peer advisories)
        "lnd": ["lnd", "--version"],
        "bitcoind": ["bitcoind", "-version"],
    },
    "releases": {
        "enabled": True,
        # service -> GitHub repo. A service named as in [versions] gets "You run ..." in the message.
        "repos": {"lnd": "lightningnetwork/lnd", "bitcoind": "bitcoin/bitcoin"},
        "prereleases": False,           # release candidates too
    },
    "dashboard": {
        # Loopback and your Tailscale address only: the page is plain HTTP and runs as root.
        "bind": ["127.0.0.1:8377"],
        "hosts": [],                    # names besides IP addresses the page may be opened under (MagicDNS)
    },
    "ai": {
        "enabled": True,
        # "claude": Claude Code CLI. "openai": any OpenAI-compatible endpoint, local (Ollama, LM Studio,
        # llama.cpp, vLLM) or hosted. "command": any program reading the prompt on stdin, JSON on stdout.
        "backend": "claude",
        "user": "admin",                # runs `claude` / ai.command (where claude is logged in)
        "model": "opus",                # model name for the backend, e.g. "qwen3:32b" on Ollama
        "url": "",                      # openai: base URL, e.g. http://127.0.0.1:11434/v1
        "api_key_file": "",             # openai: file holding the API key (root-only), empty for local
        "response_format": "json_schema",  # openai: "json_schema", "json_object" or "none" (older servers)
        "max_tokens": 4000,
        "command": [],                  # command: argv, e.g. ["llm", "-m", "mistral-small"]
        "timeout": 900,
        "per_day": 80,
        # Let the AI propose any shell command, run after the owner's approval code. Off: fixed verbs only.
        "approved_shell": False,
        "workdir": "/var/lib/burrowguard-ai",
    },
}


FREE_TABLES = ("versions", "releases.repos")  # the user's table replaces the default: any keys


def _merge(base, over, path=""):
    for k, v in over.items():
        if k not in base:
            raise ValueError(f"unknown setting {path}{k}")
        if isinstance(base[k], dict) and path + k not in FREE_TABLES:
            if not isinstance(v, dict):
                raise ValueError(f"{path}{k} must be a table")
            _merge(base[k], v, f"{path}{k}.")
        else:
            base[k] = v


def load(path=None):
    cfg = copy.deepcopy(DEFAULTS)
    path = path or PATH
    with open(path, "rb") as f:
        user = tomllib.load(f)
    if "versions" in user:
        cfg["versions"] = {}
    _merge(cfg, user)
    if not cfg["lnd"]["enabled"]:  # a node without lnd hears nothing about lnd, unless its owner lists it
        if "repos" not in user.get("releases", {}):
            del cfg["releases"]["repos"]["lnd"]
        if "versions" not in user:
            del cfg["versions"]["lnd"]
    t = cfg["transport"]
    if not t["socket"]:
        t["socket"] = os.path.join(t["home"], "dev", "wn-agent.sock" if t["backend"] == "wn-agent" else "wnd.sock")
    if not t["binary"]:
        t["binary"] = "wn-agent" if t["backend"] == "wn-agent" else "wn"
    for k in ("bind", "hosts"):
        if not (isinstance(cfg["dashboard"][k], list) and all(isinstance(x, str) for x in cfg["dashboard"][k])):
            raise ValueError(f"dashboard.{k} must be a list of strings")
    if not isinstance(cfg["releases"]["repos"], dict):
        raise ValueError("releases.repos must be a table")
    a = cfg["ai"]
    if a["backend"] not in ("claude", "openai", "command"):
        raise ValueError("ai.backend must be claude, openai or command")
    if a["response_format"] not in ("json_schema", "json_object", "none"):
        raise ValueError("ai.response_format must be json_schema, json_object or none")
    if not (isinstance(a["command"], list) and all(isinstance(x, str) for x in a["command"])):
        raise ValueError("ai.command must be a list of strings (argv, no shell)")
    return cfg
