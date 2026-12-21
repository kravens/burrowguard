#!/usr/bin/env bash
# Install or update burrowguard on a Debian-based node (RaspiBlitz, Raspberry Pi OS, Debian 12+).
#
#   sudo ./install.sh                    install; edit /etc/burrowguard/config.toml, then follow the printed steps
#   sudo ./install.sh --from-nodewatch   replace a nodewatch install: reuse its White Noise account, owner chat,
#                                        latch and acknowledged payments, then switch the timers over
#   sudo ./install.sh --uninstall        stop and remove the units and the program (keeps config and state)
#
# Needs python3 >= 3.11 (standard library only). Runs the test suite before it changes anything.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }

LIB=/usr/local/lib/burrowguard
BIN=/usr/local/sbin/burrowguard
CONF=/etc/burrowguard/config.toml
STATE=/var/lib/burrowguard
UNITS="burrowguard-tripwire.service burrowguard-tripwire.timer burrowguard-review.service burrowguard-review.timer
burrowguard-wot.service burrowguard-wot.timer burrowguard-chat.service burrowguard-wnd.service
burrowguard-releases.service burrowguard-releases.timer burrowguard-dashboard.service"

if [ "${1:-}" = "--uninstall" ]; then
  systemctl disable --now burrowguard-tripwire.timer burrowguard-review.timer burrowguard-wot.timer \
    burrowguard-releases.timer burrowguard-dashboard.service \
    burrowguard-chat.service burrowguard-wnd.service 2>/dev/null || true
  for u in $UNITS; do rm -f "/etc/systemd/system/$u"; done
  rm -f /etc/systemd/system/*.service.d/burrowguard-latch.conf
  rm -rf "$LIB" "$BIN"
  systemctl daemon-reload
  echo "removed. Kept $CONF and $STATE."
  exit 0
fi

python3 -c 'import sys; assert sys.version_info >= (3, 11), "python3 >= 3.11 needed"'
# Quiet unless they fail: the tests log made-up trips and alerts, which must not look real on a live node.
if ! out=$(python3 -I -m unittest discover -s tests 2>&1); then
  echo "$out"; echo "tests failed: nothing was changed"; exit 1
fi
echo "tests passed"

install -d -m 755 "$LIB"
rm -rf "$LIB/burrowguard"
cp -r burrowguard "$LIB/"
find "$LIB" -name __pycache__ -prune -exec rm -rf {} +
chmod -R go-w "$LIB"
cat > "$BIN" <<EOF
#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "$LIB")
from burrowguard.cli import main
sys.exit(main())
EOF
chmod 755 "$BIN"
install -d -m 700 "$STATE"
install -d -m 750 /etc/burrowguard

if [ "${1:-}" = "--from-nodewatch" ] && [ ! -e "$CONF" ]; then
  owner=$(grep -oP '^OWNER_NPUB = "\K[^"]+' /usr/local/sbin/nodewatch)
  sed -e "s|^owner_npub = .*|owner_npub = \"$owner\"|" \
      -e 's|^user = "burrowguard".*|user = "nodewatch"|' \
      -e 's|^home = "/var/lib/burrowguard-wn"|home = "/var/lib/nodewatch-wn"|' \
      -e '/^\[lnbits\]/,/^\[/ s|^enabled = false|enabled = true|' \
      config.example.toml > "$CONF"
  chmod 640 "$CONF"
  for f in acked.json TRIPPED; do
    [ -e "/var/lib/nodewatch/$f" ] && cp -p "/var/lib/nodewatch/$f" "$STATE/$f"
  done
  systemctl disable --now nodewatch-tripwire.timer nodewatch-review.timer nodewatch-chat.service 2>/dev/null || true
  echo "nodewatch timers stopped; its White Noise account and owner chat are reused."
  echo "Re-add your thresholds and description to $CONF (nodewatch values were hard-coded)."
elif [ ! -e "$CONF" ]; then
  install -m 640 config.example.toml "$CONF"
fi

for u in $UNITS; do install -m 644 "systemd/$u" /etc/systemd/system/; done

# Latch: spend apps cannot start while TRIPPED exists, even in the minute after a reboot.
for u in $(python3 -I -c "import sys; sys.path.insert(0, '$LIB'); from burrowguard import config
print(' '.join(config.load()['contain']['spend_units']))"); do
  u=${u%.service}
  install -d "/etc/systemd/system/$u.service.d"
  printf '[Unit]\nConditionPathExists=!%s/TRIPPED\n' "$STATE" > "/etc/systemd/system/$u.service.d/burrowguard-latch.conf"
done

backend=$(python3 -I -c "import sys; sys.path.insert(0, '$LIB'); from burrowguard import config
print(config.load()['transport']['backend'])")
tuser=$(python3 -I -c "import sys; sys.path.insert(0, '$LIB'); from burrowguard import config
print(config.load()['transport']['user'])")
id "$tuser" >/dev/null 2>&1 || useradd --system --home-dir /var/lib/burrowguard-wn --shell /usr/sbin/nologin "$tuser"

systemctl daemon-reload
systemctl enable --now burrowguard-tripwire.timer burrowguard-review.timer burrowguard-wot.timer \
  burrowguard-releases.timer
# An upgrade: the long-running services that are up must run the new code. (The dashboard is opt-in.)
systemctl try-restart burrowguard-chat.service burrowguard-dashboard.service
if [ "$backend" = wn ]; then
  install -d -m 700 -o "$tuser" -g "$tuser" /var/lib/burrowguard-wn
  if [ -x /usr/local/bin/wnd ]; then
    systemctl enable --now burrowguard-wnd.service
  else
    echo "wnd is not installed: build it first (docs/setup.md), then: systemctl enable --now burrowguard-wnd.service"
  fi
fi
echo "installed burrowguard $(python3 -I -c "import sys; sys.path.insert(0, '$LIB'); import burrowguard
print(burrowguard.__version__)") ($(git rev-parse --short HEAD 2>/dev/null || echo "no git")). What changed: CHANGELOG.md"

if python3 -I -c "import sys; sys.path.insert(0, '$LIB')
from burrowguard.transport import Transport; from burrowguard import config
sys.exit(0 if Transport(config.load()).ids()['owner_group'] else 1)" 2>/dev/null; then
  systemctl enable --now burrowguard-chat.service
  echo "burrowguard is running: tripwire every minute, chat up, review daily at 07:00."
else
  cat <<EOF
Installed. Next:
 1. Edit $CONF: owner_npub, description, thresholds, spend units.
 2. Give the sentry a White Noise account owned by '$tuser' (docs/setup.md), then:
      sudo burrowguard owner-chat     (accept the invite in White Noise, put the id in the config)
 3. sudo systemctl enable --now burrowguard-chat.service
 4. Publish your vouch list (kind 30000, d=burrowguard) with the sentry's npub: docs/colony.md
EOF
fi
