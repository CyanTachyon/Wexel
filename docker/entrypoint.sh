#!/usr/bin/env bash
set -euo pipefail

# 1. Persist machine-id so WeChat keeps a stable device fingerprint across container rebuilds
mkdir -p /data/home/Documents /data/home/.config /data/home/.local/share /data/home/.cache /var/lib/dbus /tmp/runtime-wexel
if [ ! -s /data/machine-id ]; then
    dbus-uuidgen > /data/machine-id
fi
cp /data/machine-id /etc/machine-id
cp /data/machine-id /var/lib/dbus/machine-id
chmod 0444 /etc/machine-id /var/lib/dbus/machine-id

# 2. Prepare runtime user ownership and runtime dir
chown -R wexel:wexel /data /tmp/runtime-wexel
chmod 0700 /tmp/runtime-wexel

# 3. Configure optional x11vnc password file
rm -f /tmp/runtime-wexel/vnc.pass
if [ -n "${WEXEL_VNC_PASSWORD:-}" ]; then
    WEXEL_VNC_PASSWORD="$WEXEL_VNC_PASSWORD" su -s /bin/bash wexel -c 'x11vnc -storepasswd "$WEXEL_VNC_PASSWORD" /tmp/runtime-wexel/vnc.pass' >/dev/null
    export WEXEL_VNC_AUTH_ARGS="-rfbauth /tmp/runtime-wexel/vnc.pass"
else
    export WEXEL_VNC_AUTH_ARGS="-nopw"
fi

# 4. Clean stale X11 lock files from unclean container shutdowns
rm -f /tmp/.X99-lock /tmp/.X11-unix/X99

exec /usr/bin/supervisord -n -c /etc/supervisor/supervisord.conf
