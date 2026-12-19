#!/bin/sh
# Kovo: start dockerd in the kovo distro unless it already answers, then wait (<= 60 s) for its unix socket.
# Also the wsl.conf [boot] command. WSL runs that without PATH and BusyBox does not export its default, so dockerd
# could not find docker-proxy ("invalid userland-proxy-path"). The CLI rewrites this file before every use, so
# existing distros pick up fixes.
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if docker info >/dev/null 2>&1; then exit 0; fi
i=0
while [ "$i" -lt 60 ]; do
  if docker info >/dev/null 2>&1; then exit 0; fi
  # Checked on every pass: a dockerd that died (e.g. one the boot command started without PATH) is started again.
  if ! pgrep -x dockerd >/dev/null 2>&1; then
    setsid dockerd >/var/log/dockerd.log 2>&1 < /dev/null &
  fi
  i=$((i + 1))
  sleep 1
done
echo "dockerd did not become ready within 60s; last log lines:" >&2
tail -n 20 /var/log/dockerd.log >&2 || true
exit 1
