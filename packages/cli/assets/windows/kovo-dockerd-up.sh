#!/bin/sh
# Kovo: the only way dockerd starts in the kovo distro. The CLI installs this file and runs it in a WSL session
# (`wsl --exec`) before every use: start dockerd unless it already answers, and wait (<= 60 s) for its unix socket.
#
# Why a session: WSL stops a distro that no Windows process is registered with. A session's Relay process stays while
# anything it started runs, and keeps wslhost.exe registered. What the distro's init starts (a wsl.conf [boot] command)
# registers nothing, so the distro stops under it. A dockerd whose parent is init is therefore replaced here.
set -eu
WSL_CONF=/etc/wsl.conf
PIDFILE=/run/docker.pid
# Containers stopped to replace dockerd, oldest first. Kept until they are started again, so a call that was cut short
# is finished by the next one.
RESTORE=/var/lib/kovo/restore-containers

# One launcher at a time. /run is a tmpfs of this distro run: the file also tells the CLI (`distroStopped`) that the
# distro has not restarted since. dockerd must not inherit the lock (9>&-).
exec 9>/run/kovo-dockerd-up.lock
flock 9

# Older Kovo versions also started dockerd from wsl.conf.
BOOT_COMMAND='^command *= */usr/local/bin/kovo-dockerd-up *$'
if grep -q "$BOOT_COMMAND" "$WSL_CONF" 2>/dev/null; then sed -i "\\#$BOOT_COMMAND#d" "$WSL_CONF"; fi

start_engine() {
  i=0
  while [ "$i" -lt 60 ]; do
    if docker info >/dev/null 2>&1; then return 0; fi
    # Checked on every pass: a dockerd that died is started again.
    if ! pgrep -x dockerd >/dev/null 2>&1; then
      setsid dockerd >/var/log/dockerd.log 2>&1 </dev/null 9>&- &
    fi
    i=$((i + 1))
    sleep 1
  done
  echo "dockerd did not become ready within 60s; last log lines:" >&2
  tail -n 20 /var/log/dockerd.log >&2 || true
  exit 1
}

# Prints the pid of dockerd's lasting parent. The boot command's launcher may still be waiting for the engine it
# started; it exits once the engine answers, and only then does init become the parent.
engine_parent() {
  while :; do
    parent=$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/$(cat "$PIDFILE")/status")
    if [ "$parent" = "$$" ]; then break; fi
    if [ "$(cat "/proc/$parent/comm" 2>/dev/null || echo kovo-dockerd-up)" != kovo-dockerd-up ]; then break; fi
    sleep 1
  done
  echo "$parent"
}

start_engine
parent=$(engine_parent)
if [ "$parent" = 1 ]; then
  running=$(docker ps -q --no-trunc)
  # A --rm container is gone once stopped, and a paused one cannot come back paused: leave this engine alone. The next
  # call tries again, and the next distro start has no boot command.
  # shellcheck disable=SC2086
  if [ -n "$running" ] && docker inspect -f '{{or .HostConfig.AutoRemove .State.Paused}}' $running | grep -qx true; then
    echo "dockerd still belongs to the distro's init: a running container could not be restored after a restart" >&2
    exit 0
  fi
  if [ -n "$running" ]; then echo "$running" | tac >>"$RESTORE"; fi
  pid=$(cat "$PIDFILE")
  kill "$pid"
  i=0
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$i" -ge 60 ]; then
      echo "dockerd did not stop within 60s" >&2
      exit 1
    fi
    i=$((i + 1))
    sleep 1
  done
  start_engine
fi

if [ -s "$RESTORE" ]; then
  failed=
  while read -r id; do
    if ! docker inspect "$id" >/dev/null 2>&1; then continue; fi
    docker start "$id" >/dev/null </dev/null || failed="$failed $id"
  done <"$RESTORE"
  rm -f "$RESTORE"
  if [ -n "$failed" ]; then
    echo "these containers did not start again after dockerd was restarted:$failed" >&2
    exit 1
  fi
fi
