# shellcheck shell=sh
# Chromium asks systemd over the session bus for a scope of its own and leaves the job's. A job therefore runs without
# a bus: DBUS_SESSION_BUS_ADDRESS=disabled:, with the real address kept in KOVO_SESSION_BUS_ADDRESS for the calls that
# need it (`systemd-run --user`, `systemctl --user`, podman). POSIX sh: the remote job prelude embeds this file.
# The same two steps for a child environment in node: session-bus-env.mts.

# From here on this shell and its children have no session bus (macOS has none to begin with).
session_bus_off() {
  [ -e /proc/self/cgroup ] || return 0
  [ "${DBUS_SESSION_BUS_ADDRESS:-}" = disabled: ] || export KOVO_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-}"
  export DBUS_SESSION_BUS_ADDRESS=disabled:
}

# Undo session_bus_off: the real address again, or none where there was none.
session_bus_on() {
  [ "${DBUS_SESSION_BUS_ADDRESS:-}" = disabled: ] || return 0
  if [ -n "${KOVO_SESSION_BUS_ADDRESS:-}" ]; then export DBUS_SESSION_BUS_ADDRESS="$KOVO_SESSION_BUS_ADDRESS"
  else unset DBUS_SESSION_BUS_ADDRESS; fi
}
