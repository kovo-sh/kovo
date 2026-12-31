#!/bin/sh
# Kovo: from its next start on the kovo distro sees no drive of Windows (automount, fstab) nor the folder with the drivers of its
# graphics card (gpu), and no program of Windows starts from it (interop). Runs as root in the distro, piped on stdin. Every other
# setting in the file stays. `appendWindowsPath` comes last: by that line the CLI knows a distro whose provisioning was finished.
# With the argument `undo` the file is as a Kovo that needs the drives has it: `appendWindowsPath` alone, and WSL's own defaults.
set -eu
conf=/etc/wsl.conf
touch "$conf"
awk '
  BEGIN {
    split("[automount]enabled [automount]mountfstab [gpu]enabled [interop]enabled [interop]appendwindowspath", names, " ")
    for (i in names) ours[names[i]] = 1
  }
  { sub(/\r$/, "") }
  /^[ \t]*\[/ { header = $0; section = tolower($0); gsub(/[ \t]/, "", section); next }
  { key = tolower($0); sub(/=.*/, "", key); gsub(/[ \t]/, "", key) }
  key == "" || (section key) in ours { next }
  header != "" { print header; header = "" }
  { print }
' "$conf" >"$conf.new"
if [ "${1:-}" = undo ]; then
  printf '[interop]\nappendWindowsPath = false\n' >>"$conf.new"
else
  cat >>"$conf.new" <<'CONF'
[automount]
enabled = false
mountFsTab = false
[gpu]
enabled = false
[interop]
enabled = false
appendWindowsPath = false
CONF
fi
mv -f "$conf.new" "$conf"
sync
