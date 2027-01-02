#!/usr/bin/env bash
# Runs Google's Firestore emulator, which holds its data in memory, and saves that data in a folder (`packages/cli/src/lab-firestore-save.mjs`).
# It is bash because the emulator's container is where it has to run: a stop of the lab asks that container to end too, often before any
# other, and only what stands above Java there can save before Java ends.
#
#   bash save.sh start <folder> <project> <host> <port> <command...>   runs the emulator; SIGTERM saves and then ends it
#   bash save.sh save <folder> <project> <host> <port>                 saves now, beside a running `start`
#   bash save.sh started                                               prints how the emulator that runs here started: `empty`, `loaded`,
#                                                                      `unreadable`; `empty-cut` when the only save was cut off; and
#                                                                      `loaded-older <second>` when a later one was, with the time since
#                                                                      1970 of the save that was loaded; `loaded-unsaved <second>` when
#                                                                      the run before this one ended without a save
#
# In <folder>/<project>:
#   current               the name of the save that counts, and nothing else says so. It changes by a rename, after the save is whole
#   save-XXXXXX/data/     what the emulator exported. Every one but the current goes with the next good save, or with the next start. One
#                         that is newer than the current was cut off: the container ended before the save was whole
#   running               there while an emulator runs with this data. A clean end takes it away once its save is whole, so a start that
#                         finds it comes after a crash, a power cut or a save that failed. A folder of an older Kovo never has it
#   unreadable-XXXXXX/    a save the emulator could not read. Kovo never deletes them; `kovo lab down` removes the whole volume
#
# The emulator reads a save before it opens its port, and ends when it cannot read it. So an open port means that the data is there.
set -u
STARTED=${TMPDIR:-/tmp}/kovo-started
LOCK=${TMPDIR:-/tmp}/kovo-save.lock
say() { printf 'lab-firestore-emulator: %s\n' "$*"; }

# Asks the emulator to write all its data to $1/data. It answers once the files are written.
export_to() {
  local body status
  body="{\"database\":\"projects/$project/databases/(default)\",\"export_directory\":\"$1\",\"export_name\":\"data\"}"
  exec 3<>"/dev/tcp/$host/$port" || return 1
  printf 'POST /emulator/v1/projects/%s:export HTTP/1.1\r\nHost: %s:%s\r\nAuthorization: Bearer owner\r\n' "$project" "$host" "$port" >&3
  printf 'Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' "${#body}" "$body" >&3
  read -r _ status _ <&3
  if [ "$status" = 200 ] && [ -f "$1/$METADATA" ]; then return; fi
  echo "the emulator could not write its data: it answered ${status:-nothing}" >&2
  return 1
}
METADATA=data/data.overall_export_metadata

# On the disk before anything can change: a power cut may not take it along.
mark_running() { : >running && sync running .; }

# In a shell of its own, so that whatever breaks in it ends the save and nothing else. The lock ends with that shell.
save() (
  exec 9>"$LOCK" && flock 9 || exit 1
  new=$(mktemp -d "$PWD/save-XXXXXX") || exit 1
  # On the disk before the name of it is, or a power cut could leave a name for half a save.
  if export_to "$new" && find "$new" -exec sync {} + && printf '%s' "${new##*/}" >current.new && sync current.new &&
    mv current.new current; then
    sync .
    for old in save-*; do [ "$old" = "${new##*/}" ] || rm -rf -- "$old"; done
    exit 0
  fi
  rm -rf -- "$new" current.new
  exit 1
)

listening() { (exec 3<>"/dev/tcp/$host/$port") 2>/dev/null; }

# Starts the emulator. False: it ended before it opened its port.
run() {
  "$@" &
  java=$!
  until listening; do
    kill -0 "$java" 2>/dev/null || return 1
    sleep 0.1
  done
}

end() {
  trap '' TERM INT
  # Before it is ready the emulator holds less than the last save does.
  if [ "$ready" = yes ]; then
    if save; then
      rm -f running && sync .
      say 'saved the data'
    else say 'could not save the data: the save before this one stays'; fi
  fi
  [ -z "$java" ] || { kill "$java" 2>/dev/null; wait "$java" 2>/dev/null; }
  exit 0
}

start() {
  local name='' seeded code old others=() cut=no unsaved=no
  java='' ready=no
  trap end TERM INT
  rm -f "$STARTED"
  [ ! -e current ] || name=$(<current)
  [ ! -e running ] || unsaved=yes
  # Looked for before this run can save anything itself.
  for old in save-*; do
    [ -d "$old" ] && [ "$old" != "$name" ] || continue
    others+=("$old")
    # An older one is whole: the save after it had no time to remove it.
    [ "$old" -nt "$name" ] && cut=yes
  done
  if [ ! -e current ]; then
    run "$@" || { wait "$java"; exit; }
    ready=yes
    mark_running
    if [ "$cut" = yes ]; then echo empty-cut; else echo empty; fi >"$STARTED"
    rm -rf -- "${others[@]}"
    say 'started empty: nothing was saved'
  else
    seeded=no code=1
    if [[ $name =~ ^save-[A-Za-z0-9]+$ && -f $name/$METADATA ]]; then
      if run "$@" --seed_from_export "$PWD/$name/$METADATA"; then seeded=yes; else wait "$java"; code=$?; fi
    fi
    if [ "$seeded" = yes ]; then
      ready=yes
      mark_running
      # A save holds what was there when its folder was begun.
      if [ "$cut" = yes ]; then echo "loaded-older $(stat -c %Y -- "$name")"
      elif [ "$unsaved" = yes ]; then echo "loaded-unsaved $(stat -c %Y -- "$name")"
      else echo loaded; fi >"$STARTED"
      rm -rf -- "${others[@]}"
      say 'started with the saved data'
    else
      # A signal ended it, as when the memory runs out: that says nothing about the save.
      [ "$code" -lt 128 ] || exit "$code"
      # Only when it starts without the save was the save the reason.
      run "$@" || { wait "$java"; exit; }
      # Under another name no later save deletes it.
      for name in save-*; do [ ! -d "$name" ] || mv -- "$name" "unreadable-${name#save-}"; done
      rm -f current
      ready=yes
      mark_running
      echo unreadable >"$STARTED"
      say 'started empty: the emulator could not read the saved data, which stays in the volume'
    fi
  fi
  wait "$java"
  exit
}

main() {
  local mode=$1
  shift
  if [ "$mode" = started ]; then
    cat "$STARTED"
    exit
  fi
  project=$2 host=$3 port=$4
  mkdir -p "$1/$project" && cd "$1/$project" || exit 1
  shift 4
  "$mode" "$@"
  exit
}
# Read to the last line before anything runs: it may come on standard input.
main "$@"
