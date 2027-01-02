// The scripts with which earlier Kovos start the labs again after Docker has started: taken from the history of
// `packages/cli/src/runtime/linux-lab-shutdown.mjs`, without their `stop` half and the address of Docker. An update of the CLI leaves
// them installed until a command of Kovo writes the new one, and the next start of the computer runs them.
import { shQuote } from '../../packages/cli/src/runtime/linux-host.mjs'

/** @typedef {{ docker: string, labsToStart: string, stopTimes: string }} Paths */

/** 11f3a24c4b: no turn; it starts every container that was on the list when it began. @param {Paths} p */
export const startWithoutTurn = p => `#!/bin/sh
# Kovo: stops the running labs with \`stop\` before Docker ends, and starts them again with \`start\` (\`resume\`: what is left).
docker=${shQuote(p.docker)}
again=${shQuote(p.labsToStart)}
times=${shQuote(p.stopTimes)}
label=com.docker.compose.project
# The lines that come in are the new list. Whatever cuts this off, the old or the new one is whole.
save() { cat >"$again.new" && mv "$again.new" "$again" && sync "$again"; }
# Is it sure that this container does not exist any more? A Docker that does not answer says nothing.
gone() { found=$("$docker" ps -aq --filter "id=$1") && [ -z "$found" ]; }
exec 9>"$again.lock"
case $1 in
  start | resume)
    flock -n 9
    # 1: another start or a stop has the lock. A computer without flock goes on.
    [ $? -ne 1 ] || exit 0
    [ "$1" = start ] || [ ! -e "$times.tried" ] || exit 0
    rm -f "$times" "$times.new" "$times.tried"
    for id in $(cat "$again" 2>/dev/null); do
      # A stop has begun.
      [ ! -e "$times.new" ] || exit 0
      "$docker" start "$id" || gone "$id" || continue
      grep -vxF "$id" "$again" | save
    done
    if [ -s "$again" ]; then : >"$times.tried"; else rm -f "$again"; fi
    ;;
esac
`

/** e195b05144: it has the turn for each container, and notes nothing about it. @param {Paths} p */
export const startWithoutNote = p => `#!/bin/sh
# Kovo: stops the running labs with \`stop\` before Docker ends, and starts them again with \`start\` (\`resume\`: what is left).
docker=${shQuote(p.docker)}
again=${shQuote(p.labsToStart)}
times=${shQuote(p.stopTimes)}
label=com.docker.compose.project
save() { cat >"$again.new" && mv "$again.new" "$again" && sync "$again"; }
# Is it sure that this container does not exist any more? A Docker that does not answer says nothing.
gone() { found=$("$docker" ps -aq --filter "id=$1") && [ -z "$found" ]; }
exec 9>"$again.lock"
exec 8>"$again.turn"
case $1 in
  start | resume)
    flock -n 9
    # 1: another start or a stop has the lock. A computer without flock goes on.
    [ $? -ne 1 ] || exit 0
    [ "$1" = start ] || [ ! -e "$times.tried" ] || exit 0
    rm -f "$times" "$times.new" "$times.tried"
    for id in $(cat "$again" 2>/dev/null); do
      flock 8
      # A stop has begun.
      [ ! -e "$times.new" ] || exit 0
      # Not when its lab was stopped meanwhile.
      if grep -qxF "$id" "$again" 2>/dev/null && { "$docker" start "$id" || gone "$id"; }; then
        grep -vxF "$id" "$again" | save
      fi
      flock -u 8
    done
    flock 8
    if [ -s "$again" ]; then : >"$times.tried"; else rm -f "$again"; fi
    ;;
esac
`

/** 1b63950643: it notes the container in `.starting`, a file that it does not lock. @param {Paths} p */
export const startWithoutLock = p => `#!/bin/sh
# Kovo: stops the running labs with \`stop\` before Docker ends, and starts them again with \`start\` (\`resume\`: what is left).
docker=${shQuote(p.docker)}
again=${shQuote(p.labsToStart)}
times=${shQuote(p.stopTimes)}
label=com.docker.compose.project
save() { cat >"$again.new" && mv "$again.new" "$again" && sync "$again"; }
# Is it sure that this container does not exist any more? A Docker that does not answer says nothing.
gone() { found=$("$docker" ps -aq --filter "id=$1") && [ -z "$found" ]; }
exec 9>"$again.lock"
exec 8>"$again.turn"
case $1 in
  start | resume)
    flock -n 9
    # 1: another start or a stop has the lock. A computer without flock goes on.
    [ $? -ne 1 ] || exit 0
    [ "$1" = start ] || [ ! -e "$times.tried" ] || exit 0
    rm -f "$times" "$times.new" "$times.tried"
    for id in $(cat "$again" 2>/dev/null); do
      flock 8
      # A stop has begun.
      [ ! -e "$times.new" ] || exit 0
      # Not when its lab was stopped meanwhile.
      if grep -qxF "$id" "$again" 2>/dev/null; then
        echo "$(date +%s) $id" >"$again.starting"
        if "$docker" start "$id" || gone "$id"; then grep -vxF "$id" "$again" | save; fi
      fi
      rm -f "$again.starting"
      flock -u 8
    done
    flock 8
    if [ -s "$again" ]; then : >"$times.tried"; else rm -f "$again"; fi
    ;;
esac
`

/** aae2206c8c: it notes the container in `.starting`, and has the lock of that file meanwhile. @param {Paths} p */
export const startWithLock = p => `#!/bin/sh
# Kovo: stops the running labs with \`stop\` before Docker ends, and starts them again with \`start\` (\`resume\`: what is left).
docker=${shQuote(p.docker)}
again=${shQuote(p.labsToStart)}
times=${shQuote(p.stopTimes)}
label=com.docker.compose.project
save() { cat >"$again.new" && mv "$again.new" "$again" && sync "$again"; }
# Is it sure that this container does not exist any more? A Docker that does not answer says nothing.
gone() { found=$("$docker" ps -aq --filter "id=$1") && [ -z "$found" ]; }
exec 9>"$again.lock"
exec 7>"$again.queue" 8>"$again.turn"
turn() { flock 7; flock 8; flock -u 7; }
case $1 in
  start | resume)
    flock -n 9
    # 1: another start or a stop has the lock. A computer without flock goes on.
    [ $? -ne 1 ] || exit 0
    [ "$1" = start ] || [ ! -e "$times.tried" ] || exit 0
    rm -f "$times" "$times.new" "$times.tried"
    for id in $(cat "$again" 2>/dev/null); do
      turn
      # A stop has begun.
      [ ! -e "$times.new" ] || exit 0
      # Not when its lab was stopped meanwhile.
      if grep -qxF "$id" "$again" 2>/dev/null; then
        exec 6>"$again.starting"
        flock 6
        echo "$(date +%s) $id" >&6
        if "$docker" start "$id" || gone "$id"; then grep -vxF "$id" "$again" | save; fi
      fi
      rm -f "$again.starting"
      exec 6>&-
      flock -u 8
    done
    turn
    if [ -s "$again" ]; then : >"$times.tried"; else rm -f "$again"; fi
    ;;
esac
`
