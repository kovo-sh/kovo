// The labs in Kovo's rootless Docker get an orderly stop when systemd stops the engine: at a shutdown or restart of the computer,
// at a logout that ends the user's systemd manager, and at `systemctl --user stop`.
//
// Docker makes every container a unit of its own in the user's systemd (`docker-<id>.scope`), by default in `user.slice`. At a
// shutdown systemd stops that slice, and with it all containers at once, next to the engine and not after it (systemd.slice(5),
// "Default Dependencies"). So:
//   - the engine's containers go into a slice that a shutdown leaves alone (`LAB_SLICE`). Docker makes the scopes themselves
//     without default dependencies, so nothing else stops them either;
//   - the engine's unit runs `labsScript` before systemd ends dockerd. Then dockerd stops the rest, Kovo itself, and ends.
// The unit has no time limit, so a container gets the time Compose gives it. The limit is the system's own, for the whole manager:
// `TimeoutStopSec=` of `user@.service`, 120 s in systemd, less on some distributions. What still runs then is killed.
//
// The guest of Kovo's own VM stops and starts its labs with the same script (`linux-vm-shutdown.mjs`).
import { SEED_HASH_LABEL } from '../lab-emulate.mjs'
import { helperNames } from '../lab-helpers.mjs'
import { LAB_PROJECT_PREFIX, PROJECT_LABEL, SERVICE_LABEL } from '../lab-network.mjs'
import { COMMAND_LINE, shQuote } from './linux-host.mjs'

export const LAB_SLICE_UNIT = `[Unit]
Description=Containers of Kovo's rootless Docker
# A shutdown must not stop them all at once: kovo-docker.service stops them in order.
DefaultDependencies=no
`

/**
 * What the engine's unit runs as `ExecStop=<script> stop` and `ExecStartPost=<script> start`. A stopped container with the restart
 * policy `unless-stopped` stays stopped when the engine starts again, and one that a shutdown ended does not: so those are written
 * down and started again. (`always` and `on-failure` do not tell the two apart.) What Kovo adds to a lab has no policy, so Docker never
 * starts it: it is written down too, before the app, when Docker or this script starts another part of its lab again. Without systemd Kovo runs it itself, at the same
 * two moments (`linux-engine-stop.mjs`, `startLabs`).
 * @param {ReturnType<typeof import('./linux-host.mjs').linuxPaths>} p
 */
export const labsScript = p =>
  stopAndStart(p, `export DOCKER_CONFIG=${shQuote(p.root)} DOCKER_HOST="unix://$XDG_RUNTIME_DIR/docker.sock"\n`)

/**
 * {@link labsScript} for a machine whose own Docker it is: the guest of Kovo's VM.
 * @param {string} labsToStart @param {string} stopTimes
 */
export const guestLabsScript = (labsToStart, stopTimes) => stopAndStart({ docker: 'docker', labsToStart, stopTimes }, '')

/** `docker inspect` of what stops: a line per container for `readStopTimes` (`stop-wait.mjs`). */
export const STOP_TIME_FORMAT = '{{json .Config.StopTimeout}}'

/**
 * A line per container for the stop: its restart policy, its lab, whether Kovo runs it for the lab (`helper`), and its id.
 */
const describeFormat = () =>
  `{{or .HostConfig.RestartPolicy.Name "no"}} {{index .Config.Labels "${PROJECT_LABEL}"}} ` +
  `{{if or (eq (index .Config.Labels "${SERVICE_LABEL}") ${helperNames().map(name => `"${name}"`).join(' ')}) ` +
  `(index .Config.Labels "${SEED_HASH_LABEL}")}}helper{{else}}app{{end}} {{.Id}}`

/** The lines that come in are the new list. Whatever cuts this off, the old or the new one is whole. Only for the holder of `turn`. */
const SAVE = 'save() { cat >"$again.new" && mv "$again.new" "$again" && sync "$again"; }'
/**
 * Whoever changes the list, or starts a container on it, has the turn: file 8. A start takes it for one container at a time, so what
 * is off the list when somebody else has the turn does not start any more, and what has started runs.
 * The kernel gives a free lock to whoever asks first, also before one that has waited for long. So all wait in a queue, file 7: the
 * first in it waits for the turn, and a start that has just given the turn back comes after the stop that waited meanwhile.
 */
const TURN = `exec 7>"$again.queue" 8>"$again.turn"
turn() { flock 7; flock 8; flock -u 7; }`
/**
 * The processes of a start or a stop under way, and of the `docker` it runs. Kovo reads the processes and no note of the script:
 * systemd runs the script that is installed, and that of an older Kovo writes other notes, or none. But all of them have the lock of
 * their whole work as file 9, and so has what they run. A start that was killed leaves no process.
 */
const WORKING = `working() { for file in /proc/[0-9]*/fd/9; do [ ! "$file" -ef "$again.lock" ] || echo "$file"; done | cut -d / -f 3; }`

/** What the script of {@link takeOffScript} says once it has the turn, and what it has to hear before it changes the list. */
const [HAS_TURN, GO_ON] = ['turn', 'go']
/** How Kovo runs {@link takeOffScript}, here or over ssh: the options of its runner. */
export const TAKE_OFF_TALK = Object.freeze({ reply: (/** @type {string} */ line) => (line === HAS_TURN ? GO_ON : null) })

/**
 * A script that takes containers off the list of those to start: they were stopped on purpose. Once it has ended well, none of them
 * is starting, and none starts later. A start under way goes on with the others.
 * It waits as long as a start has the turn, because a limit would leave a container that comes back later. The kernel gives the turn
 * back for a start that has gone. The start of a Kovo from before the turn does not look at the list again, and starts every container
 * that was on it when it began: only its end ends that.
 * Kovo can end meanwhile, and then nobody stops the lab: so the list changes only when Kovo answers the script ({@link TAKE_OFF_TALK})
 * once that has the turn. The end of the pipe from Kovo, which every way for Kovo to end closes, leaves the list as it is.
 * @param {string} labsToStart @param {string[]} ids
 */
export const takeOffScript = (labsToStart, ids) => `again=${shQuote(labsToStart)}
${SAVE}
${TURN}
${WORKING}
for pid in $(working); do
  # The second question: a process that has just ended has no files at all.
  [ "/proc/$pid/fd/8" -ef "$again.turn" ] || [ ! "/proc/$pid/fd/9" -ef "$again.lock" ] || { flock 9; break; } 9>>"$again.lock"
done
turn
echo ${HAS_TURN}
read -r said && [ "$said" = ${GO_ON} ] || { echo 'Kovo did not answer' >&2; exit 1; }
[ -e "$again" ] || exit 0
grep -vxF ${ids.map(id => `-e ${shQuote(id)}`).join(' ')} "$again" | save || exit
[ -s "$again" ] || rm -f "$again"
`

/**
 * A script that says the time and, while a launch goes on, since when and which container it is, for {@link readLaunch}: that of the
 * `docker start <id>` of the start under way. Linux counts the start of a process in hundredths of a second since the computer started.
 * @param {string} labsToStart
 */
export const launchScript = labsToStart => `again=${shQuote(labsToStart)}
${WORKING}
${COMMAND_LINE}
now=$(date +%s)
echo "$now"
read -r up _ </proc/uptime
for pid in $(working); do
  command=$(command_line "$pid")
  case $command in *' start '?*) ;; *) continue ;; esac
  stat=$(cat "/proc/$pid/stat") || continue
  id=\${command##* start }
  # Its name comes first, in brackets, and can have spaces.
  set -- \${stat##*) }
  echo "$((now - \${up%.*} + \${20} / 100)) $id"
  break
done
`

/**
 * What {@link launchScript} said. @param {string} stdout @param {number} now by the clock of this computer
 * @returns {{ id: string, since: number } | null} null: no launch goes on
 */
export function readLaunch(stdout, now) {
  const said = /^(\d+)\n(\d+) (\S+)\n$/.exec(stdout)
  return said === null ? null : { id: said[3], since: now - (Number(said[1]) - Number(said[2])) * 1_000 }
}

/**
 * Before the first lab stops, both files are whole, and the list is on the disk: whatever cuts the stop off, the next start finds it.
 * A start takes each container off the list only once it runs, so one that is cut off loses none, and the stop after it keeps the
 * rest. A container that cannot start stays on the list for the next start of the engine, as Docker's own restart policy has it:
 * `resume`, which goes on with a start that was cut off, leaves it alone.
 * A lab that is stopped on purpose leaves the list first ({@link takeOffScript}), also while a start runs: so that looks at the list
 * again before each container.
 * A stop does not wait for a start that still runs, only for the one container that is starting ({@link TURN}). No start begins
 * during a stop.
 * The first `docker` has no time limit: nothing here tells a Docker that never answers from a slow one, and a busy computer that
 * shuts down is slow. A limit would then take the orderly stop from a database, and gain nothing: the engine that hangs does not
 * end by itself either. Kovo says so while it waits, with the command that ends both (`stop-wait.mjs`).
 * @param {{ docker: string, labsToStart: string, stopTimes: string }} p @param {string} environment shell lines
 */
const stopAndStart = (p, environment) => `#!/bin/sh
# Kovo: stops the running labs with \`stop\` before Docker ends, and starts them again with \`start\` (\`resume\`: what is left).
${environment}docker=${shQuote(p.docker)}
again=${shQuote(p.labsToStart)}
times=${shQuote(p.stopTimes)}
label=${PROJECT_LABEL}
${SAVE}
# Is it sure that this container does not exist any more? A Docker that does not answer says nothing.
gone() { found=$("$docker" ps -aq --filter "id=$1") && [ -z "$found" ]; }
# In this order: who has the lock and not the turn's file is a start that knows no turn.
${TURN}
exec 9>"$again.lock"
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
        if "$docker" start "$id" || gone "$id"; then grep -vxF "$id" "$again" | save; fi
      fi
      flock -u 8
    done
    turn
    if [ -s "$again" ]; then : >"$times.tried"; else rm -f "$again"; fi
    ;;
  stop)
    rm -f "$times" "$times.tried"
    : >"$times.new"
    flock 9
    projects=$("$docker" ps --filter "label=$label" --format "{{.Label \\"$label\\"}}") || exit
    labs=$(echo "$projects" | grep '^${LAB_PROJECT_PREFIX}' | sort -u)
    ids=$(for lab in $labs; do "$docker" ps -q --filter "label=$label=$lab"; done)
    all=$("$docker" ps -q)
    # A container that has just gone makes \`inspect\` fail, after it has printed the others.
    # shellcheck disable=SC2086
    { date +%s; [ -z "$all" ] || "$docker" inspect --format '${STOP_TIME_FORMAT}' $all; } >"$times.new"
    mv "$times.new" "$times"
    # What the last start did not get to counts as running.
    turn
    left=$(cat "$again" 2>/dev/null)
    # shellcheck disable=SC2086
    said=$([ -z "$ids" ] || "$docker" inspect --format '${describeFormat()}' $ids)
    {
      # Docker lists the newest container first, and Compose makes one after those it needs.
      for lab in $(echo "$said" | grep -v '^no ' | cut -d ' ' -f 2 | sort -u); do
        echo "$said" | grep " $lab helper " | cut -d ' ' -f 4 | sed '1!G;h;$!d'
      done
      echo "$said" | grep '^unless-stopped .* app ' | cut -d ' ' -f 4
      [ -z "$left" ] || echo "$left"
    } | save
    [ -s "$again" ] || rm -f "$again"
    flock -u 8
    # Each in the order of its services, as \`kovo down\` does it, whatever a .env in this folder says.
    export COMPOSE_DISABLE_ENV_FILE=1
    for lab in $labs; do "$docker" compose -p "$lab" stop & done
    wait
    ;;
esac
`
