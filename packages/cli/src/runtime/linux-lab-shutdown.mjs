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
// The guest of Kovo's own VM stops its labs with the same script (`linux-vm-shutdown.mjs`).
import { LAB_PROJECT_PREFIX, PROJECT_LABEL } from '../lab-network.mjs'
import { shQuote } from './linux-host.mjs'

export const LAB_SLICE_UNIT = `[Unit]
Description=Containers of Kovo's rootless Docker
# A shutdown must not stop them all at once: kovo-docker.service stops them in order.
DefaultDependencies=no
`

/**
 * What the engine's unit runs as `ExecStop=<script> stop` and `ExecStartPost=<script> start`. A stopped container with the restart
 * policy `unless-stopped` stays stopped when the engine starts again, and one that a shutdown ended does not: so those are written
 * down and started again. (`always` and `on-failure` do not tell the two apart.)
 * @param {ReturnType<typeof import('./linux-host.mjs').linuxPaths>} p
 */
export const labsScript = p =>
  stopAndStart(p, `export DOCKER_CONFIG=${shQuote(p.root)} DOCKER_HOST="unix://$XDG_RUNTIME_DIR/docker.sock"\n`)

/** {@link labsScript} for a machine whose own Docker it is: the guest of Kovo's VM. @param {string} labsToStart */
export const guestLabsScript = labsToStart => stopAndStart({ docker: 'docker', labsToStart }, '')

/** @param {{ docker: string, labsToStart: string }} p @param {string} environment shell lines */
const stopAndStart = (p, environment) => `#!/bin/sh
# Kovo: stops the running labs with \`stop\` before Docker ends, and starts them again with \`start\`.
${environment}docker=${shQuote(p.docker)}
again=${shQuote(p.labsToStart)}
label=${PROJECT_LABEL}
case $1 in
  start)
    [ -s "$again" ] || exit 0
    ids=$(cat "$again")
    rm -f "$again"
    # $ids is several words.
    # shellcheck disable=SC2086
    exec "$docker" start $ids
    ;;
  stop)
    projects=$("$docker" ps --filter "label=$label" --format "{{.Label \\"$label\\"}}") || exit
    labs=$(echo "$projects" | grep '^${LAB_PROJECT_PREFIX}' | sort -u)
    ids=$(for lab in $labs; do "$docker" ps -q --filter "label=$label=$lab"; done)
    rm -f "$again"
    [ -n "$ids" ] || exit 0
    # shellcheck disable=SC2086
    "$docker" inspect --format '{{if eq .HostConfig.RestartPolicy.Name "unless-stopped"}}{{.Id}}{{end}}' $ids | grep . >"$again"
    # Each in the order of its services, as \`kovo down\` does it, whatever a .env in this folder says.
    export COMPOSE_DISABLE_ENV_FILE=1
    for lab in $labs; do "$docker" compose -p "$lab" stop & done
    wait
    ;;
esac
`
