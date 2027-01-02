// What an engine that ended hard leaves behind (killed, or out of memory). Its containers are no processes of its service: runc makes
// each a scope of its own in systemd, so they run on when dockerd, containerd and the shims are gone. The next containerd ends and
// deletes them (`runc delete --force`), but it runs in a new user namespace, and there it may only signal processes with the uid of
// this user: root in a container. Whatever runs as another user (Kovo's server, a database) stays alive with its volume open, Docker
// calls it exited, and its next start fails: "container with given ID already exists".
//
// This user owns the old namespace too, and so may end them from outside of the new one. Hence the script of this file runs beside
// RootlessKit and not in it: when the service has stopped or died, and before every start of the engine.
import { join } from 'node:path'
import { COMMAND_LINE, LAB_SLICE, linuxPaths, listDir, readOrNull, shQuote, systemPath, writeScript } from './linux-host.mjs'
import { DOCKER_DEFAULT_SECONDS } from './stop-wait.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

/**
 * Where runc keeps the state of a container, in the runtime dir of the engine: Docker's own containers, and the steps of an image
 * build. The second is runc's default, so other programs of this user can have containers there too.
 */
const STATES = Object.freeze(['docker/runtime-runc/moby', 'runc'])

/**
 * Each container gets what `docker stop` gives it: its own stop signal, its own stop time, then SIGKILL. runc says whether it runs.
 * Every rootless Docker of this user has the same run folder. So a container counts only when what runc wrote down about it names
 * Kovo's slice, or a container in Kovo's data (a build step, and an engine without systemd, are not in the slice), and nothing is
 * left over while an engine runs there. Without systemd the shims outlive their engine too, and no other engine finds them again.
 * A shim does not say whose it is, and Kovo's engine can run in another runtime dir than this one (it started before a login). So
 * nothing is left over either while an engine of Kovo's runs anywhere: the same look at the processes as `engineProcesses` in
 * `linux-engine-folder.mjs`. The stop times can take minutes, so the script looks again before it ends the shims.
 * @param {ReturnType<typeof linuxPaths>} p
 */
export const leftContainersScript = p => `#!/bin/sh
# Kovo: ends the containers that its last Docker left running, each as \`docker stop\` does it.
data=${shQuote(p.dataRoot)}
${COMMAND_LINE}
kovos_engine() {
  for program in /proc/[0-9]*/exe; do
    # Not there for the kernel's own processes and those of other users.
    [ -e "$program" ] || continue
    pid=\${program%/exe}
    command=$(command_line "\${pid#/proc/}" 2>/dev/null)
    case $command in *' --data-root '*) ;; *) continue ;; esac
    case $command in *${shQuote(p.root)}* | *${shQuote(p.rootAsGiven)}*) return 0 ;; esac
  done
  return 1
}
engine_runs() {
  # dockerd looks at the same file before it starts. It has no line end, which \`read\` calls a failure.
  engine=
  [ ! -e "$XDG_RUNTIME_DIR/docker.pid" ] || read -r engine <"$XDG_RUNTIME_DIR/docker.pid"
  [ -z "$engine" ] || [ ! -d "/proc/$engine" ] || return 0
  kovos_engine
}
! engine_runs || exit 0
runc() { ${shQuote(join(p.bin, 'runc'))} --root "$root" "$@"; }
# What runc says of the container: its status and its process.
says() { runc list | while read -r name process now _; do [ "$name" != "$id" ] || echo "$now $process"; done; }
# No answer is no end: then the process itself counts.
runs() { case $(says) in 'stopped '*) return 1 ;; '') [ -n "$pid" ] && [ -d "/proc/$pid" ] ;; esac; }
# The last one is Docker's own: the labels come before it. Docker can have forgotten the container already.
setting() { [ ! -e "$config" ] || grep -o "\\"$1\\":[^,}]*" "$config" | tail -n 1 | cut -d : -f 2 | tr -d '"'; }
end() {
  root=\${1%/*}
  id=\${1##*/}
  config="$data/containers/$id/config.v2.json"
  pid=$(says | cut -d ' ' -f 2)
  if runs; then
    echo "kovo: ending container $id, which the last Docker left running"
    signal=$(setting StopSignal)
    seconds=$(setting StopTimeout)
    case $seconds in '' | null) seconds=${DOCKER_DEFAULT_SECONDS} ;; esac
    runc kill "$id" "\${signal:-SIGTERM}"
    # A paused one gets the signal once it goes on.
    case $(says) in 'paused '*) runc resume "$id" ;; esac
    waited=0
    while runs; do
      [ "$waited" -ne "$seconds" ] || runc kill "$id" SIGKILL
      sleep 1
      waited=$((waited + 1))
    done
  fi
  runc delete "$id"
}
for state in ${STATES.map(folder => `"$XDG_RUNTIME_DIR/${folder}"/*/state.json`).join(' ')}; do
  grep -qF -e ${shQuote(`/${LAB_SLICE}/`)} -e "$data/containers/" -e "$data/buildkit/" "$state" 2>/dev/null || continue
  end "\${state%/state.json}" &
done
wait
! engine_runs || exit 0
for shim in /proc/[0-9]*/exe; do
  [ "$shim" -ef ${shQuote(join(p.bin, 'containerd-shim-runc-v2'))} ] || continue
  pid=\${shim%/exe}
  # The shell's own \`kill\`: a small Linux has no program of that name. One that has ended meanwhile is no failure.
  kill -KILL "\${pid#/proc/}" 2>/dev/null || :
done
`

/** Write the script, unless it is there as it is now. @param {RuntimeCtx} ctx */
export async function writeLeftScript(ctx) {
  const p = linuxPaths(ctx.homedir)
  const text = leftContainersScript(p)
  if ((await readOrNull(ctx, p.leftScript)) === text) return
  await ctx.fs.mkdir(p.bin, { recursive: true })
  await writeScript(ctx, p.leftScript, text)
}

/**
 * The same before a start of the engine without systemd. It takes as long as the stop times of those containers.
 * @param {RuntimeCtx} ctx @param {string} xdg the runtime dir the engine gets
 */
export async function endLeftContainers(ctx, xdg) {
  const states = await Promise.all(STATES.map(folder => listDir(ctx, join(xdg, folder))))
  if (states.flat().length === 0) return
  ctx.notice({ kind: 'progress', label: "ending what Kovo's last Docker left running", step: 0, total: null })
  const env = { ...ctx.env, PATH: systemPath(ctx), XDG_RUNTIME_DIR: xdg }
  const { stdout, stderr } = await ctx.exec(linuxPaths(ctx.homedir).leftScript, [], { env })
  for (const line of `${stdout}\n${stderr}`.split('\n').filter(Boolean)) ctx.log(`linux runtime: ${line}`)
}

/** Did a container not start because runc still has the one from before? @param {string} text docker's output */
export const isLeftContainer = text => /runc create failed: container with given ID already exists/i.test(text)
