/**
 * A docker program for the tests of a stop during a start, in `sh` and with next to no process of its own: Kovo and its scripts call it
 * hundreds of times, and a program in Node would cost a start of Node each time. It answers as `fake-lab-docker.mjs` does.
 *
 * A container is a folder `containers/<id>` with a file for each fact, so a start and a stop that run at once never undo each other:
 * `project`, `restart`, `swap`, `missing` (a network that Docker does not have) and, while it runs, `running`.
 */
import { spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { THE_TEST_RUNS } from './spawn-async.ts'

/**
 * Shell functions of a program that waits for the test. `held <name>` says so in the file `$2` and then waits until the test clears
 * the gate, without a process and without polling: it reads a named pipe that only the test has open, so the end of the test, however it
 * ends, ends the wait too. Then it is false. The first open is for both ways and never blocks; with it there, neither does the second.
 * Files 3 to 5 only: the scripts of Kovo have their locks in 6 to 9, and what they run inherits those.
 */
export const heldIn = (dir: string): string => `held() {
  [ -p '${dir}/'"$1" ] || return 0
  exec 5<>'${dir}/'"$1" 4<'${dir}/'"$1" 5>&-
  : >'${dir}/'"$2"
  read -r _ <&4
  exec 4<&-
  [ -e '${dir}/'"$1.cleared" ] && ${THE_TEST_RUNS}
}`

/** The gates of a test in `dir`: a program stops at one that is set until the test clears it. */
export function gatesIn(dir: string) {
  const open = new Map<string, number>()
  const clear = (name: string): void => {
    const pipe = open.get(name)
    if (pipe === undefined) throw new Error(`the gate ${name} is not set`)
    open.delete(name)
    writeFileSync(join(dir, `${name}.cleared`), '')
    closeSync(pipe)
  }
  return {
    set(name: string): void {
      const [file, made] = [join(dir, name), join(dir, `${name}.new`)]
      const { status, stderr } = spawnSync('mkfifo', [made], { encoding: 'utf8' })
      if (status !== 0) throw new Error(`mkfifo ${name}: ${stderr}`)
      open.set(name, openSync(made, 'r+'))
      // A program finds the gate only once the test has it open.
      renameSync(made, file)
    },
    clear,
    clearAll: (): void => [...open.keys()].forEach(clear),
  }
}

/**
 * The docker program of `dir`. The container x does not start while there is a file `broken-x`, and its start stops at the gate
 * `slow-x`. As in Docker, one with a swap limit alone or with a network that is not there is refused.
 */
export const labDocker = (dir: string): string => `#!/bin/sh
all='${dir}/containers'
nl='
'
${heldIn(dir)}
# The first line of the file $1 of the container $id, or nothing.
fact() { fact=; [ ! -e "$all/$id/$1" ] || read -r fact <"$all/$id/$1" || :; }
unexpected() { echo "unexpected docker $*" >&2; exit 1; }
case "$1 $2 $4" in 'ps -aq id='*) echo "\${4#id=}"; exit ;; esac
case $1 in
  stop) ;;
  start)
    shift
    code=0
    for id; do
      [ ! -e "${dir}/broken-$id" ] || { echo 'port is already allocated' >&2; code=1; continue; }
      held "slow-$id" waits || { rm -rf '${dir}'; exit 1; }
      [ -d "$all/$id" ] || continue
      fact swap
      [ "\${fact:-0}" -le 0 ] || { echo 'You should always set the Memory limit when using Memoryswap limit, see usage' >&2; continue; }
      fact missing
      [ -z "$fact" ] || { echo "network $fact not found" >&2; continue; }
      : >"$all/$id/running"
    done
    exit $code
    ;;
  ps)
    stopped= quiet= names= ids= project=
    case $2 in -a | -aq) stopped=1 ;; esac
    for arg; do
      case $arg in
        -q | -aq) quiet=1 ;;
        *'{{.Names}}') names=1 ;;
        id=*) ids="$ids \${arg#id=} " ;;
        label=*=*) [ -n "$project" ] || project=\${arg#label=*=} ;;
      esac
    done
    out=
    for folder in "$all"/*/; do
      folder=\${folder%/}
      id=\${folder##*/}
      [ -n "$stopped" ] || [ -e "$folder/running" ] || continue
      case $ids in '' | *" $id "*) ;; *) continue ;; esac
      fact project
      [ -d "$folder" ] || continue
      [ -z "$project" ] || [ "$fact" = "$project" ] || continue
      line=$fact\${names:+ $fact-$id-1}
      [ -z "$quiet" ] || line=$id
      out=$out\${out:+$nl}$line
    done
    echo "$out"
    ;;
  container | inspect)
    kind=$1
    [ "$kind" = inspect ] || { [ "$2" = inspect ] || unexpected "$@"; shift; }
    format=$3
    shift 3
    for id; do
      [ -d "$all/$id" ] || continue
      fact restart
      restart=$fact
      case $kind/$format in
        container/*)
          status=exited
          [ ! -e "$all/$id/running" ] || status=running
          fact swap
          swap=\${fact:-0}
          fact missing
          missing=
          [ -z "$fact" ] || missing=',"'"$fact"'":{"NetworkID":""}'
          policy='{"Name":"'"$restart"'","MaximumRetryCount":0}'
          state='{"Status":"'$status'","ExitCode":0,"Error":"","StartedAt":"2026-01-01T00:00:00Z"}'
          networks='{"bridge":{"NetworkID":"n1"}'"$missing"'}'
          rest='"memory":0,"swap":'"$swap"',"mode":"bridge","networks":'"$networks"
          echo '{"id":"'"$id"'","policy":'"$policy"',"state":'"$state"",$rest}"
          ;;
        'inspect/{{json .Config.StopTimeout}}') echo null ;;
        'inspect/{{or .HostConfig.RestartPolicy.Name "no"}} '*) fact project; echo "$restart $fact app $id" ;;
        *) unexpected "$kind" "$format" ;;
      esac
    done
    ;;
  update)
    case $2 in --restart) name=restart ;; --memory-swap) name=swap ;; *) unexpected "$@" ;; esac
    value=$3
    shift 3
    for id; do [ ! -d "$all/$id" ] || echo "$value" >"$all/$id/$name"; done
    ;;
  network)
    verb=$2
    while [ $# -gt 2 ]; do shift; done
    id=$2
    # Docker takes the name of a network it does not have, for a container that does not run.
    [ -d "$all/$id" ] && [ ! -e "$all/$id/running" ] || { echo "network $1 not found" >&2; exit 1; }
    case $verb in
      connect) echo "$1" >"$all/$id/missing" ;;
      disconnect) : >"$all/$id/missing" ;;
      *) unexpected network "$verb" ;;
    esac
    ;;
  compose)
    [ "$2 $4 $#" = '-p stop 4' ] || unexpected "$@"
    # An "rm" for each lab, and not for each container.
    project=$3
    set --
    for folder in "$all"/*/; do
      id=\${folder%/}
      id=\${id##*/}
      fact project
      [ "$fact" != "$project" ] || set -- "$@" "$all/$id/running"
    done
    rm -f "$@"
    ;;
  *) unexpected "$@" ;;
esac
`

/** The containers of the docker program of `dir`, none of which runs at first. `labOf`: the lab of each, by its id. */
export function containersIn(dir: string, labOf: Readonly<Record<string, string>>) {
  const all = join(dir, 'containers')
  for (const [id, project] of Object.entries(labOf)) {
    mkdirSync(join(all, id), { recursive: true })
    writeFileSync(join(all, id, 'project'), `${project}\n`)
    writeFileSync(join(all, id, 'restart'), 'unless-stopped\n')
  }
  const ids = (): string[] => readdirSync(all).sort()
  return {
    ids,
    running: (): string[] => ids().filter(id => existsSync(join(all, id, 'running'))),
    remove: (gone: readonly string[]): void => {
      for (const id of ids()) if (gone.includes(id)) rmSync(join(all, id), { recursive: true })
    },
  }
}
