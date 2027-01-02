/**
 * Memory cap for the agy and codex sessions (dispatch-agy-spawn.mts, dispatch-codex.mjs), and for a kernel review's
 * host repro gate (kernel-review-repro-gate-cli.mts) and each repro it runs (kernel-review-dispatch-process.mts). One
 * reviewer's inline script once took 53 GB of RAM and 23 GB of swap.
 *
 * The caps are dispatch-worker's own: a transient `systemd-run --user --scope` with MemoryMax (host-sized default,
 * `KOVO_WORKER_MEM_MAX` overrides, `KOVO_WORKER_MEM_CAP=0` turns it off, off under `node --test`) and no swap, plus
 * `NODE_OPTIONS=--max-old-space-size` (a smaller explicit value is kept). A host without a usable user scope gets the
 * heap cap only, and says so once. `systemd-run --scope` execs in place: pid, signals, stdio and cwd are the child's.
 *
 * `cappedRunSh` is the same cap as shell text, for a command on a node whose checkout may predate this file.
 */
import { randomBytes } from 'node:crypto'
import { totalmem } from 'node:os'
import {
  resolveCgroupMemoryMax,
  TSC_HEAP_FRACTION,
  TSC_HEAP_MAX_MB,
  TSC_HEAP_MIN_MB,
} from './cgroup-memcap.mts'
import { resolveWorkerHeap } from './dispatch-safeguards.mts'
import { resolveDispatchMemCapConfig } from './dispatch-worker-options.mts'
import { SCOPE_WITHOUT_BUS_ARG, sessionBusSh, withSessionBus } from './session-bus-env.mts'
import {
  createMemCap,
  DEFAULT_WORKER_MEM_MAX,
  HIGH_RAM_HOST_BYTES,
  HIGH_RAM_WORKER_MEM_MAX,
  makeSystemRunner,
  OOM_EXIT_CODE,
  parseMemSize,
  UNIT_PREFIX,
  WORKERS_SLICE,
} from './worker-memcap.mjs'

interface Invocation {
  readonly command: string
  readonly args: readonly string[]
  readonly env: NodeJS.ProcessEnv
}
/**
 * What the kernel's kill at the cap ends. `command`: only the process that took the memory (systemd `OOMPolicy=continue`),
 * so a reviewer whose script ran away lives on and can still give its verdict. `scope`: everything in the scope.
 */
type CapKills = 'command' | 'scope'
export interface CappedInvocation {
  readonly command: string
  readonly args: string[]
  readonly env: NodeJS.ProcessEnv
  /** Samples the scope's memory peak from now on (for a child the caller awaits asynchronously). */
  track(): void
  /** Call once the child is over: `oom:MemoryMax=<cap>:<evidence>` when the cap killed it or a command of it, else null. */
  finish(exit: { exitCode: number | null; signal: NodeJS.Signals | null }): string | null
}

/**
 * `systemd-run` expands `${VAR}` in the command's arguments by default: a prompt or path must arrive verbatim. It would
 * also log the whole command line (the prompt) as the unit's description.
 */
const verbatimArgs = (description: string) => [
  '--expand-environment=no',
  `--description=${description}`,
]

const heapOnlyWarning = (role: string, reason: string) =>
  `[child-mem-cap] warning: no systemd user scope (${reason}); ${role} runs with the Node heap cap only`

let warned = false
function warnHeapOnly(role: string, reason: string): void {
  if (warned) return
  warned = true
  process.stderr.write(`${heapOnlyWarning(role, reason)}\n`)
}

/**
 * `inv` under the cap. `hostEnv` is this host's environment (cap settings, session bus); `inv.env` is what the child may
 * see, which can be much less. Throws on an invalid `KOVO_WORKER_MEM_MAX`.
 */
export function capInvocation(
  inv: Invocation,
  {
    role,
    cwd,
    hostEnv,
    capKills,
  }: { role: string; cwd: string; hostEnv: NodeJS.ProcessEnv; capKills: CapKills },
): CappedInvocation {
  const run = makeSystemRunner(hostEnv)
  const cap = createMemCap({
    config: resolveDispatchMemCapConfig({}, hostEnv),
    env: hostEnv,
    run,
    worktree: cwd,
    apply: false, // the shared slice is dispatch-worker's to size
    cgroupRoot: hostEnv.KOVO_CGROUP_ROOT?.trim(),
  })
  const { config } = cap
  const oomPolicy = capKills === 'command' ? ['-p', 'OOMPolicy=continue'] : []
  const memMaxBytes = config.memMaxBytes ?? totalmem()
  let reason = cap.reason
  if (cap.enabled) {
    // The bus can answer where a scope is still refused; a refusal later would read as the child's own exit.
    const scope = ['--user', '--scope', '-q', '--collect', `--slice=${config.slice}`]
    const props = ['-p', `MemoryMax=${memMaxBytes}`, '-p', 'MemorySwapMax=0', ...oomPolicy]
    const probe = run('systemd-run', [...scope, ...verbatimArgs('probe'), ...props, '--', 'true'])
    if (probe.status !== 0)
      reason = `unavailable:systemd-run-scope:${probe.error?.message ?? `exit-${probe.status}`}`
  }
  const scoped = reason === null
  if (reason?.startsWith('unavailable:')) warnHeapOnly(role, reason)
  const heap = resolveWorkerHeap({
    memCap: {
      enabled: scoped,
      config: { memMaxBytes, sliceMaxBytes: config.sliceMaxBytes ?? memMaxBytes },
    },
    env: inv.env,
    hostTotalBytes: totalmem(),
    readCgroupLimit: () => resolveCgroupMemoryMax({ env: hostEnv }),
  })
  const env: NodeJS.ProcessEnv = { ...inv.env, ...heap.env }
  if (!scoped)
    return {
      command: inv.command,
      args: [...inv.args],
      env,
      track: () => {},
      finish: () => null,
    }

  // systemd-run finds the user manager through these. The scope turns the bus off again for the child; a runtime dir
  // the child was not given is taken back by `env -u`.
  const { DBUS_SESSION_BUS_ADDRESS: bus, XDG_RUNTIME_DIR: runtimeDir } = withSessionBus(hostEnv)
  const lent = runtimeDir !== undefined && env.XDG_RUNTIME_DIR === undefined
  const inner = {
    command: lent ? 'env' : inv.command,
    args: lent ? ['-u', 'XDG_RUNTIME_DIR', inv.command, ...inv.args] : [...inv.args],
    env: {
      ...env,
      ...(bus === undefined ? {} : { DBUS_SESSION_BUS_ADDRESS: bus }),
      ...(lent ? { XDG_RUNTIME_DIR: runtimeDir } : {}),
    },
  }
  // Two children of one process in the same second need two units.
  const { inv: outer, scope } = cap.wrap(inner, `${role}-${randomBytes(3).toString('hex')}`)
  return {
    command: outer.command,
    args: [...verbatimArgs(role), ...oomPolicy, ...outer.args],
    env: outer.env,
    track: () => scope?.tracker.start(),
    finish: exit => {
      const { oom, evidence } = cap.finish(scope, exit)
      // systemd names no result for a scope that outlived the kill: the cgroup's own count does.
      const why = oom ? evidence : scope?.tracker.oomKills ? 'events:oom_kill' : null
      return why === null ? null : `oom:MemoryMax=${config.memMax}:${why}`
    },
  }
}

/**
 * Defines the bash function `kovo_mem_capped <role> <command> [args...]`: `capInvocation` for a node that may not have
 * this file. It needs nothing from the checkout it runs in, and reads the node's own RAM and `KOVO_WORKER_MEM_*`.
 * Stdio and the exit code are the command's. A cap kill is named on stderr and turns a failure into exit 137; a command
 * that lost only a child to the cap and still exited 0 keeps its 0, for its answer stands. The scope of the command
 * itself is not `--collect`ed (only the probe is): systemd would drop `Result=oom-kill` with the unit before it is read,
 * so the function resets the unit itself.
 */
export const cappedRunSh = (): string => `${sessionBusSh()}
kovo_mem_capped() (
  role="$1"; shift
  host="$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo 2>/dev/null)"
  host=$(( \${host:-0} * 1024 ))
  cap=${DEFAULT_WORKER_MEM_MAX} bytes=${parseMemSize(DEFAULT_WORKER_MEM_MAX)}
  if [ "$host" -ge ${HIGH_RAM_HOST_BYTES} ]; then
    cap=${HIGH_RAM_WORKER_MEM_MAX} bytes=${parseMemSize(HIGH_RAM_WORKER_MEM_MAX)}
  fi
  if [ -n "\${KOVO_WORKER_MEM_MAX:-}" ]; then
    cap="$(printf '%s' "$KOVO_WORKER_MEM_MAX" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')"
    bytes="$(printf '%s' "$cap" | sed -E 's/I?B$//' | LC_ALL=C numfmt --from=iec 2>/dev/null)"
  fi
  case "$bytes" in
    '' | 0 | *[!0-9]*) echo "[child-mem-cap] invalid KOVO_WORKER_MEM_MAX '$cap'" >&2; exit 2 ;;
  esac
  limit="$bytes"
  if [ "$host" -gt 0 ] && [ "$host" -lt "$limit" ]; then limit="$host"; fi
  heap=$(( limit / 1048576 * ${Math.round(TSC_HEAP_FRACTION * 100)} / 100 ))
  if [ "$heap" -lt ${TSC_HEAP_MIN_MB} ]; then heap=${TSC_HEAP_MIN_MB}; fi
  if [ "$heap" -gt ${TSC_HEAP_MAX_MB} ]; then heap=${TSC_HEAP_MAX_MB}; fi
  flag='(^|[[:space:]])(--max-old-space-size(=|[[:space:]]+)([0-9]+))([[:space:]]|$)'
  if ! [[ "\${NODE_OPTIONS:-}" =~ $flag ]]; then
    NODE_OPTIONS="\${NODE_OPTIONS:+$NODE_OPTIONS }--max-old-space-size=$heap"
  elif [ "\${BASH_REMATCH[4]}" -gt "$heap" ]; then
    NODE_OPTIONS="\${NODE_OPTIONS/"\${BASH_REMATCH[2]}"/--max-old-space-size=$heap}"
  fi
  export NODE_OPTIONS
  case "$(printf '%s' "\${KOVO_WORKER_MEM_CAP:-}" | tr '[:upper:]' '[:lower:]')" in
    0 | false | off | no) "$@"; exit $? ;;
  esac
  if [ -n "\${NODE_TEST_CONTEXT:-}" ] && [ "\${KOVO_WORKER_MEM_CAP:-}" != 1 ]; then "$@"; exit $?; fi
  # The calls to the user manager have the session bus, the command has not.
  session_bus_off; session_bus_on
  if [ -z "\${XDG_RUNTIME_DIR:-}" ] && [ -d "/run/user/$(id -u)" ]; then
    export XDG_RUNTIME_DIR="/run/user/$(id -u)"
  fi
  scope=(systemd-run --user --scope -q --slice=${WORKERS_SLICE} -p "MemoryMax=$bytes" -p MemorySwapMax=0)
  scope+=(${verbatimArgs('"$role"').join(' ')})
  if ! why="$(timeout 10 "\${scope[@]}" --collect -- true 2>&1)"; then
    why="$(printf '%s' "$why" | tr '\\n' ' ')"
    echo "${heapOnlyWarning('$role', 'unavailable:systemd-run-scope:${why:-failed}')}" >&2
    session_bus_off
    "$@"; exit $?
  fi
  unit="${UNIT_PREFIX}$role-$(date +%s)-$$-$RANDOM.scope"
  "\${scope[@]}" "--unit=$unit" ${SCOPE_WITHOUT_BUS_ARG} -- "$@"
  rc=$?
  result="$(timeout 10 systemctl --user show "$unit" -p Result 2>/dev/null)"
  timeout 10 systemctl --user reset-failed "$unit" >/dev/null 2>&1
  case "$result" in
    *Result=oom-kill*)
      echo "[child-mem-cap] $role oom:MemoryMax=$cap:result:oom-kill (exit was $rc)" >&2
      if [ "$rc" -ne 0 ]; then rc=${OOM_EXIT_CODE}; fi ;;
  esac
  exit "$rc"
)`
