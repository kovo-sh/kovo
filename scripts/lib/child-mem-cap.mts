/**
 * Memory cap for the agy and codex sessions (dispatch-agy-spawn.mts, dispatch-codex.mjs), and for a kernel review's
 * host repro gate (kernel-review-repro-gate-cli.mts) and each repro it runs (kernel-review-dispatch-process.mts). One
 * reviewer's inline script once took 53 GB of RAM and 23 GB of swap.
 *
 * The caps are dispatch-worker's own: a transient `systemd-run --user --scope` with MemoryMax (host-sized default,
 * `KOVO_WORKER_MEM_MAX` overrides, `KOVO_WORKER_MEM_CAP=0` turns it off, off under `node --test`) and no swap, plus
 * `NODE_OPTIONS=--max-old-space-size` (a smaller explicit value is kept). A host without a usable user scope gets the
 * heap cap only, and says so once. `systemd-run --scope` execs in place: pid, signals, stdio and cwd are the child's.
 */
import { randomBytes } from 'node:crypto'
import { totalmem } from 'node:os'
import { resolveCgroupMemoryMax } from './cgroup-memcap.mts'
import { resolveWorkerHeap } from './dispatch-safeguards.mts'
import { resolveDispatchMemCapConfig } from './dispatch-worker-options.mts'
import { withSessionBus } from './session-bus-env.mts'
import { createMemCap, makeSystemRunner } from './worker-memcap.mjs'

interface Invocation {
  readonly command: string
  readonly args: readonly string[]
  readonly env: NodeJS.ProcessEnv
}
export interface CappedInvocation {
  readonly command: string
  readonly args: string[]
  readonly env: NodeJS.ProcessEnv
  /** Samples the scope's memory peak from now on (for a child the caller awaits asynchronously). */
  track(): void
  /** Call once the child is over: `oom:MemoryMax=<cap>:<evidence>` when the cap killed it, else null. */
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

let warned = false
function warnHeapOnly(role: string, reason: string): void {
  if (warned) return
  warned = true
  process.stderr.write(
    `[child-mem-cap] warning: no systemd user scope (${reason}); ${role} runs with the Node heap cap only\n`,
  )
}

/**
 * `inv` under the cap. `hostEnv` is this host's environment (cap settings, session bus); `inv.env` is what the child may
 * see, which can be much less. Throws on an invalid `KOVO_WORKER_MEM_MAX`.
 */
export function capInvocation(
  inv: Invocation,
  { role, cwd, hostEnv }: { role: string; cwd: string; hostEnv: NodeJS.ProcessEnv },
): CappedInvocation {
  const run = makeSystemRunner(hostEnv)
  const cap = createMemCap({
    config: resolveDispatchMemCapConfig({}, hostEnv),
    env: hostEnv,
    run,
    worktree: cwd,
    apply: false, // the shared slice is dispatch-worker's to size
  })
  const { config } = cap
  const memMaxBytes = config.memMaxBytes ?? totalmem()
  let reason = cap.reason
  if (cap.enabled) {
    // The bus can answer where a scope is still refused; a refusal later would read as the child's own exit.
    const scope = ['--user', '--scope', '-q', '--collect', `--slice=${config.slice}`]
    const props = ['-p', `MemoryMax=${memMaxBytes}`, '-p', 'MemorySwapMax=0']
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
    args: [...verbatimArgs(role), ...outer.args],
    env: outer.env,
    track: () => scope?.tracker.start(),
    finish: exit => {
      const { oom, evidence } = cap.finish(scope, exit)
      return oom ? `oom:MemoryMax=${config.memMax}:${evidence}` : null
    },
  }
}
