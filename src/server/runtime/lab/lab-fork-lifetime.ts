/**
 * The lifetime of one lab fork (`layer: runtime`): everything that touches a fork's containers from the host binds to
 * it, and its teardown ends and awaits all of that before the first removal.
 *
 *   - {@link openForkLifetime}: abort, drain the hooks, reap; a reap that left something behind can be tried again.
 *   - {@link forkBoundExecutor}: the one-shot DB calls of a fork's snapshot port, ended with the fork.
 *   - {@link readForkVitality}: whether the fork's containers run, read before a fork that idled is used.
 */
import type { LabForkId } from '../../../shared/brands.ts'
import { textOf } from '../../core/ids/lab-ids.ts'
import { FORWARDER_CLOSE_GRACE_MS } from '../sandbox/container-supervisor-reaper.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { withLabContainerExitDiagnostics } from './lab-container-exit-diagnostics.ts'
import { containerGone } from './lab-engine-list.ts'
import type {
  ForkLifetime,
  ForkLifetimeScope,
  ForkReapOutcome,
  ForkTeardownHook,
  ForkVitality,
} from './lab-fork-pool-types.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { settledWithin } from './until-aborted.ts'

export const errDetail = (err: unknown): string =>
  err instanceof Error ? err.message : String(err)

/** Hold `work` in `held` until it settles, whatever its outcome (its own owner reads that). */
export function hold(held: Set<Promise<void>>, work: Promise<unknown>): void {
  const settled: Promise<void> = work.then(
    () => void held.delete(settled),
    () => void held.delete(settled),
  )
  held.add(settled)
}

/** The lifetime of one fork whose resources `reap` removes (a thrown reap removed nothing it can vouch for). */
export function openForkLifetime(
  forkId: LabForkId,
  reap: () => Promise<ForkReapOutcome>,
): ForkLifetimeScope {
  const abort = new AbortController()
  const hooks: ForkTeardownHook[] = []
  const draining = new Set<Promise<void>>()
  const faults: unknown[] = []
  let closing: Promise<ForkReapOutcome> | null = null
  const drain = (hook: ForkTeardownHook): void =>
    hold(
      draining,
      (async () => hook())().catch((error: unknown) => void faults.push(error)),
    )
  const attempt = async (): Promise<ForkReapOutcome> => {
    abort.abort(new Error(`lab fork ${forkId} is being torn down`))
    for (const hook of hooks.splice(0)) drain(hook)
    while (draining.size > 0) await Promise.all([...draining])
    const outcome = await reap().catch((error: unknown): ForkReapOutcome => ({
      kind: 'retained',
      remaining: [textOf(forkId)],
      errors: [error],
    }))
    if (outcome.kind === 'gone') return { kind: 'gone', faults: [...faults, ...outcome.faults] }
    closing = null // the next close reaps again
    return { ...outcome, errors: [...faults, ...outcome.errors] }
  }
  return {
    signal: abort.signal,
    onBeforeTeardown: hook => void (abort.signal.aborted ? drain(hook) : hooks.push(hook)),
    close: () => (closing ??= attempt()),
  }
}

/**
 * Whether every one of a fork's `containers` runs now. A daemon error or an abort answers nothing and rejects. The
 * detail of one that stopped carries its exit diagnostics, read here because the caller removes it next.
 */
export async function readForkVitality(
  docker: DockerRunner,
  containers: readonly string[],
  signal: AbortSignal,
): Promise<ForkVitality> {
  const format = '{{.Name}}\t{{.State.Status}}'
  let out: string
  try {
    out = await docker(
      ['inspect', '--type', 'container', '--format', format, ...containers],
      signal,
    )
  } catch (error) {
    if (!containerGone(error)) throw error
    const detail = errDetail(error)
    const container = containers.find(name => detail.includes(name)) ?? containers.join(', ')
    return { kind: 'dead', container, detail }
  }
  const status = new Map<string, string>()
  for (const line of out.split('\n')) {
    const [name = '', state = ''] = line.trim().split('\t')
    status.set(name.startsWith('/') ? name.slice(1) : name, state)
  }
  for (const container of containers) {
    const state = status.get(container)
    if (state === undefined) throw new Error(`docker inspect did not answer for ${container}`)
    if (state === 'running') continue
    const bound: DockerRunner = (args, on, role) =>
      docker(args, on === undefined ? signal : AbortSignal.any([on, signal]), role)
    const stopped = `container is ${state}`
    const { message: detail } = await withLabContainerExitDiagnostics(bound, container, stopped)
    signal.throwIfAborted()
    return { kind: 'dead', container, detail }
  }
  return { kind: 'alive' }
}

/**
 * `exec` for one fork's own databases: every one-shot call ends with the fork's lifetime, and the fork's removal waits
 * for the calls in flight, up to the forwarder grace (an engine client that outlives its kill is a teardown fault).
 */
export function forkBoundExecutor(exec: DbPlantExecutor, lifetime: ForkLifetime): DbPlantExecutor {
  const inflight = new Set<Promise<void>>()
  lifetime.onBeforeTeardown(async () => {
    const drained = await settledWithin(Promise.all([...inflight]), FORWARDER_CLOSE_GRACE_MS)
    if (drained === 'expired')
      throw new Error(
        `${inflight.size} fork DB call(s) still running ${FORWARDER_CLOSE_GRACE_MS} ms after their abort`,
      )
  })
  const held = async <T>(
    signal: AbortSignal,
    start: (signal: AbortSignal) => Promise<T>,
  ): Promise<T> => {
    lifetime.signal.throwIfAborted()
    const call = start(AbortSignal.any([signal, lifetime.signal]))
    hold(inflight, call)
    return call
  }
  return {
    run: (argv, signal) => held(signal, on => exec.run(argv, on)),
    listSqliteFiles: (query, signal) => held(signal, on => exec.listSqliteFiles(query, on)),
    readSession: exec.readSession,
  }
}
