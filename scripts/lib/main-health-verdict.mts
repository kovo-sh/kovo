/**
 * The ONE main-health verdict: "is main red, and which failures are main's?" for every dispatch red-main path (the
 * DAG red-main wait `waitRedMainThenRemerge` -> `recheckDeferredBranch`, the auto-repair hold `repairMergeFailedRow`
 * -> `redMainHold`, and the lock attribution `attributeLockedBounce`).
 *
 * Failure class: four call sites each decided red-main their own way (a sync main-alone probe on the dispatcher's
 * event loop, a per-node `mainProbeBySha` cache with unbounded concurrent whole-tree probes, a fault replayed as a
 * final red, a lock `failed_tests` list cut to 12 and read as complete). One async primitive now owns it:
 * - keyed by the main sha (resolved by an async `git rev-parse`, never on the loop), SINGLE-FLIGHT: concurrent callers
 *   for the same sha share one probe (one whole-tree typecheck per sha, however many DAG nodes wait);
 * - a closed union `green | red { failedTests } | fault { transient }`: only `green` / `red` (a pure function of the
 *   tree) are cached per sha; a `fault` is never cached, so the next ask re-probes;
 * - the main-alone probe (kovo-dispatch-main-alone-probe.mts) runs ONLY here, in an async child off the loop
 *   (tests/main-health-verdict-single-path.test.ts fails any other `scripts/**` caller).
 */
import type { ChildProcess } from 'node:child_process'
import { spawnCollect } from './kovo-dispatch-merge-spawn.mts'
import { REPAIR_BASE_REF } from './kovo-dispatch-repair-brief.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { namedReds, parseRedLock } from './merge-train-red-lock.mts'

/**
 * The main-alone probe's wire verdict (kovo-dispatch-main-alone-probe.mts): `green` / `red` are verdicts on the tree at
 * `main`; `fault` is a probe infra fault (main unresolved, no scratch worktree, an inconclusive / throwing / crashed
 * run); `host-deps` is a host-dependency gap (neither red nor green).
 */
export type MainAloneVerdict =
  | { readonly kind: 'green'; readonly main: string }
  | { readonly kind: 'red'; readonly main: string; readonly why: string }
  | { readonly kind: 'fault'; readonly main: string; readonly why: string }
  | { readonly kind: 'host-deps'; readonly main: string; readonly detail: string }
export type MainAloneProbe = () => Promise<MainAloneVerdict>

/**
 * The main-health verdict. `red.failedTests` is the COMPLETE list of failing files main alone reports (a lock's
 * red and held tests, uncapped; empty for a whole-tree typecheck / static red, which names no test). `fault.transient`:
 * true = an infra fault, re-probed on the next ask (unknown = red for this ask, never a final verdict); false = a
 * host-dependency gap (install the host deps: never red, never green, never an LLM repair).
 */
export type MainHealthVerdict =
  | { readonly kind: 'green'; readonly main: string }
  | {
      readonly kind: 'red'
      readonly main: string
      readonly why: string
      readonly failedTests: readonly string[]
    }
  | {
      readonly kind: 'fault'
      readonly main: string
      readonly why: string
      readonly transient: true
    }
  | {
      readonly kind: 'fault'
      readonly main: string
      readonly why: string
      readonly transient: false
    }
export type MainHealth = () => Promise<MainHealthVerdict>
type TreeVerdict = Extract<MainHealthVerdict, { kind: 'green' | 'red' }>

const transientFault = (main: string, why: string): MainHealthVerdict => ({
  kind: 'fault',
  main,
  why,
  transient: true,
})

function fromMainAlone(v: MainAloneVerdict): MainHealthVerdict {
  switch (v.kind) {
    case 'green':
      return v
    case 'red':
      return { kind: 'red', main: v.main, why: v.why, failedTests: [] }
    case 'fault':
      return transientFault(v.main, v.why)
    case 'host-deps':
      return { kind: 'fault', main: v.main, why: v.detail, transient: false }
    default:
      return assertNever(v)
  }
}

/** A verdict on the tree itself (cacheable per sha); a fault of either kind is re-probed. */
function treeVerdict(v: MainHealthVerdict): TreeVerdict | null {
  switch (v.kind) {
    case 'green':
    case 'red':
      return v.main ? v : null
    case 'fault':
      return null
    default:
      return assertNever(v)
  }
}

/** The per-repo single-flight state: the last tree verdict, plus one pending probe per sha (dropped on settle). */
interface ShaSlot {
  cached: TreeVerdict | null
  readonly inflight: Map<string, Promise<MainHealthVerdict>>
}
const newSlot = (): ShaSlot => ({ cached: null, inflight: new Map() })

async function verdictAt(
  slot: ShaSlot,
  mainSha: () => Promise<string>,
  probe: MainAloneProbe,
): Promise<MainHealthVerdict> {
  const sha = await mainSha()
  if (!sha) return transientFault('', `${REPAIR_BASE_REF} unresolved`)
  if (slot.cached?.main === sha) return slot.cached
  const pending = slot.inflight.get(sha)
  if (pending) return pending
  const run = probe()
    .then(fromMainAlone, err =>
      transientFault(sha, `probe failed: ${err instanceof Error ? err.message : String(err)}`),
    )
    .then(v => {
      const tree = treeVerdict(v)
      if (tree) slot.cached = tree
      return v
    })
    .finally(() => slot.inflight.delete(sha))
  slot.inflight.set(sha, run)
  return run
}

/**
 * The primitive over an explicit sha resolver and probe (a fresh slot: its own cache and single-flight). The
 * dispatcher uses the per-repo shared instance (`sharedMainHealth`); this seam drives the same state machine.
 */
export function mainProbeBySha(mainSha: () => string, probe: MainAloneProbe): MainHealth {
  const slot = newSlot()
  return () => verdictAt(slot, async () => mainSha(), probe)
}

/** Physical ceiling of one `git rev-parse` stdout (a sha line). */
const REV_PARSE_OUTPUT_BYTES = 1 << 16

/** The `refs/heads/main` commit by an async `git rev-parse` ('' = unresolved, a transient fault for the caller). */
async function mainShaOffLoop(repoRoot: string, env: NodeJS.ProcessEnv): Promise<string> {
  const ref = `refs/heads/${REPAIR_BASE_REF}^{commit}`
  const r = await spawnCollect('git', ['rev-parse', '--verify', '-q', ref], {
    cwd: repoRoot,
    env,
    maxBuffer: REV_PARSE_OUTPUT_BYTES,
  })
  return r.status === 0 && !r.error ? r.stdout.trim() : ''
}

export interface MainHealthInput {
  readonly repoRoot: string
  readonly env: NodeJS.ProcessEnv
  /** Warm tsc build info seeding the probe's scratch typecheck (undefined = cold). */
  readonly warmBuildInfo: string | undefined
  readonly say: (line: string) => void
  /** The caller's abort set: the probe child is in it while it runs (an abort group-kills it). */
  readonly abort: { readonly children: Set<ChildProcess> }
}

/** One slot per repo for the dispatcher process (one entry per dispatched repo; each holds <= 1 tree verdict). */
const SHARED = new Map<string, ShaSlot>()

/**
 * Main health of `repoRoot` from the shared per-repo slot: every DAG node's red-main wait and every auto-repair hold
 * of this dispatcher join one probe per main sha. A joiner reads the first caller's probe (its log lines go to that
 * caller's `say`; its abort kills the child, which is then a never-cached fault re-probed on the next ask).
 */
export function sharedMainHealth(input: MainHealthInput): Promise<MainHealthVerdict> {
  const { repoRoot, env, warmBuildInfo, say, abort } = input
  let slot = SHARED.get(repoRoot)
  if (!slot) SHARED.set(repoRoot, (slot = newSlot()))
  // Loaded on first probe: the lock readers (kovo-dispatch-red-main.mts) never pull the whole-tree check graph.
  const probe = async () => {
    const { probeMainAloneOffLoop } = await import('./kovo-dispatch-main-alone-probe.mts')
    return probeMainAloneOffLoop({ repoRoot, env, warmBuildInfo, say, abort })
  }
  return verdictAt(slot, () => mainShaOffLoop(repoRoot, env), probe)
}

/**
 * A held `main-red.lock` as a main-health `red` verdict: `failedTests` is every test the lock names (the writers store
 * them uncapped; only human renders cap). Attribution reads this list, never a rendered line. Held tests count: main failed
 * them and has not passed them since, so a branch failing one waits for main instead of getting a repair of its own.
 */
export function mainHealthFromLock(text: string): TreeVerdict & { readonly kind: 'red' } {
  const lock = parseRedLock(text)
  const str = (v: unknown) => (typeof v === 'string' ? v : '')
  return {
    kind: 'red',
    main: str(lock.sha),
    why: str(lock.reason) || 'main-red.lock held',
    failedTests: namedReds(lock).tests,
  }
}
