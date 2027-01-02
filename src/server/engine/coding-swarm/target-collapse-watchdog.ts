/**
 * Target surface collapse watchdog (Harness Law #3: an append-only raw host fact, never a gate or cage). It folds every
 * floor send, and every explore-round exchange the live target answered: when >= 3 distinct GET paths a persona saw
 * answer 2xx flip, for that persona, to 3xx / 403 / 404 / 5xx after an accepted (2xx / 3xx) non-GET exchange, it
 * attributes the mutation the most flips straddle: a structural wire transition, never a route, framework or wordlist
 * read. In-memory, run-scoped state.
 */
import { isStrictSafeMethod } from '../../core/http/crud-methods.ts'
import type { ExploreScriptExchange, KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { RecordedExchange } from './fact-evidence-basis.ts'
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import { UNANCHORED_LEAD, type SwarmBoard } from './swarm-board.ts'

/** One observed exchange (`exchangeId`: `null` when the host stamped none). */
export type CollapseExchange = Pick<
  ExploreScriptExchange,
  'persona' | 'method' | 'path' | 'status'
> & { readonly exchangeId: string | null }
/** An accepted non-GET exchange (query-free path), numbered in observation order. */
export type CollapseMutation = Omit<CollapseExchange, 'status' | 'exchangeId'> & {
  readonly seq: number
}
export interface TargetSurfaceCollapse {
  readonly mutation: CollapseMutation
  /** Distinct query-free paths that answered 2xx before `mutation` and fail after it, in flip order. */
  readonly paths: readonly string[]
  /** The stamped exchanges that show it: the mutation, then each flip. */
  readonly exchanges: readonly CitedExchange[]
}
type CitedExchange = RecordedExchange & { readonly exchangeId: string }
/** An accepted mutation and its exchange (`null`: unstamped). */
interface Trigger {
  readonly mutation: CollapseMutation
  readonly at: CitedExchange | null
}
type Count = (name: string) => void

/** Distinct previously-2xx GET paths that must flip under one mutation before it is a collapse. */
const COLLAPSE_DISTINCT_PATHS = 3
// kovo-cap: render:lane=root_host_facts — paths inlined in the one-line fact; the rest render as `(+N more)` and
// count `target_collapse.paths_truncated` (the count itself is exact).
const COLLAPSE_SAMPLE_PATHS = 5
const isCollapseStatus = (s: number): boolean =>
  (s >= 300 && s < 400) || s === 403 || s === 404 || s >= 500

export function createTargetCollapseWatchdog(
  target: string,
  onCollapse: (c: TargetSurfaceCollapse) => void,
) {
  const origin = new URL(target).origin
  /** Persona+path keys whose latest GET answered 2xx -> the first accepted mutation observed since. */
  const healthy = new Map<string, Trigger | null>()
  const flipped = new Map<
    string,
    { path: string; trigger: Trigger; seq: number; at: CitedExchange | null }
  >()
  let seq = 0
  let emittedSeq = -1
  let current: TargetSurfaceCollapse | null = null
  const settle = (): void => {
    let best: TargetSurfaceCollapse | null = null
    const flips = [...flipped.values()]
    for (const m of new Set(flips.map(f => f.trigger))) {
      const { mutation } = m
      const straddle = flips.filter(
        f => f.trigger.mutation.seq <= mutation.seq && f.seq > mutation.seq,
      )
      const paths = [...new Set(straddle.map(f => f.path))]
      const exchanges = [m.at, ...straddle.map(f => f.at)].filter(at => at !== null)
      if (paths.length > (best?.paths.length ?? 0)) best = { mutation, paths, exchanges }
    }
    current = best !== null && best.paths.length >= COLLAPSE_DISTINCT_PATHS ? best : null
    if (current === null || current.mutation.seq === emittedSeq) return
    emittedSeq = current.mutation.seq // once per attributed mutation
    onCollapse(current)
  }
  const observe = (ex: CollapseExchange): void => {
    seq += 1
    const method = ex.method.toUpperCase()
    if (!URL.canParse(ex.path, target)) return
    const url = new URL(ex.path, target)
    const path = `${url.origin === origin ? '' : url.origin}${url.pathname}`
    const canonical = toCanonicalOrigin(url.origin)
    const at =
      ex.exchangeId === null || canonical === null
        ? null
        : { exchangeId: ex.exchangeId, origin: canonical, op: `${method} ${url.pathname}` }
    if (!isStrictSafeMethod(method) && ex.status >= 200 && ex.status < 400) {
      const m = { mutation: { method, path, persona: ex.persona, seq }, at }
      // A path the mutation itself wrote is no collapse baseline: only collateral paths count.
      for (const [key, trigger] of healthy)
        if (key.endsWith(`\0${path}`)) healthy.delete(key)
        else if (trigger === null) healthy.set(key, m)
      return
    }
    if (method !== 'GET') return
    const key = `${ex.persona}\0${path}`
    if (ex.status >= 200 && ex.status < 300) {
      healthy.set(key, null)
      if (flipped.delete(key)) settle()
      return
    }
    if (!isCollapseStatus(ex.status)) return
    const trigger = healthy.get(key)
    healthy.delete(key)
    if (trigger === undefined || trigger === null) return // never 2xx, or no mutation since
    flipped.set(key, { path, trigger, seq, at })
    settle()
  }
  const dispose = (): void => {
    healthy.clear()
    flipped.clear()
    current = null
  }
  /** `latest`: the live collapse (recovered paths drop out); `null` below the threshold. */
  return { observe, latest: (): TargetSurfaceCollapse | null => current, dispose }
}
export type TargetCollapseWatchdog = ReturnType<typeof createTargetCollapseWatchdog>

/** `target_surface_collapsed=<n> after="<METHOD> <path>" by=<persona> seq=<n> paths=<p>,...`. */
export function renderTargetSurfaceCollapse(c: TargetSurfaceCollapse, count: Count): string {
  const { method, path, persona, seq } = c.mutation
  const rest = c.paths.length - COLLAPSE_SAMPLE_PATHS
  if (rest > 0) count('target_collapse.paths_truncated')
  const shown =
    c.paths.slice(0, COLLAPSE_SAMPLE_PATHS).join(',') + (rest > 0 ? `(+${rest} more)` : '')
  return `target_surface_collapsed=${c.paths.length} after="${method} ${path}" by=${persona} seq=${seq} paths=${shown}`
}

/** The run board's bound watchdog (keyed by the run's one board, released by the binding's `dispose`). */
const watchdogs = new WeakMap<SwarmBoard, TargetCollapseWatchdog>()

/** The Root `hostFacts()` read: ` target_surface_collapsed=...`, `''` when none / unbound. */
export function targetSurfaceCollapseFact(board: SwarmBoard, count: Count): string {
  const c = watchdogs.get(board)?.latest() ?? null
  return c === null ? '' : ` ${renderTargetSurfaceCollapse(c, count)}`
}

/** Bind a run watchdog to `board`: each new collapse posts ONE shared `kovo-board fact`. */
export function bindTargetCollapseWatchdog(
  target: string,
  board: SwarmBoard,
  hostId: string,
  counter: Count,
) {
  const w = createTargetCollapseWatchdog(target, c => {
    counter('target_collapse.detected')
    const fact = renderTargetSurfaceCollapse(c, counter)
    // A round's exchanges reach the run ledger only after this observer, so the watchdog reads those it saw itself.
    const seen = new Map(c.exchanges.map(x => [x.exchangeId, x]))
    const post = board.postFact(
      hostId,
      `[host] ${fact}: the target state changed under the run.`,
      UNANCHORED_LEAD,
      { kind: 'wire', exchangeIds: [...seen.keys()] },
      id => seen.get(id) ?? null,
    )
    if (post.kind === 'refused') counter('target_collapse.fact_refused')
  })
  watchdogs.set(board, w)
  /** The runtime with direct sends + explore rounds folded into the watchdog (results untouched). */
  const observe = <R extends KovoScanRuntime>(rt: R): R => {
    const { broker: b, kernel: k } = rt
    const send: KovoScanRuntime['broker']['send'] = async (persona, req) => {
      const res = await b.send(persona, req)
      const exchangeId = res.headers[EXCHANGE_ID_HEADER] ?? null
      w.observe({ persona, method: req.method, path: req.url, status: res.status, exchangeId })
      return res
    }
    const runExploreScript: KovoScanRuntime['kernel']['runExploreScript'] = async input => {
      const outcome = await k.runExploreScript(input)
      // A fork is a copy of its own: what changes in it says nothing about the shared target.
      for (const ex of outcome.exchanges) if (ex.universe.kind === 'canonical') w.observe(ex)
      return outcome
    }
    const broker = { send, factLogCount: () => b.factLogCount() }
    return { ...rt, broker, kernel: { ...k, runExploreScript } }
  }
  const dispose = (): void => {
    watchdogs.delete(board)
    w.dispose()
  }
  return { observe, dispose }
}
