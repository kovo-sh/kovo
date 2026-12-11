/**
 * `kovo.storedCompute({ store, read, baselineRead?, openDelim?, closeDelim?, mode? })` (`layer: verify`): the in-order
 * `compute_expr` stored-custody choreography as ONE sandbox call. It mints two operand-disjoint host math challenges
 * and drives the script's own `store(value)` / `read(created)` callbacks in the order the stored kernel adjudicates:
 *
 *   1. baseline render (`baselineRead()`, else `read(undefined)`) before any store;
 *   2. `store(benign)` then `read(created)` (the inert-control render);
 *   3. `store(challengeA.expr)` then `read(created)`;
 *   4. `store(challengeB.expr)` then `read(created)`.
 *
 * `read` receives whatever `store` returned, so overwrite routes (fixed render URL) and id-allocating routes
 * (`POST /items` -> `{ id }` -> `GET /items/:id`) both work. Every request is the script's own `kovo.http` call
 * through the round's normal egress ledger; the helper only role-tags the render requests `afterRead` (via an async
 * exchange scope the sandbox `kovo.http` reads) so the stored settlement finds them, and fails closed when a callback
 * did not produce its exchange. A `read` may await one `kovo.settle` series (a deferred write's convergence poll).
 * Settlement and the untouched `compute_expr` kernel stay the sole adjudicators.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { MathMintRecord } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

const STORED_COMPUTE_USAGE =
  'await kovo.storedCompute({ store: async v => (await kovo.post(p, "/items", { json: { body: v } })).json(), ' +
  'read: async created => kovo.get(p, "/items/" + created.id), baselineRead?: () => kovo.get(p, "/items/1"), ' +
  'openDelim?, closeDelim?, mode? })'

/** The settlement role every render request of the helper carries (the stored settlement's readback tag). */
const RENDER_ROLE = 'afterRead'
const STORE_SCOPE = { role: null, seriesRead: false } as const
const RENDER_SCOPE = { role: RENDER_ROLE, seriesRead: false } as const

/**
 * One exchange-recording scope (a `kovo.storedCompute` phase, one `kovo.settle` read): the role override its
 * `kovo.http` calls carry, the exchanges they recorded, and its request `units` (a plain exchange, or one whole
 * `kovo.settle` series, counts once). Scopes nest (a `kovo.settle` inside a `read` callback): an exchange is recorded
 * on every enclosing scope and carries the innermost forced role.
 */
interface ExchangeScope {
  /** Forced role tag (`afterRead` for renders); `null` defers to the enclosing scope (else the script's own `role`). */
  readonly role: string | null
  /** One read of a `kovo.settle` series: enclosing scopes count the series once, never its reads. */
  readonly seriesRead: boolean
  readonly recorded: RecordedProveExchange[]
  units: number
  readonly parent: ExchangeScope | null
}

const exchangeScope = new AsyncLocalStorage<ExchangeScope>()

/** The role tag the innermost role-forcing scope of the calling async context imposes (`null`: none). */
export function scopedExchangeRole(): string | null {
  for (let s = exchangeScope.getStore() ?? null; s !== null; s = s.parent) {
    if (s.role !== null) return s.role
  }
  return null
}

/** Count one request unit on every enclosing scope up to (and including) the innermost series read. */
function countScopedUnit(): void {
  for (let s = exchangeScope.getStore() ?? null; s !== null; s = s.parent) {
    s.units += 1
    if (s.seriesRead) return
  }
}

/** Record one sandbox `kovo.http` exchange on every enclosing scope of the calling async context. */
export function recordScopedExchange(recorded: RecordedProveExchange): void {
  for (let s = exchangeScope.getStore() ?? null; s !== null; s = s.parent) s.recorded.push(recorded)
  countScopedUnit()
}

/** A `kovo.settle` series starts: every enclosing scope counts the whole series as ONE request unit. */
export function beginScopedSeries(): void {
  countScopedUnit()
}

/** Run `fn` as one recording scope: its `kovo.http` calls carry `role` (when set) and are recorded on the scope. */
export async function runExchangeScope(
  opts: { readonly role: string | null; readonly seriesRead: boolean },
  fn: () => unknown,
): Promise<{
  readonly value: unknown
  readonly recorded: readonly RecordedProveExchange[]
  readonly units: number
}> {
  const parent = exchangeScope.getStore() ?? null
  const scope: ExchangeScope = { ...opts, recorded: [], units: 0, parent }
  const value: unknown = await exchangeScope.run(scope, fn)
  return { value, recorded: scope.recorded, units: scope.units }
}

/** Host wiring of the helper: the round gate, the round's math-challenge mint and the run counter sink. */
export interface StoredComputeDeps {
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
  /** Call a script callback as a job of its realm (`callInRealm`: drained, bounded by the round clock). */
  readonly callScript: (fn: Callback, arg: unknown) => Promise<unknown>
  readonly mintMath: (opts: {
    readonly openDelim: string | undefined
    readonly closeDelim: string | undefined
    readonly mode: string | undefined
    readonly disjointFrom: readonly string[]
  }) => MathMintRecord
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

/** What the script gets back: each render callback's own return value, in kernel order. */
export interface StoredComputeResult {
  readonly baseline: unknown
  readonly control: unknown
  readonly challengeA: unknown
  readonly challengeB: unknown
}

type Callback = (arg?: unknown) => unknown

const optionalString = (raw: Record<string, unknown>, key: string): string | undefined => {
  const v = raw[key]
  if (v === undefined) return undefined
  if (typeof v !== 'string') {
    throw new ProveSandboxApiMisuseError(
      `kovo.storedCompute: ${key} must be a string`,
      STORED_COMPUTE_USAGE,
    )
  }
  return v
}

const callbackOf = (
  raw: Record<string, unknown>,
  key: string,
  callScript: StoredComputeDeps['callScript'],
): Callback => {
  const v = raw[key]
  if (typeof v !== 'function') {
    throw new ProveSandboxApiMisuseError(
      `kovo.storedCompute: ${key} must be a function`,
      STORED_COMPUTE_USAGE,
    )
  }
  return arg => callScript(v as Callback, arg)
}

const KNOWN_KEYS: ReadonlySet<string> = new Set([
  'store',
  'read',
  'baselineRead',
  'openDelim',
  'closeDelim',
  'mode',
])

/** A store phase: its requests must carry the host-minted `handle` and never be tagged as a render. */
async function storePhase(store: Callback, handle: string): Promise<unknown> {
  const { value, recorded } = await runExchangeScope(STORE_SCOPE, () => store(handle))
  if (!recorded.some(e => e.usedHandles.includes(handle))) {
    throw new ProveSandboxApiMisuseError(
      'kovo.storedCompute: store(value) must await a kovo.http request that sends value',
      STORED_COMPUTE_USAGE,
    )
  }
  if (recorded.some(e => e.roleTag === RENDER_ROLE)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.storedCompute: store(value) requests must not carry role "${RENDER_ROLE}"`,
      STORED_COMPUTE_USAGE,
    )
  }
  return value
}

/**
 * A render phase (every request tagged `afterRead`). `read` must await exactly one request unit: one request, or one
 * `kovo.settle` series over a deferred (background-worker) write, whose every read is recorded. The stored settlement
 * pairs each store with the FIRST later render; `baselineRead` may prepare state first (the settlement takes the LAST
 * render before the benign store as the baseline).
 */
async function renderPhase(name: 'read' | 'baselineRead', fn: () => unknown): Promise<unknown> {
  const { value, recorded, units } = await runExchangeScope(RENDER_SCOPE, fn)
  if (name === 'read' ? units !== 1 : recorded.length === 0) {
    throw new ProveSandboxApiMisuseError(
      `kovo.storedCompute: ${name} must await ` +
        (name === 'read'
          ? `exactly one kovo.http render request or one kovo.settle series (recorded ${units})`
          : `at least one kovo.http render request (recorded ${recorded.length})`),
      STORED_COMPUTE_USAGE,
    )
  }
  return value
}

/** `kovo.storedCompute(opts)`: see the module doc. Misuse and missing exchanges fail closed (`sandbox_api_misuse`). */
export function kovoStoredComputeApi(
  deps: StoredComputeDeps,
): (opts: unknown) => Promise<StoredComputeResult> {
  return raw => {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new ProveSandboxApiMisuseError(
        'kovo.storedCompute: expected an options object',
        STORED_COMPUTE_USAGE,
      )
    }
    const opts = raw as Record<string, unknown>
    const unknownKey = Object.keys(opts).find(k => !KNOWN_KEYS.has(k))
    if (unknownKey !== undefined) {
      throw new ProveSandboxApiMisuseError(
        `kovo.storedCompute: unknown option "${unknownKey}"`,
        STORED_COMPUTE_USAGE,
      )
    }
    const store = callbackOf(opts, 'store', deps.callScript)
    const read = callbackOf(opts, 'read', deps.callScript)
    const baselineRead =
      opts['baselineRead'] === undefined ? null : callbackOf(opts, 'baselineRead', deps.callScript)
    const dialect = {
      openDelim: optionalString(opts, 'openDelim'),
      closeDelim: optionalString(opts, 'closeDelim'),
      mode: optionalString(opts, 'mode'),
    }
    deps.onCounter?.('coding_prove.stored_compute_helper.calls')
    const a = deps.mintMath({ ...dialect, disjointFrom: [] })
    // Stored custody needs 4 distinct operands across the two challenges.
    const b = deps.mintMath({ ...dialect, disjointFrom: a.factors })
    const storeThenRender = async (handle: string): Promise<unknown> => {
      const created = await storePhase(store, handle)
      return renderPhase('read', () => read(created))
    }
    return deps.gate(async () => {
      const baseline = await renderPhase('baselineRead', () =>
        baselineRead ? baselineRead() : read(undefined),
      )
      const control = await storeThenRender(a.benignHandle)
      const challengeA = await storeThenRender(a.exprHandle)
      const challengeB = await storeThenRender(b.exprHandle)
      return { baseline, control, challengeA, challengeB }
    })
  }
}
