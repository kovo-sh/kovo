/**
 * Exchange-recording scopes and the shared choreography-primitive plumbing (`layer: verify`).
 *
 * An {@link ExchangeScope} is the ONE host mechanism by which a `kovo.*` helper drives the script's own callbacks and
 * attributes every `kovo.http` hop they send: the round's normalizer stamps the innermost forced role
 * tag (`scopedExchangeRole`) and the round's framer records each exchange on every enclosing scope. Every hop still rides
 * the round's real `dispatchExchange` (quiesce admission, broker custody, the egress ledger); the helpers never forge,
 * replay or re-tag a recorded exchange, and the untouched kernel stays the sole adjudicator.
 *
 * Misuse and missing / mis-carried exchanges fail closed (`sandbox_api_misuse`) before settlement. A callback's result
 * stays sealed in its `realmCallValue` box across every host await (host promise resolution never reads a realm `then`
 * outside the watchdog); it is unboxed only into the frozen result record handed back to the script.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/**
 * One exchange-recording scope (a helper phase, one `kovo.settle` read): the role override its `kovo.http` calls carry,
 * the exchanges they recorded, and its request `units` (a plain exchange, or one whole `kovo.settle` series, counts
 * once). Scopes nest (a `kovo.settle` inside a `read` callback): an exchange is recorded on every enclosing scope and
 * carries the innermost forced role.
 */
interface ExchangeScope {
  /**
   * Forced role tag (the active `kovo.diff` phase, `afterRead` for renders); `null` defers to the enclosing scope (else
   * the script's own `role`).
   */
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

export type ScriptCallback = (...args: unknown[]) => unknown

/** Host wiring shared by the choreography primitives (`kovo.seed` / `kovo.diff`). */
export interface ChoreographyDeps {
  /** The round call gate: the whole primitive is one gated host operation. */
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
  /** Call a script callback through `VmRejectionScope.call`; its result comes back boxed (`realmCallValue`). */
  readonly callScript: (fn: ScriptCallback, args: readonly unknown[]) => Promise<unknown>
  /** The round's own `kovo.mint` for a seed / mutation canary (the opaque handle the script sends). */
  readonly mintCanary: (kind: 'victimCanary' | 'mutationCanary') => string
  /** The round's own `kovo.http` (normalizer + `dispatchExchange` + framer; scope-tagged and scope-recorded). */
  readonly http: (...args: unknown[]) => Promise<unknown>
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

/** The one telemetry counter every choreography primitive call increments (`<name>` labels the primitive). */
export function countPrimitiveCall(deps: Pick<ChoreographyDeps, 'onCounter'>, name: string): void {
  deps.onCounter?.('coding_prove.sdk.primitive_calls')
  deps.onCounter?.(`coding_prove.sdk.primitive_calls.${name}`)
}

/** An options object with exactly the `known` keys (unknown keys are misuse, never ignored). */
export function primitiveOptions(
  raw: unknown,
  primitive: string,
  known: readonly string[],
  usage: string,
): Record<string, unknown> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new ProveSandboxApiMisuseError(`kovo.${primitive}: expected an options object`, usage)
  }
  const opts = raw as Record<string, unknown>
  const unknownKey = Object.keys(opts).find(k => !known.includes(k))
  if (unknownKey !== undefined) {
    throw new ProveSandboxApiMisuseError(`kovo.${primitive}: unknown option "${unknownKey}"`, usage)
  }
  return opts
}

/**
 * A required callback option, bound to the round's `callScript`. Its result stays BOXED (`realmCallValue`): a host async
 * function resolving with the realm value would read its `then` on the host queue, outside the round watchdog.
 */
export function callbackOption(
  opts: Record<string, unknown>,
  key: string,
  primitive: string,
  usage: string,
  deps: Pick<ChoreographyDeps, 'callScript'>,
): (...args: unknown[]) => Promise<unknown> {
  const fn = opts[key]
  if (typeof fn !== 'function') {
    throw new ProveSandboxApiMisuseError(`kovo.${primitive}: ${key} must be a function`, usage)
  }
  return (...args) => deps.callScript(fn as ScriptCallback, args)
}

/** One forced-role phase of a primitive: what the callback returned and every exchange it sent. */
export interface PrimitivePhase {
  readonly value: unknown
  readonly recorded: readonly RecordedProveExchange[]
}

/**
 * Run one phase under a forced `role`: it must send >= 1 exchange; `carries` (a mint handle) must ride at least one of
 * them, `forbids` none of them (a read that sends the canary reflects it and never attests stored state).
 */
export async function runPrimitivePhase(
  spec: {
    readonly primitive: string
    readonly phase: string
    readonly role: string
    readonly usage: string
    readonly carries: string | null
    readonly forbids: string | null
  },
  fn: () => Promise<unknown>,
): Promise<PrimitivePhase> {
  const { value, recorded } = await runExchangeScope({ role: spec.role, seriesRead: false }, fn)
  const fail = (problem: string): never => {
    throw new ProveSandboxApiMisuseError(
      `kovo.${spec.primitive}: ${spec.phase} ${problem}`,
      spec.usage,
    )
  }
  if (recorded.length === 0) fail(`must await at least one kovo.http request (role "${spec.role}")`)
  if (spec.carries !== null && !recorded.some(e => e.usedHandles.includes(spec.carries!)))
    fail('must send the host canary it receives')
  if (spec.forbids !== null && recorded.some(e => e.usedHandles.includes(spec.forbids!)))
    fail('must not send the host canary (a read carrying it only reflects it)')
  return { value, recorded }
}
