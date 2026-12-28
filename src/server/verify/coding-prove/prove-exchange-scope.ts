/**
 * Exchange-recording scopes and the shared choreography-primitive plumbing (`layer: verify`).
 *
 * An {@link ExchangeScope} is the ONE host mechanism by which a `kovo.*` primitive (`kovo.diff`, `kovo.settle`) drives
 * the script's own callbacks and attributes every `kovo.http` hop they send: the round's framer records each exchange
 * on every enclosing scope. Every hop still rides the round's real `dispatchExchange` (quiesce admission, broker
 * custody, the egress ledger); the primitives never forge, replay or re-tag a recorded exchange, and the untouched
 * kernel stays the sole adjudicator.
 *
 * Misuse and missing / mis-carried exchanges fail closed (`sandbox_api_misuse`) before settlement. A callback's result
 * stays sealed in its `realmCallValue` box across every host await (host promise resolution never reads a realm `then`
 * outside the watchdog); it is unboxed only into the frozen result record handed back to the script.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { controlOptionHint } from './prove-sdk-misuse-hints.ts'

/**
 * One exchange-recording scope (a `kovo.diff` phase, one `kovo.settle` read): the exchanges its `kovo.http` calls
 * recorded and its request `units` (a plain exchange, or one whole `kovo.settle` series, counts once). Scopes nest (a
 * `kovo.settle` inside a `kovo.diff` arm): an exchange is recorded on every enclosing scope.
 */
interface ExchangeScope {
  /** One read of a `kovo.settle` series: enclosing scopes count the series once, never its reads. */
  readonly seriesRead: boolean
  readonly recorded: RecordedProveExchange[]
  units: number
  readonly parent: ExchangeScope | null
}

const exchangeScope = new AsyncLocalStorage<ExchangeScope>()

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

/** Run `fn` as one recording scope: its `kovo.http` calls are recorded on the scope (and every enclosing one). */
export async function runExchangeScope(
  opts: { readonly seriesRead: boolean },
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

/** Host wiring of the choreography primitive (`kovo.diff`). */
export interface ChoreographyDeps {
  /** The round call gate: the whole primitive is one gated host operation. */
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
  /** Call a script callback through `VmRejectionScope.call`; its result comes back boxed (`realmCallValue`). */
  readonly callScript: (fn: ScriptCallback, args: readonly unknown[]) => Promise<unknown>
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

/** The one telemetry counter every choreography primitive call increments (`<name>` labels the primitive). */
export function countPrimitiveCall(deps: Pick<ChoreographyDeps, 'onCounter'>, name: string): void {
  deps.onCounter?.('coding_prove.sdk.primitive_calls')
  deps.onCounter?.(`coding_prove.sdk.primitive_calls.${name}`)
}

/**
 * An options object with exactly the `known` keys (unknown keys are misuse, never ignored); the refusal lists the
 * sorted allowed keys so the caller self-corrects in one turn (`kovo.control`: also where a `kovo.probe` option goes).
 */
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
    const allowed = [...known].sort().join(', ')
    const repair = primitive === 'control' ? `. ${controlOptionHint(unknownKey)}` : ''
    throw new ProveSandboxApiMisuseError(
      `kovo.${primitive}: unknown option "${unknownKey}" (allowed: ${allowed})${repair}`,
      usage,
    )
  }
  return opts
}
