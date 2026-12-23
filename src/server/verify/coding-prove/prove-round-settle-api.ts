/**
 * The script-facing `kovo.settle(read, { windowMs?, until? })` of one proof round (`layer: verify`): the host re-runs
 * the script's `read` callback (each run must await >= 1 `kovo.http`) every registered poll interval until its stop
 * rule holds (`runRoundSettlePoll`), returning the full series and sealing it onto `RoundState.settleSeries`.
 *
 * - Stop rule: two consecutive reads' LAST host-recorded responses share a normalized digest, or, with `until`, the
 *   script's predicate over a read's value (the callback's result, e.g. a repeatable `Response` view) returns `true`.
 *   `until` is a host SCHEDULING stop-hint only: it must return a boolean, sends no request (a hop inside it fails
 *   closed), and no kernel reads it; the window still bounds the series.
 * - Inside a role-scoped `kovo.diff` arm every read carries that arm's role.
 */
import { beginScopedSeries, runExchangeScope } from './prove-exchange-scope.ts'
import { releaseRoundQuiesce, type ProveHostCore } from './prove-host-core.ts'
import { runRoundSettlePoll } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import type { SettleStopRule } from './prove-settle-poll.ts'
import { unboxRealmValue } from './vm-rejection-scope.ts'

const KOVO_SETTLE_USAGE =
  'await kovo.settle(() => kovo.http(persona, url), ' +
  '{ windowMs?: number, until?: async res => (await res.json()).state === "done" }) -> { outcome, budgetMs, reads }'
const SETTLE_READ_SCOPE = { seriesRead: true } as const
const UNTIL_SCOPE = { seriesRead: false } as const
const SETTLE_OPTION_KEYS: ReadonlySet<string> = new Set(['windowMs', 'until'])

type ScriptFn = (...a: unknown[]) => unknown

const settleMisuse = (problem: string) =>
  new ProveSandboxApiMisuseError(`kovo.settle: ${problem}`, KOVO_SETTLE_USAGE)

/** The parsed `kovo.settle` options: an optional window and an optional `until` stop-hint. */
interface SettleOptions {
  readonly windowMs: number | undefined
  readonly until: ScriptFn | null
}

/** `kovo.settle` options: `windowMs` (finite, non-negative ms) and `until` (a function); anything else is misuse. */
function settleOptionsOf(raw: unknown): SettleOptions {
  if (raw === undefined) return { windowMs: undefined, until: null }
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw settleMisuse('options must be a plain object')
  }
  const unknownKeys = Object.keys(raw).filter(k => !SETTLE_OPTION_KEYS.has(k))
  if (unknownKeys.length > 0) throw settleMisuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  const { windowMs, until } = raw as { windowMs?: unknown; until?: unknown }
  if (
    windowMs !== undefined &&
    (typeof windowMs !== 'number' || !Number.isFinite(windowMs) || windowMs < 0)
  ) {
    throw settleMisuse('windowMs must be a finite, non-negative number of milliseconds')
  }
  if (until !== undefined && typeof until !== 'function') {
    throw settleMisuse('until must be a function (value) => boolean | Promise<boolean>')
  }
  return { windowMs, until: until === undefined ? null : (until as ScriptFn) }
}

/** One read of the series: the callback's boxed value and the recorded response its digest is computed over. */
interface SettleReadValue {
  readonly value: unknown
  readonly exchangeId: string
  readonly sample: { readonly status: number; readonly body: string }
}

/** `kovo.settle(read, opts?)` of one round (module doc). */
export function roundSettleApi(deps: {
  readonly core: ProveHostCore
  readonly state: RoundState
  /** Whether the round keeps its exclusive origin lease through every settle wait (else it yields it). */
  readonly holdsLeaseThroughWaits: () => boolean
  /** Enter a script callback through `VmRejectionScope.call` (a realm drain under the round clock); result boxed. */
  readonly callScript: (fn: ScriptFn, args: readonly unknown[]) => Promise<unknown>
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
}): (read: unknown, opts?: unknown) => Promise<unknown> {
  const { core, state } = deps
  return (read, opts) => {
    if (typeof read !== 'function') throw settleMisuse('read must be a function')
    const { windowMs, until } = settleOptionsOf(opts)
    const stop: SettleStopRule<SettleReadValue> =
      until === null
        ? { kind: 'digest_convergence' }
        : {
            kind: 'until',
            test: async r => {
              const run = await runExchangeScope(UNTIL_SCOPE, () =>
                deps.callScript(until, [r.value]),
              )
              if (run.recorded.length > 0) throw settleMisuse('until must not send requests')
              const verdict = unboxRealmValue(run.value)
              if (typeof verdict !== 'boolean') throw settleMisuse('until must return a boolean')
              return verdict
            },
          }
    return deps.gate(async () => {
      beginScopedSeries()
      const res = await runRoundSettlePoll<SettleReadValue>({
        clock: state.clock,
        scriptSignal: state.signal,
        windowMs,
        until: stop,
        readsOriginQuiesceWindow: deps.holdsLeaseThroughWaits(),
        releaseLease: () => releaseRoundQuiesce(core, state.session),
        read: async () => {
          const run = await runExchangeScope(SETTLE_READ_SCOPE, () =>
            deps.callScript(read as ScriptFn, []),
          )
          const last = run.recorded.at(-1)
          if (last === undefined) throw settleMisuse('each read must await a kovo.http request')
          const sample = { status: last.status, body: last.responseBody }
          return { value: run.value, exchangeId: last.exchangeId, sample }
        },
        project: r => r.sample,
        exchangeIdOf: r => r.exchangeId,
        settleSeries: state.settleSeries,
        onCounter: core.onCounter,
      })
      const reads = res.reads.map(r =>
        Object.freeze({ atMs: r.atMs, digest: r.digest, value: unboxRealmValue(r.value.value) }),
      )
      return Object.freeze({
        outcome: res.outcome,
        budgetMs: res.budgetMs,
        reads: Object.freeze(reads),
      })
    })
  }
}
