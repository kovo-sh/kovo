/**
 * Route-settlement dispatch (`layer: verify`; contract: `oracle-module-contract.ts` `RouteSettle`). The ONE reader of
 * `GENERATED_ROUTE_SETTLEMENTS` (flat `oracles/<name>.settle.ts` modules, keyed by snake_case settlement arm): every
 * resolved arm settles through its route module (the generated index claims every arm, so there is no built-in arm
 * table), and an unrouted plan through the caller's unrouted handler. A universal round (no declared oracle) settles
 * through {@link settleUniversalSet} over the candidates `GENERATED_ROUTE_CAN_SETTLE` admits.
 */
import type { ArmedSettlementTable } from './auto-armer/engine.ts'
import type {
  ResolvedAutoArmerPlan,
  SettlementArm,
  UnroutedAutoArmerPlan,
} from './auto-armer/types.ts'
import type { RouteSettle, RouteSettlementIndex } from './oracle-module-contract.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'
import type { OracleCitation, SealedRoundFacts } from './prove-sealed-round-facts.ts'

/**
 * The exhaustive auto-armer table over a route-settlement index: every arm settles through its route module (counted
 * per arm); an unrouted plan through `unrouted`.
 */
export function armRouteSettlements<R>(
  index: RouteSettlementIndex,
  unrouted: (plan: UnroutedAutoArmerPlan) => R,
  settleRoute: (settle: RouteSettle, plan: ResolvedAutoArmerPlan) => R,
  onCounter: (name: string) => void,
): ArmedSettlementTable<R> {
  const routed = (Object.keys(index) as SettlementArm[]).map(arm => {
    const settle = index[arm]
    const handler = (plan: ResolvedAutoArmerPlan): R => {
      onCounter(`coding_prove.route_settlement.dispatched.${arm}`)
      return settleRoute(settle, plan)
    }
    return [arm, handler] as const
  })
  // Sound: `RouteSettlementIndex` holds a route settlement for every `SettlementArm` (a missing module is a tsc error).
  return Object.freeze({ ...Object.fromEntries(routed), unrouted }) as ArmedSettlementTable<R>
}

/** One universal candidate: a route row whose `canSettle(facts)` held, settled through its own declared path. */
export interface UniversalCandidate {
  readonly oracle: string
  readonly settle: () => Promise<RoundExecutionResult>
}

const AMBIGUOUS_MULTI_ORACLE = 'ambiguous_multi_oracle'
const UNIVERSAL_NO_CANDIDATE = 'universal_no_candidate'

/** The exchanges a confirmed candidate's receipt cites (`receipt.exchangeIds`, else its kernel citations). */
function citedExchangeIdsOf(r: RoundExecutionResult): readonly string[] {
  const ids = r.receipt?.['exchangeIds']
  if (Array.isArray(ids)) return ids.filter((x): x is string => typeof x === 'string')
  return r.citations?.exchangeIds ?? []
}

function ambiguousResult(
  confirming: readonly OracleCitation[],
  candidates: readonly string[],
): RoundExecutionResult {
  return {
    confirmed: false,
    failedStage: AMBIGUOUS_MULTI_ORACLE,
    reasonCode: AMBIGUOUS_MULTI_ORACLE,
    hint: [
      `${confirming.length} oracles confirmed the same transcript; a universal proof confirms only when exactly ONE`,
      'does (re-run with --prove <oracle>, or narrow kovo.prove with a typed witness):',
      ...confirming.map(c => JSON.stringify(c)),
    ].join('\n'),
    universal: { kind: 'ambiguous', confirming, candidates },
  }
}

/**
 * The universal (`kovo-run --prove` without `<oracle>`) witness-gated, fail-closed set settlement: every candidate
 * settles in menu order through the untouched kernel (each with the ONE script-marked probe; never a role search).
 * Confirmed iff exactly one unique oracle id confirms; `>= 2` rejects `ambiguous_multi_oracle` with each confirming
 * `{ oracle, citedExchangeIds }`; `0` returns the first candidate's raw rejection (its facts and `obligationUnsat`
 * verbatim) with every candidate's reason prepended to the hint; no candidate (or no `kovo.prove` call) rejects
 * `universal_no_candidate` with the sealed facts.
 */
export async function settleUniversalSet(
  facts: SealedRoundFacts,
  candidates: readonly UniversalCandidate[],
  onCounter: (name: string) => void,
): Promise<RoundExecutionResult> {
  if (facts.proveCalls === 0 || candidates.length === 0) {
    onCounter(`coding_prove.universal.${UNIVERSAL_NO_CANDIDATE}`)
    const why =
      facts.proveCalls === 0
        ? 'no kovo.prove({ probe }) call marked the probe'
        : `no oracle accepts this round (witnesses: ${[...facts.witnesses].join(', ') || 'none'}; ` +
          `mints: ${[...facts.mintKinds].join(', ') || 'none'}; probe: ${facts.probe.kind})`
    return {
      confirmed: false,
      failedStage: UNIVERSAL_NO_CANDIDATE,
      reasonCode: UNIVERSAL_NO_CANDIDATE,
      hint: `${why}; mark it with kovo.prove({ probe, ... }) (a typed witness for physical / clean-twin families) or name --prove <oracle>`,
      universal: { kind: 'no_candidate', facts },
    }
  }
  const names = candidates.map(c => c.oracle)
  const settled: { readonly oracle: string; readonly result: RoundExecutionResult }[] = []
  for (const c of candidates) settled.push({ oracle: c.oracle, result: await c.settle() })
  const confirmed = settled.filter(s => s.result.confirmed)
  const unique = [...new Set(confirmed.map(s => s.oracle))]
  if (unique.length >= 2) {
    onCounter(`coding_prove.universal.${AMBIGUOUS_MULTI_ORACLE}`)
    const confirming = confirmed.map(s => ({
      oracle: s.oracle,
      citedExchangeIds: citedExchangeIdsOf(s.result),
    }))
    return ambiguousResult(confirming, names)
  }
  if (unique.length === 1) {
    onCounter(`coding_prove.universal.settled.${unique[0]}`)
    return {
      ...confirmed[0]!.result,
      universal: { kind: 'settled', oracle: unique[0]!, candidates: names },
    }
  }
  onCounter('coding_prove.universal.unconfirmed')
  const first = settled[0]!.result
  const reasons = settled.map(s => `${s.oracle}: ${s.result.reasonCode}`).join('; ')
  return {
    ...first,
    hint: [`universal candidates rejected (${reasons})`, ...(first.hint ? [first.hint] : [])].join('\n'),
    universal: { kind: 'unconfirmed', candidates: names },
  }
}

/**
 * A confirmed universal round 2 as the verdict reads it: a universal proof's two rounds are two fresh set settlements
 * that must confirm the SAME oracle id; a round 2 confirming another one rejects `ambiguous_multi_oracle`.
 */
export function universalRoundTwo(
  r1: RoundExecutionResult,
  r2: RoundExecutionResult,
): RoundExecutionResult {
  const a = r1.universal
  const b = r2.universal
  if (a?.kind === 'settled' && b?.kind === 'settled' && a.oracle === b.oracle) return r2
  const confirming = [r1, r2].flatMap(r =>
    r.universal?.kind === 'settled'
      ? [{ oracle: r.universal.oracle, citedExchangeIds: citedExchangeIdsOf(r) }]
      : [],
  )
  return ambiguousResult(confirming, b?.kind === 'settled' ? b.candidates : [])
}
