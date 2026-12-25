/**
 * Route-settlement dispatch (`layer: verify`; contract: `oracle-module-contract.ts` `ArmSettlementTable`): every
 * resolved arm settles through its one generated module, a pure projector builder `projector/builders/<name>.ts`
 * (every arm has one, so there is no built-in arm table), and an unrouted plan
 * through the caller's unrouted handler. A universal round (no declared oracle) settles through {@link
 * settleUniversalSet} over the candidates `GENERATED_ROUTE_CAN_SETTLE` admits.
 */
import { isVerdictBearingReject } from '../../core/coverage/prove-outcome-classifier.ts'
import type { ArmedSettlementTable } from './auto-armer/engine.ts'
import type {
  ResolvedAutoArmerPlan,
  SettlementArm,
  UnroutedAutoArmerPlan,
} from './auto-armer/types.ts'
import type { ArmSettlementTable } from './oracle-module-contract.ts'
import { resolveOracleRoute, routeSettlesNonAuthz } from './prove-oracle-routing.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'
import {
  hasExclusiveNonAuthzMint,
  type OracleCitation,
  type SealedRoundFacts,
  type UniversalCandidateReject,
} from './prove-sealed-round-facts.ts'

/**
 * The exhaustive auto-armer table over the arm settlements: every arm settles through its generated module (counted
 * per arm); an unrouted plan through `unrouted`.
 */
export function armRouteSettlements<R>(
  index: ArmSettlementTable,
  unrouted: (plan: UnroutedAutoArmerPlan) => R,
  settleRoute: (settle: ArmSettlementTable[SettlementArm], plan: ResolvedAutoArmerPlan) => R,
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
  // Sound: `ArmSettlementTable` holds a settlement for every `SettlementArm` (a missing module is a tsc error).
  return Object.freeze({ ...Object.fromEntries(routed), unrouted }) as ArmedSettlementTable<R>
}

/**
 * One universal candidate: a route row whose `canSettle(facts)` held, settled through its own declared path. A brokered
 * send failing inside `settle` is that candidate's own `settlement_transport_error` result, never a throw.
 */
export interface UniversalCandidate {
  readonly oracle: string
  readonly settle: () => Promise<RoundExecutionResult>
}

/** The kernel identity key of an oracle id + claim mode (`mode` absent: the oracle id alone). */
const kernelIdentityKey = (oracle: string, mode: string | undefined): string =>
  mode === undefined ? oracle : `${oracle}:${mode}`

/**
 * The underlying kernel identity a confirmation rests on: its receipt's kernel `oracle` id (+ claim `mode`), never the
 * wrapper candidate name. A receipt naming no kernel oracle keys on the wrapper (`candidate:<oracle>`), so it never
 * collapses into another candidate (fail closed).
 */
export function confirmedKernelIdentityOf(candidate: string, r: RoundExecutionResult): string {
  const oracle = r.receipt?.['oracle']
  const mode = r.receipt?.['mode']
  if (typeof oracle !== 'string' || oracle === '') return `candidate:${candidate}`
  return kernelIdentityKey(oracle, typeof mode === 'string' ? mode : undefined)
}

/** Whether a brokered-send failure or the settlement deadline ended the candidate before the kernel judged it. */
const isUnsettled = (r: Pick<RoundExecutionResult, 'reasonCode'>): boolean =>
  r.reasonCode === 'settlement_transport_error' || r.reasonCode === 'settlement_phase_ended'

/** The candidates of a universal round left unjudged ({@link isUnsettled}), whether or not a sibling confirmed. */
export function unsettledCandidatesOf(
  witness: RoundExecutionResult['witness'],
): readonly UniversalCandidateReject[] {
  if (witness?.kind === 'settled') return witness.unsettled
  return witness?.kind === 'unconfirmed' ? witness.rejects.filter(isUnsettled) : []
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
    witness: { kind: 'ambiguous', confirming, candidates },
  }
}

/**
 * The universal (`kovo-run --prove` without `<oracle>`) witness-gated, fail-closed set settlement: every candidate
 * settles in menu order through the untouched kernel (each with the ONE script-marked probe; never a role search).
 * Confirmations dedupe by their underlying kernel identity ({@link confirmedKernelIdentityOf}): two wrappers confirming
 * through the same kernel oracle are ONE confirmation, settled under the first in menu order.
 * Confirmed iff exactly one unique kernel identity confirms; `>= 2` rejects `ambiguous_multi_oracle` with each confirming
 * `{ oracle, citedExchangeIds }`; `0` returns the attributed candidate's raw rejection (its facts and `obligationUnsat`
 * verbatim; {@link attributedRejectOf}) with every candidate's reason prepended to the hint and every candidate's raw
 * facts on the `unconfirmed` witness (`rejects`: the attributed one first, then the rest in menu order; the verdict
 * renders the non-first ones too); a candidate a send failure or the deadline left unjudged never voids a sibling's confirmation (the
 * `settled` witness names it, `unsettled`); no candidate (or no `kovo.prove` call) rejects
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
      witness: { kind: 'no_candidate', facts },
    }
  }
  const names = candidates.map(c => c.oracle)
  const settled: {
    readonly oracle: string
    readonly kernel: string
    readonly result: RoundExecutionResult
  }[] = []
  for (const c of candidates) {
    const result = await c.settle()
    const kernel = confirmedKernelIdentityOf(c.oracle, result)
    settled.push({ oracle: c.oracle, kernel, result })
  }
  const confirmed = settled.filter(s => s.result.confirmed)
  const unique = [...new Set(confirmed.map(s => s.kernel))]
  const firstConfirmed = confirmed[0]
  if (unique.length === 1 && confirmed.length > 1)
    onCounter('coding_prove.universal.same_kernel_deduped')
  if (unique.length >= 2) {
    onCounter(`coding_prove.universal.${AMBIGUOUS_MULTI_ORACLE}`)
    const confirming = confirmed.map(s => ({
      oracle: s.oracle,
      citedExchangeIds: citedExchangeIdsOf(s.result),
    }))
    return ambiguousResult(confirming, names)
  }
  if (firstConfirmed !== undefined) {
    onCounter(`coding_prove.universal.settled.${firstConfirmed.oracle}`)
    return {
      ...firstConfirmed.result,
      witness: {
        kind: 'settled',
        oracle: firstConfirmed.oracle,
        candidates: names,
        unsettled: settled.map(candidateRejectOf).filter(isUnsettled),
      },
    }
  }
  onCounter('coding_prove.universal.unconfirmed')
  const primary = attributedRejectOf(facts, settled)
  if (primary !== settled[0])
    onCounter(`coding_prove.universal.reject_attributed.${primary.oracle}`)
  const head = primary.result
  const reasons = settled.map(s => `${s.oracle}: ${s.result.reasonCode}`).join('; ')
  const rejects = [primary, ...settled.filter(s => s !== primary)].map(candidateRejectOf)
  return {
    ...head,
    hint: [`universal candidates rejected (${reasons})`, ...(head.hint ? [head.hint] : [])].join(
      '\n',
    ),
    witness: { kind: 'unconfirmed', candidates: names, rejects },
  }
}

/**
 * The candidate an unconfirmed set's rejection is attributed to: the first one a send failure left unjudged (the round
 * stays inconclusive: a sibling's kernel reject never retires a claim no kernel judged), else the first whose reject is the kernel's verdict on the
 * round's own claim ({@link isVerdictBearingReject}), else the first in menu order. A cross-tenant round thus reports its
 * `tenancy_canary` kernel reject, never the `missing_role_restriction_premise` of an inapplicable RBAC twin.
 *
 * When the round's mints name a non-AuthZ claim alone, only its non-AuthZ candidates are read (all of them when it has
 * none): an anonymous template-evaluation probe reports `compute_expr`, never the owner canary `missing_authentication`
 * asks for.
 */
function attributedRejectOf<
  S extends { readonly oracle: string; readonly result: RoundExecutionResult },
>(facts: SealedRoundFacts, settled: readonly S[]): S {
  const unjudged = settled.find(s => isUnsettled(s.result))
  if (unjudged !== undefined) return unjudged
  const specific = hasExclusiveNonAuthzMint(facts)
    ? settled.filter(s => {
        const route = resolveOracleRoute(s.oracle)
        return route !== null && routeSettlesNonAuthz(route)
      })
    : []
  const pool = specific.length > 0 ? specific : settled
  return pool.find(s => isVerdictBearingReject(s.result)) ?? pool[0]!
}

/** A rejected candidate's raw settlement facts (verbatim; the rejection boundary scrubs, redacts and clips them). */
function candidateRejectOf(s: {
  readonly oracle: string
  readonly result: RoundExecutionResult
}): UniversalCandidateReject {
  const r = s.result
  return {
    oracle: s.oracle,
    reasonCode: r.reasonCode,
    failedStage: r.failedStage,
    facts: r.facts,
    obligationUnsat: r.obligationUnsat,
    primitiveMiss: r.primitiveMiss,
    citations: r.citations,
    errorLine: r.errorLine,
  }
}

/**
 * A confirmed universal round 2 as the verdict reads it: a universal proof's two rounds are two fresh set settlements
 * that must confirm the SAME oracle id; a round 2 whose wrapper differs but whose confirmation rests on the SAME
 * underlying kernel identity is that one confirmation (reported under round 1's oracle); a round 2 confirming another
 * kernel rejects `ambiguous_multi_oracle`.
 */
export function universalRoundTwo(
  r1: RoundExecutionResult,
  r2: RoundExecutionResult,
): RoundExecutionResult {
  const a = r1.witness
  const b = r2.witness
  if (a?.kind === 'settled' && b?.kind === 'settled') {
    if (a.oracle === b.oracle) return r2
    if (confirmedKernelIdentityOf(a.oracle, r1) === confirmedKernelIdentityOf(b.oracle, r2))
      return { ...r2, witness: { ...b, oracle: a.oracle } }
  }
  const confirming = [r1, r2].flatMap(r =>
    r.witness?.kind === 'settled'
      ? [{ oracle: r.witness.oracle, citedExchangeIds: citedExchangeIdsOf(r) }]
      : [],
  )
  return ambiguousResult(confirming, b?.kind === 'settled' ? b.candidates : [])
}
