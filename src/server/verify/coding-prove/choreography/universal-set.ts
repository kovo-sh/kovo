/**
 * Route-settlement dispatch (`layer: verify`; contract: `oracle-module-contract.ts` `ArmSettlementTable`): every
 * resolved arm settles through its one generated module, a pure projector builder `projector/builders/<name>.ts`
 * (every arm has one, so there is no built-in arm table), and an unrouted plan
 * through the caller's unrouted handler. A universal round (no declared oracle) settles through {@link
 * settleUniversalSet} over the candidates `GENERATED_ROUTE_CAN_SETTLE` admits.
 */
import { isVerdictBearingReject } from '../../../core/coverage/prove-outcome-classifier.ts'
import type { UniversalRoleSlots } from '../oracle-module-contract.ts'
import { resolveOracleRoute, routeSettlesNonAuthz } from '../prove-oracle-routing.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import {
  crossSiteClaimOf,
  hasExclusiveNonAuthzMint,
  type OracleCitation,
  type SealedRoundFacts,
  type UniversalCandidateReject,
  type SealedProveArms,
} from '../prove-sealed-round-facts.ts'
import { isUnjudged } from '../unjudged-reason.ts'
import { confirmedPairingOf } from '../oracle-spec-compile.ts'
import {
  type ConfirmedClaim,
  principalPremiseOf,
  resolveConfirmedSet,
  resolveRound,
} from './multi-oracle-resolution.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { retagRecordedExchange } from '../prove-recorded-wire-body.ts'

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

/** The one probe the round's `kovo.probe` call marked, for a claim whose receipt stamps no probe of its own. */
const MARKED_PROBE = 'marked_probe'

/** A settled candidate's confirmation of `citedProbeId`, as the set resolution compares it. */
function confirmedClaimOf(
  candidate: string,
  { receipt }: RoundExecutionResult,
  citedProbeId: string,
): ConfirmedClaim {
  const oracle = receipt?.['oracle']
  const mode = receipt?.['mode']
  const route = resolveOracleRoute(candidate)
  return {
    candidate,
    kernelOracle: typeof oracle === 'string' && oracle !== '' ? oracle : `candidate:${candidate}`,
    mode: typeof mode === 'string' ? mode : null,
    citedProbeId,
    premise: principalPremiseOf(route === null ? null : confirmedPairingOf(route.spec)),
  }
}

/** The probe exchange a receipt stamps as its own, else the round's marked one. */
function citedProbeOf({ receipt }: RoundExecutionResult): string {
  const stamped = receipt?.['probeExchangeId']
  return typeof stamped === 'string' ? stamped : MARKED_PROBE
}

/** The candidates of a universal round left unjudged ({@link isUnjudged}), whether or not a sibling confirmed. */
export function unsettledCandidatesOf(
  witness: RoundExecutionResult['witness'],
): readonly UniversalCandidateReject[] {
  if (witness?.kind === 'settled') return witness.unsettled
  return witness?.kind === 'unconfirmed' ? witness.rejects.filter(isUnjudged) : []
}

const AMBIGUOUS_MULTI_ORACLE = 'ambiguous_multi_oracle'
const UNIVERSAL_NO_CANDIDATE = 'universal_no_candidate'

/** A round names its claim by a `kovo.prove` call or by an explicit `kovo.crossSite` recording; without either, none. */
const settlesUniversally = (facts: SealedRoundFacts): boolean =>
  facts.proveCalls > 0 || crossSiteClaimOf(facts) !== null

/**
 * Whether `oracle` may settle the round at all: every candidate reads the ONE probe a `kovo.prove` call marked, except the
 * cross-site browser routes, whose claim is the recording itself. An unmarked round is theirs alone.
 */
export const mayJudgeRound = (facts: SealedRoundFacts, oracle: string): boolean =>
  facts.proveCalls > 0 || judgesCrossSiteRecording(oracle)

/** Whether `oracle` judges the round's cross-site recording, never its marked probe. */
const judgesCrossSiteRecording = (oracle: string): boolean =>
  resolveOracleRoute(oracle)?.spec.effectPlane === 'cross_site_boundary'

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
      'does (re-run with --prove <oracle>, or narrow kovo.probe with a typed witness):',
      ...confirming.map(c => JSON.stringify(c)),
    ].join('\n'),
    witness: { kind: 'ambiguous', confirming, candidates },
  }
}

/**
 * The universal (`kovo-run --prove` without `<oracle>`) witness-gated, fail-closed set settlement: every candidate
 * settles in menu order through the untouched kernel (each with the ONE script-marked probe; never a role search).
 * Confirmations dedupe by exact identity (`multi-oracle-resolution.ts` {@link resolveRound}): two wrappers confirming
 * through the same kernel oracle and mode are ONE confirmation, settled under the first in menu order.
 * Confirmed iff exactly one unique kernel identity confirms; `>= 2` rejects `ambiguous_multi_oracle` with each confirming
 * `{ oracle, citedExchangeIds }`; `0` returns the attributed candidate's raw rejection (its facts and `obligationUnsat`
 * verbatim; {@link attributedRejectOf}) with every candidate's reason prepended to the hint and every candidate's raw
 * facts on the `unconfirmed` witness (`rejects`: the attributed one first, then the rest in menu order; the verdict
 * renders the non-first ones too); a candidate a send failure or the deadline left unjudged never voids a sibling's confirmation (the
 * `settled` witness names it, `unsettled`); no candidate (or neither a `kovo.prove`
 * call nor a cross-site recording) rejects `universal_no_candidate` with the sealed facts.
 */
export async function settleUniversalSet(
  facts: SealedRoundFacts,
  candidates: readonly UniversalCandidate[],
  onCounter: (name: string) => void,
): Promise<RoundExecutionResult> {
  if (!settlesUniversally(facts) || candidates.length === 0) {
    onCounter(`coding_prove.universal.${UNIVERSAL_NO_CANDIDATE}`)
    const why =
      facts.proveCalls === 0
        ? 'no kovo.probe(fn) call marked the probe'
        : `no oracle accepts this round (witnesses: ${[...facts.witnesses].join(', ') || 'none'}; ` +
          `mints: ${[...facts.mintKinds].join(', ') || 'none'}; probe: ${facts.probe.kind})`
    return {
      confirmed: false,
      failedStage: UNIVERSAL_NO_CANDIDATE,
      reasonCode: UNIVERSAL_NO_CANDIDATE,
      hint: `${why}; mark it with kovo.probe(fn, { witness? }) (a typed witness for physical / clean-twin families) or name --prove <oracle>`,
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
  const unique = new Set(confirmed.map(s => s.kernel))
  const firstConfirmed = confirmed[0]
  const resolution = resolveRound(
    confirmed.map(s => confirmedClaimOf(s.oracle, s.result, citedProbeOf(s.result))),
  )
  if (unique.size === 1 && confirmed.length > 1)
    onCounter('coding_prove.universal.same_kernel_deduped')
  if (resolution.kind === 'conflict') onCounter('coding_prove.universal.premise_conflict')
  // One verdict carries one receipt, so a second kernel's confirmation withholds the round, conflicting or not.
  if (resolution.kind === 'conflict' || unique.size >= 2) {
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
        unsettled: settled.map(candidateRejectOf).filter(isUnjudged),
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
 * `tenancy_canary` kernel reject, never the open policy or premise gap of an inapplicable RBAC twin.
 *
 * A write candidate rejected for a `mutationCanary` the script never minted is no claim of the round: a disclosure over
 * `POST` whose policy stays open reports its open read, never the write nobody claimed.
 *
 * A round that marked a probe is attributed to the candidates that read it; one judging the round's cross-site recording is
 * named only when no other candidate settled.
 *
 * When the round's mints name a non-AuthZ claim alone, only its non-AuthZ candidates are read (all of them when it has
 * none): an anonymous template-evaluation probe reports `compute_expr`, never the owner canary `missing_authentication`
 * asks for.
 */
function attributedRejectOf<
  S extends { readonly oracle: string; readonly result: RoundExecutionResult },
>(facts: SealedRoundFacts, settled: readonly S[]): S {
  const unjudged = settled.find(s => isUnjudged(s.result))
  if (unjudged !== undefined) return unjudged
  const readsProbe = settled.filter(s => !judgesCrossSiteRecording(s.oracle))
  const own = facts.proveCalls > 0 && readsProbe.length > 0 ? readsProbe : settled
  const specific = hasExclusiveNonAuthzMint(facts)
    ? own.filter(s => {
        const route = resolveOracleRoute(s.oracle)
        return route !== null && routeSettlesNonAuthz(route)
      })
    : []
  const pool = specific.length > 0 ? specific : own
  const judged = (s: S) =>
    isVerdictBearingReject(s.result) && s.result.reasonCode !== 'missing_mutation_canary'
  return pool.find(judged) ?? pool[0]!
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
    // Exchange ids are minted per round: the id both rounds share is the probe each one's `kovo.probe` call marked.
    const reproduced = resolveConfirmedSet(
      [confirmedClaimOf(a.oracle, r1, MARKED_PROBE)],
      [confirmedClaimOf(b.oracle, r2, MARKED_PROBE)],
    )
    if (reproduced.kind === 'confirmed') return { ...r2, witness: { ...b, oracle: a.oracle } }
  }
  const confirming = [r1, r2].flatMap(r =>
    r.witness?.kind === 'settled'
      ? [{ oracle: r.witness.oracle, citedExchangeIds: citedExchangeIdsOf(r) }]
      : [],
  )
  return ambiguousResult(confirming, b?.kind === 'settled' ? b.candidates : [])
}

/*
 * Per-candidate role tags of a universal round (`layer: verify`): the candidates of one set settle over the SAME
 * `RoundState` (never a clone: its identity keys the round's ledgers and restore custody), yet none reads a role another
 * candidate's settlement gave an exchange, so each is judged as its own declared `--prove <oracle>` round would be.
 *
 *   - **Kernel v8 role slots** ({@link roleSlotOverlayOf}): a v8 family candidate (`oracles/<family>.candidate.ts`) is
 *     judged with the arms its ONE `kovo.prove` call marked carrying the family's kernel role fields (exactly the tags an
 *     explicit `kovo.bind({ <roleField>: res })` writes). A read-only view over the sealed envelope's transcript: the
 *     round's own exchanges are never retagged.
 *   - **Host controls** (`choreography/transcript-overlay.ts`): the `control` arms a candidate's settlement sent are
 *     recorded untagged and read under their tag in that candidate's own view alone.
 */

/** A transcript as one settlement reads its role tags: a pure view, same exchanges in the same order. */
export type RoleOverlay = (
  exchanges: readonly RecordedProveExchange[],
) => readonly RecordedProveExchange[]

/** The transcript as recorded (a declared round, or a candidate with no role slots). */
export const RECORDED_ROLES: RoleOverlay = exchanges => exchanges

/**
 * The marked `arms` under `slots`. Any other exchange already holding one of the role fields reads untagged (one
 * exchange per role field, `kovo.bind`'s single-slot rule). Arms the call never marked keep their tags (the
 * candidate's `canSettle` decides).
 */
export function roleSlotOverlayOf(arms: SealedProveArms, slots: UniversalRoleSlots): RoleOverlay {
  // No single marked call: nothing to retag.
  if (arms.kind === 'none') return RECORDED_ROLES
  const marked = new Map<string, string>()
  for (const arm of ['setup', 'control', 'probe'] as const) {
    const ex = arms[arm]
    if (ex !== null) marked.set(ex.exchangeId, slots[arm])
  }
  const roleFields = new Set(marked.values())
  return exchanges =>
    exchanges.map(ex => {
      const role = marked.get(ex.exchangeId)
      if (role !== undefined) return retagRecordedExchange(ex, role)
      return ex.roleTag !== undefined && roleFields.has(ex.roleTag) ? retagRecordedExchange(ex) : ex
    })
}
