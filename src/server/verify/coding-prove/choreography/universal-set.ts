/**
 * Route-settlement dispatch (`layer: verify`; contract: `oracle-module-contract.ts` `ArmSettlementTable`): every
 * resolved arm settles through its one generated module, a pure projector builder `projector/builders/<name>.ts`
 * (every arm has one, so there is no built-in arm table), and an unrouted plan
 * through the caller's unrouted handler. A universal round (no declared oracle) settles through {@link
 * settleUniversalSet} over the candidates `GENERATED_ROUTE_CAN_SETTLE` admits.
 */
import { isVerdictBearingReject } from '../../../core/coverage/prove-outcome-classifier.ts'
import { EFFECT_POLICY_OPEN } from '../../../core/ports/reject-reason-codes.ts'
import { assertNever } from '../../../run-status.ts'
import { isAttemptDefect, readRejectCode } from '../../leads/reject-lattice.ts'
import type { UniversalRoleSlots } from '../oracle-module-contract.ts'
import { GENERATED_ROUTE_CAN_SETTLE } from '../oracles/generated-oracle-specs.ts'
import { resolveOracleRoute, routeSettlesNonAuthz } from '../prove-oracle-routing.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import {
  crossSiteClaimOf,
  type ConfirmedSibling,
  type OracleCitation,
  type SealedRoundFacts,
  type UniversalCandidateReject,
  type SealedProveArms,
} from '../prove-sealed-round-facts.ts'
import { protocolRoundShapeOf } from '../protocol-round-claim.ts'
import { isUnjudged } from '../unjudged-reason.ts'
import { confirmedPairingOf } from '../oracle-spec-compile.ts'
import { openPolicyClaimsOf, scopedVetoesOf } from '../scoped-candidate-veto.ts'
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
  /** The claimed mode (`null`: the route's default); the verdict names it where one oracle claims several. */
  readonly mode: string | null
  readonly settle: () => Promise<RoundExecutionResult>
}

/**
 * The probe a claim cites, named alike in both rounds of a proof (exchange ids are minted per round): the one the round's
 * `kovo.probe` call marked, or another exchange the settlement stamped. A receipt that stamps none cites the marked one.
 */
const MARKED_PROBE = 'marked_probe'
const OTHER_PROBE = 'other_probe'

type Confirmation = ConfirmedSibling

const markedProbeIdOf = ({ arms }: SealedRoundFacts): string | null =>
  arms.kind === 'one' ? arms.probe.exchangeId : null

/** The probe a receipt stamps as its own, when it is not the round's marked one (`null`: it is). */
function otherProbeOf({ receipt }: RoundExecutionResult, markedProbeId: string | null) {
  const stamped = receipt?.['probeExchangeId']
  return typeof stamped === 'string' && stamped !== markedProbeId ? stamped : null
}

/**
 * A confirmation as the set resolution compares it: the kernel identity its receipt rests on, never the candidate's name.
 * A receipt naming no kernel oracle keys on the candidate (`candidate:<oracle>`), so it never collapses into another one.
 */
function confirmedClaimOf(
  { oracle: candidate, result: { receipt } }: Confirmation,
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

/** The candidates of a universal round left unjudged ({@link isUnjudged}), whether or not a sibling confirmed. */
export function unsettledCandidatesOf(
  witness: RoundExecutionResult['witness'],
): readonly UniversalCandidateReject[] {
  if (witness?.kind === 'settled') return witness.unsettled
  return witness?.kind === 'unconfirmed' ? witness.rejects.filter(isUnjudged) : []
}

const PREMISE_CONFLICT = 'premise_conflict'
const ROUND2_DIVERGENCE = 'round2_divergence'
const UNIVERSAL_NO_CANDIDATE = 'universal_no_candidate'

const CANDIDATES_REJECTED = 'universal candidates rejected ('

/**
 * `r` without the line that lists its candidates' rejections: a round sealed for the policy review rejected nothing. Every
 * other candidate's reason and raw facts stay on the witness.
 */
export function withoutCandidateReasons(r: RoundExecutionResult): RoundExecutionResult {
  const { hint = '', ...bare } = r
  const [first = '', ...rest] = hint.split('\n')
  if (!first.startsWith(CANDIDATES_REJECTED)) return r
  return rest.length === 0 ? bare : { ...bare, hint: rest.join('\n') }
}

/** A round names its claim by a `kovo.prove` call or by an explicit `kovo.crossSite` recording; without either, none. */
const settlesUniversally = (facts: SealedRoundFacts): boolean =>
  facts.proveCalls > 0 || crossSiteClaimOf(facts) !== null

/**
 * The oracles whose `canSettle` holds only for the witness label the round declares (`[]`: none): no other sealed fact yet
 * tells their round from another family's.
 */
export const labelHeldOraclesOf = (facts: SealedRoundFacts): readonly string[] => {
  if (facts.witnesses.size === 0) return []
  const unlabelled = { ...facts, witnesses: new Set<never>() }
  return Object.entries(GENERATED_ROUTE_CAN_SETTLE).flatMap(([oracle, canSettle]) =>
    canSettle(facts) && !canSettle(unlabelled) ? [oracle] : [],
  )
}

/**
 * Whether `oracle` may settle the round at all: every candidate reads the ONE probe a `kovo.prove` call marked, except the
 * cross-site browser routes, whose claim is the recording itself. An unmarked round is theirs alone. A round one family
 * claims by its label is that family's alone beside them: its kernel reads the whole transcript as its own runs, so a write
 * a sibling's host arm replays there would void it. A `protocol_state` round whose facts show no protocol shape is no one's:
 * the label keeps it from every other family, and no protocol route is guessed for it.
 */
export const mayJudgeRound = (
  facts: SealedRoundFacts,
  oracle: string,
  /** `facts`' own label-held oracles: a caller asking for many oracles reads them once. */
  held: readonly string[] = labelHeldOraclesOf(facts),
): boolean =>
  judgesCrossSiteRecording(oracle) ||
  (facts.proveCalls > 0 &&
    (held.includes(oracle) || (held.length === 0 && !isUnshapedProtocolRound(facts))))

const isUnshapedProtocolRound = (facts: SealedRoundFacts): boolean =>
  protocolRoundShapeOf(facts).kind === 'unshaped'

/** What a `protocol_state` round must show to be judged (`''`: the round is no such round, or shows it). */
const unshapedProtocolNote = (facts: SealedRoundFacts): string =>
  isUnshapedProtocolRound(facts)
    ? '; a protocol_state round shows its claim by a kovo.sync race, by params (effect, benignFieldPath, invariant or ' +
      'leafPath), by an anonymous probe that carries a JWS, or by a signed-in probe that writes, and this one shows none'
    : ''

/** Whether `oracle` judges the round's cross-site recording, never its marked probe. */
const judgesCrossSiteRecording = (oracle: string): boolean =>
  resolveOracleRoute(oracle)?.spec.effectPlane === 'cross_site_boundary'

/** The exchanges a confirmed candidate's receipt cites (`receipt.exchangeIds`, else its kernel citations). */
function citedExchangeIdsOf(r: RoundExecutionResult): readonly string[] {
  const ids = r.receipt?.['exchangeIds']
  if (Array.isArray(ids)) return ids.filter((x): x is string => typeof x === 'string')
  return r.citations?.exchangeIds ?? []
}

const citationOf = ({ oracle, result }: Confirmation): OracleCitation => ({
  oracle,
  citedExchangeIds: citedExchangeIdsOf(result),
})

/** Two confirmations of one probe that cannot both hold: the wire does not say which claim it shows. */
function conflictResult(
  claims: readonly [OracleCitation, OracleCitation],
  candidates: readonly string[],
): RoundExecutionResult {
  return {
    confirmed: false,
    failedStage: PREMISE_CONFLICT,
    reasonCode: PREMISE_CONFLICT,
    hint: [
      'two oracles confirmed the same probe on contradicting premises (one across tenants, one inside a tenant), so',
      'neither stands (re-run with --prove <oracle>, or probe as a persona whose tenant differs from the owner):',
      ...claims.map(c => JSON.stringify(c)),
    ].join('\n'),
    witness: { kind: 'conflict', claims, candidates },
  }
}

/** Both rounds confirmed, but no claim twice: nothing was reproduced. */
function divergenceResult(
  round1: readonly OracleCitation[],
  round2: readonly OracleCitation[],
  candidates: readonly string[],
): RoundExecutionResult {
  return {
    confirmed: false,
    failedStage: ROUND2_DIVERGENCE,
    reasonCode: ROUND2_DIVERGENCE,
    hint: [
      'round 2 confirmed none of the claims round 1 confirmed; a proof keeps only what both rounds confirm (send the',
      'same requests in both rounds):',
      ...[...round1, ...round2].map(c => JSON.stringify(c)),
    ].join('\n'),
    witness: { kind: 'round2_divergence', round1, round2, candidates },
  }
}

/**
 * The universal (`kovo-run --prove` without `<oracle>`) set settlement: every candidate settles in the given order through
 * the untouched kernel (each with the ONE script-marked probe; never a role search).
 * Confirmations dedupe by exact identity (`multi-oracle-resolution.ts` {@link resolveRound}): two wrappers confirming
 * through the same kernel oracle and mode are ONE confirmation, settled under the first in menu order, and every distinct
 * one stands under its own receipt. Two that contradict each other withhold the round (`premise_conflict`).
 * With none, the first candidate the round really judged speaks for the set ({@link headlineOf}); every candidate's
 * reason is prepended to the hint and its raw facts ride the `unconfirmed` witness. A candidate a send failure or the
 * deadline left unjudged never voids a sibling's confirmation (the `settled` witness names it, `unsettled`); no candidate
 * (or neither a `kovo.prove` call nor a cross-site recording) rejects `universal_no_candidate` with the sealed facts.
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
          `mints: ${[...facts.mintKinds].join(', ') || 'none'}; probe: ${facts.probe.kind})${unshapedProtocolNote(facts)}`
    return {
      confirmed: false,
      failedStage: UNIVERSAL_NO_CANDIDATE,
      reasonCode: UNIVERSAL_NO_CANDIDATE,
      hint: `${why}; mark it with kovo.probe(fn, { witness? }) (a typed witness for physical / clean-twin families) or name --prove <oracle>`,
      witness: { kind: 'no_candidate', facts },
    }
  }
  const names = [...new Set(candidates.map(c => c.oracle))]
  const settled: Confirmation[] = []
  for (const { oracle, mode, settle } of candidates)
    settled.push({ oracle, settledAs: { kind: 'mode', mode }, result: await settle() })
  const confirmed = settled.filter(s => s.result.confirmed)
  const marked = markedProbeIdOf(facts)
  const byClaim = new Map(
    confirmed.map(s => [confirmedClaimOf(s, otherProbeOf(s.result, marked) ?? MARKED_PROBE), s]),
  )
  const resolution = resolveRound([...byClaim.keys()])
  switch (resolution.kind) {
    case 'conflict': {
      onCounter(`coding_prove.universal.${PREMISE_CONFLICT}`)
      const [a, b] = resolution.claims
      return conflictResult([citationOf(byClaim.get(a)!), citationOf(byClaim.get(b)!)], names)
    }
    case 'confirmed': {
      const { distinct } = resolution
      if (distinct.length < confirmed.length)
        onCounter('coding_prove.universal.same_kernel_deduped')
      if (distinct.length > 1) onCounter('coding_prove.universal.multi_oracle_resolved')
      for (const c of distinct) onCounter(`coding_prove.universal.settled.${c.candidate}`)
      const unsettled = settled.map(candidateRejectOf).filter(isUnjudged)
      const stands = distinct.map(c => byClaim.get(c)!)
      return settledResult([stands[0]!, ...stands.slice(1)], names, unsettled, marked)
    }
    case 'unconfirmed':
      break
    default:
      return assertNever(resolution, 'RoundResolution')
  }
  onCounter('coding_prove.universal.unconfirmed')
  const primary = headlineOf(facts, settled)
  if (primary !== settled[0])
    onCounter(`coding_prove.universal.reject_attributed.${primary.oracle}`)
  const head = primary.result
  const labelOf = ({ oracle, mode }: UniversalCandidate): string =>
    candidates.filter(c => c.oracle === oracle).length > 1
      ? `${oracle} (${mode ?? 'default mode'})`
      : oracle
  const reasons = settled
    .map((s, i) => `${labelOf(candidates[i]!)}: ${s.result.reasonCode}`)
    .join('; ')
  const rejects = [primary, ...settled.filter(s => s !== primary)].map(candidateRejectOf)
  const scopedVetoes = scopedVetoesOf(facts, rejects)
  for (const { kind } of scopedVetoes) onCounter(`coding_prove.universal.scoped_veto.${kind}`)
  return {
    ...head,
    hint: [`${CANDIDATES_REJECTED}${reasons})`, ...(head.hint ? [head.hint] : [])].join('\n'),
    witness: {
      kind: 'unconfirmed',
      candidates: names,
      rejects,
      scopedVetoes,
    },
  }
}

/** The verdict of a set that confirmed `stands`: the first one's own result, the rest beside it. */
function settledResult(
  [first, ...alsoConfirmed]: readonly [Confirmation, ...Confirmation[]],
  candidates: readonly string[],
  unsettled: readonly UniversalCandidateReject[],
  markedProbeId: string | null,
): RoundExecutionResult {
  const { oracle, settledAs, result } = first
  const claim = { oracle, settledAs }
  return {
    ...result,
    witness: { kind: 'settled', ...claim, alsoConfirmed, markedProbeId, candidates, unsettled },
  }
}

/**
 * The candidate whose rejection words an unconfirmed set's verdict; every sibling's own stays on the witness, its open
 * policy claim included. The first one a send failure left unjudged (a sibling's kernel reject never retires a claim no
 * kernel judged), else the first the kernel gave a verdict on, else the first. A write candidate that lacks a
 * `mutationCanary` the script never minted judged nothing, and a round whose mints name a non-AuthZ claim alone is worded by
 * its non-AuthZ candidates. A claim another mode left open speaks before one whose attempt only fell short
 * ({@link openClaimBeside}).
 */
function headlineOf(facts: SealedRoundFacts, settled: readonly Confirmation[]): Confirmation {
  const unjudged = settled.find(s => isUnjudged(s.result))
  if (unjudged !== undefined) return unjudged
  const claimed = facts.exclusiveNonAuthzMint
    ? settled.filter(s => {
        const route = resolveOracleRoute(s.oracle)
        return route !== null && routeSettlesNonAuthz(route)
      })
    : settled
  const pool = claimed.length > 0 ? claimed : settled
  const isJudged = ({ result }: Confirmation) =>
    isVerdictBearingReject(result) && result.reasonCode !== 'missing_mutation_canary'
  const primary = pool.find(isJudged) ?? pool[0]!
  return openClaimBeside(facts, settled, primary) ?? primary
}

/** The name a candidate's claim is sealed under: a read and a write route of one kernel are one claim. */
const sealedClaimOf = (oracle: string): string =>
  resolveOracleRoute(oracle)?.spec.sealedAs ?? oracle

/** The rejection states no fact against its claim: the claim is open, or the attempt is a registered defect. */
function onlyFellShort({ reasonCode }: RoundExecutionResult): boolean {
  if (reasonCode === EFFECT_POLICY_OPEN) return true
  const code = readRejectCode(reasonCode)
  return code.kind === 'registered' && isAttemptDefect(code.cls, code.code)
}

/**
 * The candidate that left the very claim `primary` failed to set up open to policy review (`null`: none, or the round's wire
 * answers it). Only registered attempt defects give way: a sibling of that claim that shows the target safe or a tainted value
 * is a fact against it wherever it stands in the set, so the open claim then never leads.
 */
function openClaimBeside(
  facts: SealedRoundFacts,
  settled: readonly Confirmation[],
  primary: Confirmation,
): Confirmation | null {
  const claim = sealedClaimOf(primary.oracle)
  const ofClaim = settled.filter(s => sealedClaimOf(s.oracle) === claim)
  if (!ofClaim.every(s => onlyFellShort(s.result))) return null
  const rejects = settled.map(candidateRejectOf)
  const { open } = openPolicyClaimsOf(rejects, scopedVetoesOf(facts, rejects))
  return (
    ofClaim.find(
      ({ oracle, result }) => result.reasonCode === EFFECT_POLICY_OPEN && open.includes(oracle),
    ) ?? null
  )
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

/** The two rounds of a proof as its verdict reads them. */
export interface ProofRounds {
  readonly r1: RoundExecutionResult
  readonly r2: RoundExecutionResult
}

/** A settled round's confirmations, each under the probe name both rounds share. */
function confirmationsOf(r: RoundExecutionResult): ReadonlyMap<ConfirmedClaim, Confirmation> {
  if (r.witness?.kind !== 'settled') return new Map()
  const { oracle, settledAs, alsoConfirmed, markedProbeId } = r.witness
  return new Map(
    [{ oracle, settledAs, result: r }, ...alsoConfirmed].map(c => {
      const isMarked = otherProbeOf(c.result, markedProbeId) === null
      return [confirmedClaimOf(c, isMarked ? MARKED_PROBE : OTHER_PROBE), c]
    }),
  )
}

/**
 * A universal proof's two confirmed rounds as the verdict reads them: two fresh set settlements, of which only the claims
 * BOTH confirmed stand (`K1 ∩ K2`, {@link resolveConfirmedSet}), each round narrowed to them in round 1's order. A round 2
 * that reproduces a claim under another wrapper is that one confirmation, reported under round 1's oracle. None in common
 * rejects `round2_divergence`; a contradiction in either round `premise_conflict`.
 */
export function universalRoundTwo(
  { r1, r2 }: ProofRounds,
  onCounter: (name: string) => void,
): ProofRounds {
  const [k1, k2] = [confirmationsOf(r1), confirmationsOf(r2)]
  const candidates = r2.witness?.kind === 'settled' ? r2.witness.candidates : []
  const held = (c: ConfirmedClaim): Confirmation => (k1.get(c) ?? k2.get(c))!
  const resolution = resolveConfirmedSet([...k1.keys()], [...k2.keys()])
  switch (resolution.kind) {
    case 'confirmed': {
      const kept = resolution.reproduced
      const narrowed = (
        r: RoundExecutionResult,
        side: 'round1' | 'round2',
      ): RoundExecutionResult => {
        const stands = kept.map(c => {
          const { oracle, settledAs } = held(c.round1)
          return { oracle, settledAs, result: held(c[side]).result }
        })
        if (r.witness?.kind !== 'settled') return r
        const { markedProbeId, candidates: names, unsettled } = r.witness
        return settledResult([stands[0]!, ...stands.slice(1)], names, unsettled, markedProbeId)
      }
      if (kept.length < Math.max(k1.size, k2.size))
        onCounter('coding_prove.universal.unreproduced_claim_dropped')
      return { r1: narrowed(r1, 'round1'), r2: narrowed(r2, 'round2') }
    }
    case 'conflict': {
      onCounter(`coding_prove.universal.${PREMISE_CONFLICT}`)
      const [a, b] = resolution.claims
      return { r1, r2: conflictResult([citationOf(held(a)), citationOf(held(b))], candidates) }
    }
    case 'round2_divergence':
    case 'unconfirmed': {
      onCounter(`coding_prove.universal.${ROUND2_DIVERGENCE}`)
      const cited = (k: ReadonlyMap<ConfirmedClaim, Confirmation>) =>
        [...k.values()].map(citationOf)
      return { r1, r2: divergenceResult(cited(k1), cited(k2), candidates) }
    }
    default:
      return assertNever(resolution, 'ConfirmedSetResolution')
  }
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
