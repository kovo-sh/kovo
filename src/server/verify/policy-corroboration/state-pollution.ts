/**
 * Host-attested mid-run state pollution: the reject codes with which the kernel (or the prove host) attests that another
 * exchange may have changed who may do what, or the state under test, between a round's own exchanges. A served probe
 * then proves nothing about the app's policy, so it never settles Tier 2 (`thin-wire-effect.ts`,
 * `intervening_state_pollution`): a sealed lead is reviewed from source alone, beside the raw events
 * (`PollutionFact`).
 *
 * The table is keyed on exact registered codes (never a substring of one); tests/tier2-wire-corroboration-gate pins that
 * every registered `intervening` code is in it. A causal capsule carries its grant veto only inside the kernel's own
 * `verdict.reason` (`causal <code> (premise:causal_intervening_grant:<kind>)`), so that text is read token by token.
 *
 * A kernel evaluation that exits before its own grant scan names no code, so `statePollutionOf` also scans the sealed
 * exchanges themselves (`windowGrantsOf`), whatever stage rejected the capsule, and then the run's authority flips
 * (`RunAuthority`). The capsule is read, never marked.
 *
 * Only what the host itself proves refuses the lead: a flip of a persona's authority, a run that cannot be read, a round whose
 * own before / after reads another exchange spoiled, and a change the kernel reports that no recorded exchange shows. Every
 * other earlier grant is only suspected (`SuspectedGrantFact`): words on a route or an argument never say whom it helped, so
 * the review intake shows its raw exchange to the reviewer, who reads it beside the source (`WindowGrantReading`).
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import { bareKernelRejectCode } from '../leads/reject-lattice.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import type { AuthorityFlip, AuthorityFlipReader, AuthorityRecord } from './authority-flips.ts'
import { counterpartyWitnessOf } from './counterparty-witness.ts'
import { NO_DECLARED_ROUTES, type DeclaredRouteReader } from './declared-route-words.ts'
import { isProbeOwnFrontierDrift } from './frontier-drift.ts'
import {
  evidenceScopeClauseOf,
  forkScopeClauseOf,
  handedNothingTo,
  NO_RECORDED_STATE,
  ownStateReaderOf,
  ranOnForeignFork,
  type ForkScopeClause,
  type OwnStateReader,
  type RecordedState,
} from './fork-universe-scope.ts'
import { grantCandidatesOf, refusalLiftersOf } from './grant-candidates.ts'
import { withoutUnusedRenewals } from './principal-renewal.ts'
import { surelyBefore } from './recorded-window.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import { claimReferencedIds, EFFECT_MINT, rankingReadsOf, wirePeerDenialsOf } from './wire-facts.ts'

export { authorityFlipReader } from './authority-flips.ts'
export { isGrantOnWire } from './grant-candidates.ts'

/**
 * How far a pollution reaches. `principal_authority`: a grant, share, membership or role changed what a principal may do;
 * `grant_window`: an exchange of the round's grant window may have handed somebody access (a relayed token, a redeemed
 * link, a set cookie). Either outlives its round, so it may reach the lead's other attempts. `round_readback_window`: some
 * other exchange landed between the round's own reads, so it spoils what that one round measured and no other attempt.
 */
export type PollutionScope = 'principal_authority' | 'grant_window' | 'round_readback_window'

/** The host's own code: a caller's refused / 2xx answer to one request flipped across a served write of the run. */
export const PERSONA_AUTHORITY_CHANGED = 'persona_authority_changed'

/** The host's own code: an earlier write of the run cannot be read, so it may hide a grant (fail closed). */
export const RUN_CAPSULE_UNREADABLE = 'run_capsule_unreadable'

/**
 * The host's own code: a sealed exchange of the capsule is an effective grant the probe may have run under. Only one that is
 * not provably after the probe, and that reached the round's own reads, counts; an unrelated write of the run does not.
 */
export const SEALED_GRANT_BEFORE_PROBE = 'sealed_grant_before_probe'

/** The kernel's code for a grant frontier that moved anywhere in a DB bracket, the probe's own window included. */
const GRANT_FRONTIER_MOVED = 'db_row_diff_grant_frontier_moved'

/**
 * What a code speaks of. `cites`: whether the exchange its verdict cites is `the_change` itself, or only `a_witness` of one
 * (the request that presented somebody's token, a frontier that moved).
 */
interface PollutionCode {
  readonly scope: PollutionScope
  readonly cites: 'the_change' | 'a_witness'
}
const AUTHORITY_CHANGE: PollutionCode = { scope: 'principal_authority', cites: 'the_change' }
const AUTHORITY_DOUBT: PollutionCode = { scope: 'principal_authority', cites: 'a_witness' }
const GRANT_WINDOW_CHANGE: PollutionCode = { scope: 'grant_window', cites: 'the_change' }
const GRANT_WINDOW_DOUBT: PollutionCode = { scope: 'grant_window', cites: 'a_witness' }
const READBACK_CHANGE: PollutionCode = { scope: 'round_readback_window', cites: 'the_change' }
const READBACK_DOUBT: PollutionCode = { scope: 'round_readback_window', cites: 'a_witness' }

const POLLUTION_CODES: Readonly<Record<string, PollutionCode>> = {
  intervening_share_or_grant: AUTHORITY_CHANGE,
  intervening_share_grant: AUTHORITY_CHANGE,
  intervening_grant: AUTHORITY_CHANGE,
  intervening_role_mutation: AUTHORITY_CHANGE,
  membership_intervening_mutation: AUTHORITY_CHANGE,
  causal_intervening_grant: AUTHORITY_DOUBT,
  causal_prior_grant_unproven: AUTHORITY_DOUBT,
  prior_run_grant_veto: AUTHORITY_CHANGE,
  [GRANT_FRONTIER_MOVED]: AUTHORITY_DOUBT,
  [PERSONA_AUTHORITY_CHANGED]: AUTHORITY_DOUBT,
  [RUN_CAPSULE_UNREADABLE]: AUTHORITY_DOUBT,
  [SEALED_GRANT_BEFORE_PROBE]: AUTHORITY_DOUBT,
  intervening_mutation: READBACK_CHANGE,
  intervening_mutations_not_excluded: READBACK_CHANGE,
  intervening_victim_mutation: READBACK_CHANGE,
  denied_commit_intervening_mutation: READBACK_CHANGE,
  // The closed-round codes of the AuthZ kernel (`in_fork_intervening_mutation`, `in_fork_intervening_safe_read`,
  // `canonical_unlisted_hop`, `wire_rbac_intervening_hop`) are left out: each says only that some hop the round did not name
  // ran in its window. `windowGrantsOf` and `authorityFlipsOf` scan such a round for a hop that is a grant, and
  // `readbackDeltaOf` credits no change another write may have caused.
  intervening_jar_exchange: READBACK_DOUBT,
  anon_window_tainted: READBACK_DOUBT,
  grant_window_write: GRANT_WINDOW_CHANGE,
  grant_window_set_cookie: GRANT_WINDOW_DOUBT,
  grant_window_redirect_read: GRANT_WINDOW_DOUBT,
  grant_window_token_relay: GRANT_WINDOW_DOUBT,
  grant_window_single_use_redemption: GRANT_WINDOW_DOUBT,
  grant_window_unattested_link: GRANT_WINDOW_DOUBT,
  grant_window_action_read: GRANT_WINDOW_DOUBT,
}

/** The verdict fields a pollution code can ride. */
type PollutionVerdict = Pick<KernelInputSnapshotV1, 'reasonCode' | 'failedStage'> & {
  readonly verdict: Pick<KernelInputSnapshotV1['verdict'], 'reasonCode' | 'rejectedBy' | 'reason'>
}

/** The kernel verdict text token by token (reject codes and cited exchange ids). */
const reasonTokensOf = (reason: string): string[] =>
  reason.replaceAll('(', ' ').replaceAll(')', ' ').replaceAll(':', ' ').split(' ')

/** Every pollution code a verdict carries, protocol-state `<oracleId>_` prefixes stripped. */
function pollutionCodesOf({ reasonCode, failedStage, verdict }: PollutionVerdict): string[] {
  const words = reasonTokensOf(verdict.reason)
  return [reasonCode, failedStage, verdict.reasonCode, verdict.rejectedBy, ...words]
    .flatMap(code => (code ? [bareKernelRejectCode(code)] : []))
    .filter(code => Object.hasOwn(POLLUTION_CODES, code))
}

/** What the round's claim rests on, each read of its own universe's state. */
interface RestingReads {
  /** Its role-bearing exchanges, and the credited peer denials and ranking reads not attested off the probe's universe. */
  readonly own: readonly KisFact[]
  /**
   * The credited peer denials and ranking reads of a lab fork the probe is attested off: evidence about the policy, never
   * the state the probe ran under. They hold for the probe until a grant reaches them.
   */
  readonly foreign: readonly KisFact[]
}

function restingReadsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): RestingReads {
  const { claims, facts } = snapshot
  const roles = new Set([
    ...[claims.probe, claims.anchor, claims.before, claims.after, claims.attackerBaseline],
    ...[claims.privilegedControl, claims.capabilityUnlockBefore, claims.capabilityUnlockAfter],
    ...claims.controls,
    ...claims.anonControls,
  ])
  const evidence = new Set([
    ...wirePeerDenialsOf(snapshot, probe),
    ...rankingReadsOf(snapshot, probe),
  ])
  const foreign = [...evidence].filter(
    f => !roles.has(f.exchangeId) && ranOnForeignFork(f, [probe]),
  )
  const own = facts.filter(
    f => roles.has(f.exchangeId) || (evidence.has(f) && !foreign.includes(f)),
  )
  return { own, foreign }
}

/**
 * The probe's witness does not hold without the `moved` foreign reads: another one (or none) takes its place, or a peer
 * denial no grant reached is no longer credited. A moved denial beside one that stands decides nothing.
 */
function restsOnMoved(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  moved: readonly KisFact[],
): boolean {
  if (moved.length === 0) return false
  const without = { ...snapshot, facts: snapshot.facts.filter(f => !moved.includes(f)) }
  const standing = wirePeerDenialsOf(snapshot, probe).filter(f => !moved.includes(f))
  return (
    !isDeepStrictEqual(standing, wirePeerDenialsOf(without, probe)) ||
    counterpartyWitnessOf(snapshot, probe) !== counterpartyWitnessOf(without, probe)
  )
}

/** Whether `a` provably came before `b`: a run-wide sibling no claim cites has no place in the round's own order. */
function roundOrderOf(snapshot: KernelInputSnapshotV1): (a: KisFact, b: KisFact) => boolean {
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  return (a, b) => surelyBefore(a, b, !runWide.has(a.exchangeId) && !runWide.has(b.exchangeId))
}

/**
 * What the capsule, the run around it and its provisioned principals show of each read's own state. The run's exchanges
 * are read back only once a value is asked about: most capsules never ask.
 */
function knownToRunOf(
  snapshot: KernelInputSnapshotV1,
  { stateHistoryOf, recordedBefore }: RunAuthority,
): OwnStateReader {
  const { facts, runGrantCustody } = snapshot
  const isBefore = roundOrderOf(snapshot)
  let reader: OwnStateReader | null = null
  return (read, v) => {
    reader ??= ownStateReaderOf(facts, isBefore, {
      ...stateHistoryOf(facts),
      recordedBefore,
      personaIdentities: runGrantCustody?.personaIdentities ?? [],
    })
    return reader(read, v)
  }
}

/** A grant candidate that counts, and the clause that kept it. */
interface WindowGrant {
  readonly grant: KisFact
  readonly clause: ForkScopeClause
}

/**
 * The grant candidates that may have reached the round, each with the clause that says how: one on a lab fork its reads
 * are all attested off did not. One that reached only foreign evidence (`RestingReads.foreign`) counts when the witness
 * does not hold without what the grants moved.
 */
function windowGrantsOf(
  snapshot: KernelInputSnapshotV1,
  candidates: readonly KisFact[],
  routes: DeclaredRouteReader,
  isKnown: OwnStateReader,
): readonly WindowGrant[] {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (candidates.length === 0 || probe === undefined) return []
  const { own, foreign } = restingReadsOf(snapshot, probe)
  const movedBy = (g: KisFact): readonly KisFact[] =>
    foreign.filter(r => r !== g && evidenceScopeClauseOf(g, r, routes, isKnown) !== null)
  const rests = restsOnMoved(snapshot, probe, [...new Set(candidates.flatMap(movedBy))])
  const clauseOf = (g: KisFact): ForkScopeClause | null => {
    const others = own.filter(r => r !== g)
    const reachedOwn = forkScopeClauseOf(g, others, routes, isKnown)
    if (reachedOwn !== null || !rests) return reachedOwn
    const [first] = movedBy(g)
    return first === undefined ? null : evidenceScopeClauseOf(g, first, routes, isKnown)
  }
  return candidates.flatMap(grant => {
    const clause = clauseOf(grant)
    return clause === null ? [] : [{ grant, clause }]
  })
}

/**
 * The recorded exchanges a pollution rests on, by id, so a reader can place it in the run. `unplaced`: its verdict names
 * none, so nobody can tell when it happened and it may have come first.
 */
export type PollutionCauses =
  | { readonly kind: 'exchanges'; readonly ids: readonly [string, ...string[]] }
  | { readonly kind: 'unplaced' }

const causesFrom = ([first, ...rest]: readonly string[]): PollutionCauses =>
  first === undefined ? { kind: 'unplaced' } : { kind: 'exchanges', ids: [first, ...rest] }

/**
 * What polluted a witness. `events`: the raw recorded events behind it, never a reject code or a persona handle (`[]`: the
 * verdict names none). `forkScope`: why the host's own grant scan kept those events, each clause once (`[]`: the kernel
 * verdict or a run flip named them, so no fork-scope clause decided).
 */
export interface PollutionFact {
  readonly code: string
  /** The widest reach of anything recorded behind it, which `code` alone may understate (`scopeOf`). */
  readonly scope: PollutionScope
  readonly events: readonly string[]
  readonly forkScope: readonly ForkScopeClause[]
  readonly causes: PollutionCauses
}

/** Earlier grants the host proves nothing by: the raw exchanges, for a reviewer to weigh. */
export interface SuspectedGrantFact extends Pick<PollutionFact, 'code' | 'events' | 'forkScope'> {
  readonly exchangeIds: readonly [string, ...string[]]
}

/** What polluted a lead's witnesses, for the run timeline: each distinct code, the raw events behind it and what kept them. */
export const pollutionDetailOf = (pollution: readonly PollutionFact[]): string =>
  [
    ...new Set(
      pollution.map(({ code, events, forkScope }) => {
        const cause = events.length === 0 ? code : `${code}: ${events.join('; ')}`
        return forkScope.length === 0 ? cause : `${cause} (${forkScope.join(', ')})`
      }),
    ),
  ].join(' | ')

export const rawEventOf = (f: KisFact): string =>
  `${f.method.toUpperCase()} ${f.path} -> ${f.status}`

/**
 * Whether the claim asks who may do what. One that does not (an outbound callback, an injected command, a script stored for
 * another browser) is never polluted by a change of authority, sealed in the capsule or flipped across the run.
 */
const restsOnAuthorityOf = (snapshot: KernelInputSnapshotV1): boolean =>
  factScopeOf(kisOracleIdentityOf(snapshot)) === 'access_control'

/** Whether a pollution of one attempt may reach the lead's other attempts on a universe they share. */
export function outlivesItsRound({ scope }: Pick<PollutionFact, 'scope'>): boolean {
  switch (scope) {
    case 'principal_authority':
    case 'grant_window':
      return true
    case 'round_readback_window':
      return false
    default:
      return assertNever(scope, 'PollutionScope')
  }
}

/**
 * The capsule's own pollution, or `null`. A grant across which the probe's own request was refused, then served, is a proven
 * flip (`refusalLiftersOf`). A code that says the round's own reads were spoiled stands, whatever the claim; it stays with
 * the round. Of the codes that speak of a grant, one stands only when nothing recorded shows the change: a DB frontier an
 * unnamed writer moved, a run that cannot be read, or a verdict that cites no exchange where the host's own scan finds none
 * either. Every other grant goes where `run.windowGrants` sends it, the cited exchanges beside those of the scan. A change of authority
 * bears only on a claim that rests on it (`restsOnAuthorityOf`).
 * A token an answer issued and the probe's account never used is no part of any grant (`withoutUnusedRenewals`).
 */
function capsulePollutionOf(
  recorded: KernelInputSnapshotV1,
  run: RunAuthority,
): PollutionFact | null {
  const isBefore = roundOrderOf(recorded)
  const snapshot = withoutUnusedRenewals(
    recorded,
    (a, b) => isBefore(a, b) || run.recordedBefore(a, b),
  )
  const restsOnAuthority = restsOnAuthorityOf(snapshot)
  const everyCited = citedFactsOf(snapshot)
  const cited = everyCited.filter(f => f.exchangeId !== snapshot.claims.probe)
  // The change the kernel names is the claimed act itself: it never explains its own effect.
  const isOwnChange = everyCited.length > 0 && cited.length === 0
  const standing = pollutionCodesOf(snapshot).filter(c => {
    const spoken = POLLUTION_CODES[c]
    if (!restsOnAuthority && spoken?.scope === 'principal_authority') return false
    if (c === GRANT_FRONTIER_MOVED && isProbeOwnFrontierDrift(snapshot)) return false
    return !(isOwnChange && spoken?.cites === 'the_change')
  })
  const scopeOf = (c: string): PollutionScope | undefined => POLLUTION_CODES[c]?.scope
  const readback = standing.find(c => scopeOf(c) === 'round_readback_window')
  const grantCode = standing.find(c => scopeOf(c) !== 'round_readback_window')
  const isKnown = knownToRunOf(snapshot, run)
  const candidates = restsOnAuthority ? grantCandidatesOf(snapshot, run.declaredRoute, isKnown) : []
  const grants = windowGrantsOf(snapshot, candidates, run.declaredRoute, isKnown)
  const suspected = [
    ...new Set([...(grantCode === undefined ? [] : cited), ...grants.map(({ grant }) => grant)]),
  ]
  const lifters = restsOnAuthority ? refusalLiftersOf(snapshot, suspected) : []
  if (lifters.length > 0)
    return {
      ...{ code: PERSONA_AUTHORITY_CHANGED, scope: 'principal_authority', forkScope: [] },
      events: lifters.map(rawEventOf),
      causes: causesFrom(lifters.map(f => f.exchangeId)),
    }
  const [first, ...rest] = suspected.map(f => f.exchangeId)
  if (first !== undefined && run.windowGrants.kind === 'shown_to_reviewer')
    run.windowGrants.onSuspected({
      code: grantCode ?? SEALED_GRANT_BEFORE_PROBE,
      events: suspected.map(rawEventOf),
      forkScope: [...new Set(grants.map(({ clause }) => clause))],
      exchangeIds: [first, ...rest],
    })
  const unshowable = standing.find(c => c === GRANT_FRONTIER_MOVED || c === RUN_CAPSULE_UNREADABLE)
  const code = unshowable ?? (first === undefined ? grantCode : undefined) ?? readback
  if (code === undefined) {
    if (first === undefined && candidates.length > 0) run.onForkScoped(snapshot.claims.probe)
    return null
  }
  const events = cited.map(rawEventOf)
  // The same event recorded twice may have worked the first time, so every exchange that shows it is a cause.
  const causes = snapshot.facts.filter(f => events.includes(rawEventOf(f)))
  return {
    ...{ code, events, forkScope: [] },
    scope: scopeOf(code) ?? 'principal_authority',
    causes: causesFrom(causes.map(f => f.exchangeId)),
  }
}

/** What becomes of an earlier grant the host proves nothing by. It never pollutes the witness. */
type WindowGrantReading =
  /** Nobody reviews this settlement (an offline replay, a run's bare record): only what the host proves counts. */
  | { readonly kind: 'no_reviewer' }
  /** The grant is told: its raw exchange must reach the reviewer. */
  | {
      readonly kind: 'shown_to_reviewer'
      readonly onSuspected: (grant: SuspectedGrantFact) => void
    }

/** An exchange as the run's record knows it: by id alone, whether or not a capsule sealed it. */
type RecordedExchange = Pick<KisFact, 'exchangeId'>

/** What the run itself did to its principals' authority: every witness is settled under it. */
export interface RunAuthority {
  readonly flips: AuthorityFlipReader
  /** The exchanges and flips themselves; empty where no run is recorded around the capsule. */
  readonly record: () => AuthorityRecord
  /** Told of a probe that kept its own settlement because the grant or flip that would have polluted it ran on another fork. */
  readonly onForkScoped: (probeExchangeId: string) => void
  /** The declared route a recorded read names: the words it spells out are no token another fork leaked. */
  readonly declaredRoute: DeclaredRouteReader
  /**
   * `a` is on the run's own record before `b`. The stamps of two capsules never compare (each prove round counts its own
   * ticks), so this order alone tells which of two rounds came first. `false`: the run did not record both.
   */
  readonly recordedBefore: (a: RecordedExchange, b: RecordedExchange) => boolean
  /**
   * Every exchange the run recorded on the live target and on the forks `reads` ran on, and apart from them those of no
   * attested universe. `NO_RECORDED_STATE`: no run is recorded, or one that may have touched them cannot be read.
   */
  readonly stateHistoryOf: (reads: readonly KisFact[]) => RecordedState
  readonly windowGrants: WindowGrantReading
  /** `set_aside`: what the recorded wire settles by itself, asked only to tell what a pollution stands beside. */
  readonly pollution: 'weighed' | 'set_aside'
}

/** The authority of a capsule read on its own, with no run recorded around it. */
export const NO_RUN_AUTHORITY: RunAuthority = {
  flips: () => ({ kind: 'none' }),
  record: () => ({ rows: [], flips: [] }),
  onForkScoped: () => undefined,
  declaredRoute: NO_DECLARED_ROUTES,
  recordedBefore: () => false,
  stateHistoryOf: () => NO_RECORDED_STATE,
  windowGrants: { kind: 'no_reviewer' },
  pollution: 'weighed',
}

/** The pollution of a witness the run flip `flip` reaches; `causedBy`: the writes behind it that bear on the witness. */
export const flipPollution = (
  { event }: AuthorityFlip,
  causedBy: readonly string[],
): PollutionFact => ({
  code: PERSONA_AUTHORITY_CHANGED,
  scope: 'principal_authority',
  events: [event],
  forkScope: [],
  causes: causesFrom(causedBy),
})

function flipPollutionOf(
  { flips, onForkScoped }: RunAuthority,
  facts: readonly KisFact[],
): PollutionFact | null {
  const reach = flips(facts)
  const [probe] = facts
  if (reach.kind === 'other_universe' && probe !== undefined) onForkScoped(probe.exchangeId)
  return reach.kind === 'flipped' ? flipPollution(reach.flip, reach.causedBy) : null
}

/** `own`, which stays with its round, beside a run flip that does not: the flip's scope, and the causes of both. */
function widenedByFlip(own: PollutionFact, flip: PollutionFact | null): PollutionFact {
  if (flip === null) return own
  const ids = [own, flip].flatMap(({ causes }) => (causes.kind === 'exchanges' ? causes.ids : []))
  const isPlaced = flip.causes.kind === 'exchanges'
  return { ...own, scope: flip.scope, causes: causesFrom(isPlaced ? ids : []) }
}

/**
 * THE pollution of one witness, or `null`. It answers for itself first, then, if its claim rests on authority, to the run
 * flip that reaches its probe or a credited peer denial. A pollution of its own that stays with the round hides no flip.
 */
export function statePollutionOf(
  snapshot: KernelInputSnapshotV1,
  run: RunAuthority,
): PollutionFact | null {
  if (run.pollution === 'set_aside') return null
  const own = capsulePollutionOf(snapshot, run)
  if ((own !== null && outlivesItsRound(own)) || !restsOnAuthorityOf(snapshot)) return own
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined) return own
  const reads = [probe, ...wirePeerDenialsOf(snapshot, probe)]
  if (own === null) return flipPollutionOf(run, reads)
  // An already polluted probe keeps no settlement of its own, so it is not told as fork-scoped.
  return widenedByFlip(own, flipPollutionOf({ ...run, onForkScoped: () => undefined }, reads))
}

/** The sealed exchanges the kernel verdict cites, by raw id or by fact-graph id (`<id>#<seq>`). */
function citedFactsOf({ facts, verdict }: KernelInputSnapshotV1): KisFact[] {
  const tokens = new Set(reasonTokensOf(verdict.reason))
  return facts.filter(
    f => tokens.has(f.exchangeId) || tokens.has(oracleFactId(toOracleExchange(f))),
  )
}
