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
 * One pollution is only suspected: a grant no recorded fact ties to the probe (`SuspectedGrantFact`). It landed in the
 * round's window, or ran on another fork and showed a sealed value that no recorded exchange presented. The review intake
 * shows its raw exchange to the reviewer (`WindowGrantReading`); every other reader counts it as pollution.
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import { concreteRequestKeyOf, leadPathTemplateOf } from '../../core/url/lead-operation-key.ts'
import { bareKernelRejectCode } from '../leads/reject-lattice.ts'
import type { RunWireSummary, WireTarget } from '../leads/run-wire-rows.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { counterpartyWitnessOf } from './counterparty-witness.ts'
import { NO_DECLARED_ROUTES, type DeclaredRouteReader } from './declared-route-words.ts'
import { isProbeOwnFrontierDrift } from './frontier-drift.ts'
import {
  evidenceScopeClauseOf,
  forkScopeClauseOf,
  handedNothingTo,
  hidValueNonePresented,
  ranOnForeignFork,
  type ForkScopeClause,
} from './fork-universe-scope.ts'
import { grantCandidatesOf, surelyBefore, type GrantCandidate } from './grant-candidates.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  claimReferencedIds,
  mayNameSameObject,
  statusMayHaveLanded,
  rankingReadsOf,
  wirePeerDenialsOf,
} from './wire-facts.ts'

export { isGrantOnWire, surelyBefore } from './grant-candidates.ts'

/**
 * `principal_authority`: a grant, share, membership or role changed what a principal may do; `round_state`: some write or
 * session exchange landed in this round's own window.
 */
type PollutionScope = 'principal_authority' | 'round_state'

/** The host's own code: a persona's 403 / 2xx answer to one request flipped across a served write of the run. */
export const PERSONA_AUTHORITY_CHANGED = 'persona_authority_changed'

/** The host's own code: an earlier write of the run cannot be read, so it may hide a grant (fail closed). */
export const RUN_CAPSULE_UNREADABLE = 'run_capsule_unreadable'

/** The host's own code: a sealed exchange of the capsule is an effective grant the probe may have run under. */
export const SEALED_GRANT_BEFORE_PROBE = 'sealed_grant_before_probe'

/** The kernel's code for a grant frontier that moved anywhere in a DB bracket, the probe's own window included. */
const GRANT_FRONTIER_MOVED = 'db_row_diff_grant_frontier_moved'

const POLLUTION_CODES: Readonly<Record<string, PollutionScope>> = {
  intervening_share_or_grant: 'principal_authority',
  intervening_share_grant: 'principal_authority',
  intervening_grant: 'principal_authority',
  intervening_role_mutation: 'principal_authority',
  membership_intervening_mutation: 'principal_authority',
  causal_intervening_grant: 'principal_authority',
  causal_prior_grant_unproven: 'principal_authority',
  prior_run_grant_veto: 'principal_authority',
  [GRANT_FRONTIER_MOVED]: 'principal_authority',
  [PERSONA_AUTHORITY_CHANGED]: 'principal_authority',
  [RUN_CAPSULE_UNREADABLE]: 'principal_authority',
  [SEALED_GRANT_BEFORE_PROBE]: 'principal_authority',
  intervening_mutation: 'round_state',
  intervening_mutations_not_excluded: 'round_state',
  intervening_victim_mutation: 'round_state',
  denied_commit_intervening_mutation: 'round_state',
  // The closed-round codes of the AuthZ kernel (`in_fork_intervening_mutation`, `in_fork_intervening_safe_read`,
  // `canonical_unlisted_hop`, `wire_rbac_intervening_hop`) are left out: each says only that some hop the round did not name
  // ran in its window. `windowGrantsOf` and `authorityFlipsOf` scan such a round for a hop that is a grant, and
  // `readbackDeltaOf` credits no change another write may have caused.
  intervening_jar_exchange: 'round_state',
  anon_window_tainted: 'round_state',
  grant_window_write: 'round_state',
  grant_window_set_cookie: 'round_state',
  grant_window_redirect_read: 'round_state',
  grant_window_token_relay: 'round_state',
  grant_window_single_use_redemption: 'round_state',
  grant_window_unattested_link: 'round_state',
  grant_window_action_read: 'round_state',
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

/** A grant candidate that counts, and the clause that kept it. */
interface WindowGrant extends GrantCandidate {
  readonly clause: ForkScopeClause
}

/**
 * The grant candidates that may have reached the round, each with the clause that says how: one on a lab fork its reads
 * are all attested off did not. One that reached only foreign evidence (`RestingReads.foreign`) counts when the witness
 * does not hold without what the grants moved. A safe read that only its route word calls a grant changed nothing on a
 * fork the probe is attested off, so it counts there only by a value it handed to one of the round's reads. One that
 * counts for a hidden value alone (`hidden_value_shown`), which no exchange of the probe's state or of the round's evidence
 * presented, is tied by nothing.
 */
function windowGrantsOf(
  snapshot: KernelInputSnapshotV1,
  scanned: readonly GrantCandidate[],
  routes: DeclaredRouteReader,
): readonly WindowGrant[] {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (scanned.length === 0 || probe === undefined) return []
  const { own, foreign } = restingReadsOf(snapshot, probe)
  const isInertWord = ({ grant, basis }: GrantCandidate): boolean =>
    basis === 'route_word' &&
    ranOnForeignFork(grant, [probe]) &&
    [...own, ...foreign].every(r => r === grant || handedNothingTo(grant, r, routes))
  const candidates = scanned.filter(c => !isInertWord(c))
  const movedBy = (g: KisFact): readonly KisFact[] =>
    foreign.filter(r => r !== g && evidenceScopeClauseOf(g, r, routes) !== null)
  const rests = restsOnMoved(snapshot, probe, [
    ...new Set(candidates.flatMap(c => movedBy(c.grant))),
  ])
  const stateMovedBy = (g: KisFact): readonly KisFact[] =>
    movedBy(g).filter(r => evidenceScopeClauseOf(g, r, routes) !== 'hidden_value_shown')
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const isBefore = (a: KisFact, b: KisFact): boolean =>
    surelyBefore(a, b, !runWide.has(a.exchangeId) && !runWide.has(b.exchangeId))
  const besideProbe = snapshot.facts.filter(f => !ranOnForeignFork(f, [probe]))
  const isUnpresented = (g: KisFact, clause: ForkScopeClause): boolean =>
    clause === 'hidden_value_shown' &&
    hidValueNonePresented(
      g,
      [...new Set([...own, ...foreign, ...besideProbe])].filter(r => r !== g),
      routes,
      isBefore,
    ) &&
    (stateMovedBy(g).length === 0 ||
      !restsOnMoved(snapshot, probe, [...new Set(candidates.flatMap(c => stateMovedBy(c.grant)))]))
  const clauseOf = (g: KisFact): ForkScopeClause | null => {
    const others = own.filter(r => r !== g)
    const reachedOwn = forkScopeClauseOf(g, others, routes)
    if (reachedOwn !== null || !rests) return reachedOwn
    const [first] = movedBy(g)
    return first === undefined ? null : evidenceScopeClauseOf(g, first, routes)
  }
  return candidates.flatMap(candidate => {
    const clause = clauseOf(candidate.grant)
    if (clause === null) return []
    const tie = isUnpresented(candidate.grant, clause) ? 'window_only' : candidate.tie
    return [{ ...candidate, tie, clause }]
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
  readonly events: readonly string[]
  readonly forkScope: readonly ForkScopeClause[]
  readonly causes: PollutionCauses
}

/** A pollution no recorded fact ties to the probe: the raw exchanges behind it, for a reviewer to weigh. */
export interface SuspectedGrantFact extends PollutionFact {
  readonly exchangeIds: readonly string[]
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

const rawEventOf = (f: KisFact): string => `${f.method.toUpperCase()} ${f.path} -> ${f.status}`

/**
 * The capsule's own pollution: the code its verdict carries, else its own grant-window scan's; or `null`. Grants that are
 * all `window_only` go where `run.windowGrants` sends them; one tied grant beside them, or a kernel code, pollutes.
 * A claim that is no access-control question (an outbound callback, an injected command) never rests on who may do what,
 * so no change of authority pollutes it; a change of the round's own state still does.
 */
function capsulePollutionOf(
  snapshot: KernelInputSnapshotV1,
  run: RunAuthority,
): PollutionFact | null {
  const restsOnAuthority = factScopeOf(kisOracleIdentityOf(snapshot)) === 'access_control'
  const codes = pollutionCodesOf(snapshot).filter(
    c => restsOnAuthority || POLLUTION_CODES[c] !== 'principal_authority',
  )
  const probeOwnDrift = codes.includes(GRANT_FRONTIER_MOVED) && isProbeOwnFrontierDrift(snapshot)
  const [code] = probeOwnDrift ? codes.filter(c => c !== GRANT_FRONTIER_MOVED) : codes
  const cited =
    code === undefined
      ? []
      : citedFactsOf(snapshot).filter(f => f.exchangeId !== snapshot.claims.probe)
  const candidates =
    cited.length > 0 || !restsOnAuthority
      ? []
      : grantCandidatesOf(snapshot, run.declaredRoute, run.recordedBefore)
  const kept = windowGrantsOf(snapshot, candidates, run.declaredRoute)
  const behind = cited.length > 0 ? cited : kept.map(({ grant }) => grant)
  if (code === undefined && behind.length === 0) {
    if (candidates.length > 0) run.onForkScoped(snapshot.claims.probe)
    return null
  }
  const events = behind.map(rawEventOf)
  // The same event recorded twice may have worked the first time, so every exchange that shows it is a cause.
  const shown = snapshot.facts.filter(f => events.includes(rawEventOf(f)))
  const pollution: PollutionFact = {
    code: code ?? SEALED_GRANT_BEFORE_PROBE,
    events,
    forkScope: [...new Set(kept.map(({ clause }) => clause))],
    causes: causesFrom(shown.map(f => f.exchangeId)),
  }
  if (code !== undefined || kept.some(({ tie }) => tie === 'tied')) return pollution
  switch (run.windowGrants.kind) {
    case 'pollute':
      return pollution
    case 'shown_to_reviewer':
      run.windowGrants.onSuspected({
        ...pollution,
        exchangeIds: kept.map(({ grant }) => grant.exchangeId),
      })
      return null
    default:
      return assertNever(run.windowGrants, 'WindowGrantReading')
  }
}

/** What becomes of a grant that only its place in the round's window holds against the probe. */
type WindowGrantReading =
  | { readonly kind: 'pollute' }
  /** The witness is settled as if clean, and the grant is told: its raw exchange must reach the reviewer. */
  | {
      readonly kind: 'shown_to_reviewer'
      readonly onSuspected: (grant: SuspectedGrantFact) => void
    }

/** An exchange as the run's record knows it: by id alone, whether or not a capsule sealed it. */
type RecordedExchange = Pick<KisFact, 'exchangeId'>

/** What the run itself did to its principals' authority: every witness is settled under it. */
export interface RunAuthority {
  readonly flips: AuthorityFlipReader
  /** Told of a probe that kept its own settlement because the grant that would have polluted it ran on another fork. */
  readonly onForkScoped: (probeExchangeId: string) => void
  /** The declared route a recorded read names: the words it spells out are no token another fork leaked. */
  readonly declaredRoute: DeclaredRouteReader
  /**
   * `a` is on the run's own record before `b`. The stamps of two capsules never compare (each prove round counts its own
   * ticks), so this order alone tells which of two rounds came first. `false`: the run did not record both.
   */
  readonly recordedBefore: (a: RecordedExchange, b: RecordedExchange) => boolean
  readonly windowGrants: WindowGrantReading
  /** `set_aside`: what the recorded wire settles by itself, asked only to tell what a pollution stands beside. */
  readonly pollution: 'weighed' | 'set_aside'
}

/** The authority of a capsule read on its own, with no run recorded around it. */
export const NO_RUN_AUTHORITY: RunAuthority = {
  flips: () => ({ kind: 'none' }),
  onForkScoped: () => undefined,
  declaredRoute: NO_DECLARED_ROUTES,
  recordedBefore: () => false,
  windowGrants: { kind: 'pollute' },
  pollution: 'weighed',
}

function flipPollutionOf({ flips }: RunAuthority, facts: readonly KisFact[]): PollutionFact | null {
  const reach = flips(facts)
  return reach.kind === 'flipped'
    ? {
        ...{ code: PERSONA_AUTHORITY_CHANGED, events: [reach.flip.event], forkScope: [] },
        causes: causesFrom(reach.causedBy),
      }
    : null
}

/**
 * THE pollution of one witness, or `null`. It answers for itself first, then to the run flip that reaches its probe or a
 * credited peer denial.
 */
export function statePollutionOf(
  snapshot: KernelInputSnapshotV1,
  run: RunAuthority,
): PollutionFact | null {
  if (run.pollution === 'set_aside') return null
  const own = capsulePollutionOf(snapshot, run)
  if (own !== null) return own
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  return probe === undefined
    ? null
    : flipPollutionOf(run, [probe, ...wirePeerDenialsOf(snapshot, probe)])
}

/** One recorded broker row, in broker record order. */
export type AuthorityRow = Pick<
  RunWireSummary,
  | 'id'
  | 'origin'
  | 'method'
  | 'pathAndQuery'
  | 'personaHandle'
  | 'status'
  | 'forkId'
  | 'opId'
  | 'target'
  | 'reading'
>

/** One persona's same request answered differently across a served write of the run. */
export interface AuthorityFlip {
  readonly persona: string
  readonly origin: string
  /** The one universe whose timeline flipped. */
  readonly forkId: string
  readonly path: string
  /** What the flipped request named (an `exact_target` flip speaks for it alone). */
  readonly target: WireTarget
  /** `resource_family`: a `403` / `2xx` flip, a policy line that moved; `exact_target`: a `404 -> 2xx`. */
  readonly reach: 'resource_family' | 'exact_target'
  /** The served writes between the two answers, in record order: one of them moved the line. */
  readonly causedBy: readonly string[]
  /** The raw recorded answers, naming no persona. */
  readonly event: string
}

/** The folded path segments of a recorded path (concrete ids as `:id`). */
const foldedSegmentsOf = (path: string): string[] =>
  leadPathTemplateOf(path)
    .split('/')
    .filter(segment => segment !== '')

/** The collection a folded path lists, or whose item it names; `''` at the origin root, which is no collection. */
const collectionOf = (segments: readonly string[]): string =>
  (segments.at(-1) === ':id' ? segments.slice(0, -1) : segments).join('/')

/** `path` is on the flipped path's resource family: the same collection, or nested under the flipped path. */
function inFlippedFamily(flipped: string, path: string): boolean {
  const [from, to] = [foldedSegmentsOf(flipped), foldedSegmentsOf(path)]
  const collection = collectionOf(from)
  if (collection !== '' && collection === collectionOf(to)) return true
  // Everything is nested under the origin root, so a flip of `/` itself speaks for `/` alone.
  if (from.length === 0) return to.length === 0
  return from.length <= to.length && from.every((seg, i) => seg === to[i])
}

/**
 * A persona's authority over one resource family provably changed when its same request was answered `403` and `2xx` (either order) with a served
 * write of the run between the two (`concreteRequestKeyOf`: two calls of one `/rpc` endpoint are two requests). A `401` is a lapsed session, never a policy line (RFC 9110 §15.5.2), so it neither
 * opens nor closes a flip. A `404` may hide an object (RFC 9110 §15.5.5) or predate it, so `404 -> 2xx` across a write
 * speaks only for that persona on that target; `2xx -> 404` is an ordinary delete.
 *
 * Each universe has its own timeline, so one lab fork's write never explains another's answer. A fork is a copy of the
 * live target, so its timeline opens with what the live target saw before the fork's first exchange; nothing the live
 * target does later can reach it. A row of no attested universe may belong to any, so it joins every timeline (fail
 * closed). Within one universe a write counts whatever origin served it: the origins share one state plane.
 */
export function authorityFlipsOf(rows: readonly AuthorityRow[]): readonly AuthorityFlip[] {
  const live = new AuthorityTimeline(CANONICAL_UNIVERSE, new Map(), [], [])
  const timelines = new Map([[CANONICAL_UNIVERSE, live]])
  for (const row of rows) {
    if (row.forkId === null) {
      for (const timeline of timelines.values()) timeline.observe(row)
      continue
    }
    let timeline = timelines.get(row.forkId)
    if (timeline === undefined) {
      timeline = live.copyFor(row.forkId)
      timelines.set(row.forkId, timeline)
    }
    timeline.observe(row)
  }
  return [...timelines.values()].flatMap(t => t.flips)
}

/**
 * What a recorded answer says about a persona's authority over the target (the `authorityFlipsOf` rules): a clean typed
 * refusal inside a protocol `2xx` refuses like a `403`, but only the document it answered; else the status alone speaks.
 */
type AuthorityAnswer = 'served' | 'refused' | 'missing'
function authorityAnswerOf({ status, reading }: AuthorityRow): AuthorityAnswer | null {
  if (reading === 'refused_document') return 'refused'
  const outcome = foldStatus(status)
  if (outcomeIsOk(outcome)) return 'served'
  if (outcome.kind === 'forbidden') return 'refused'
  return outcome.kind === 'not_found' && !outcome.gone ? 'missing' : null
}

interface PriorAnswer {
  readonly answer: AuthorityAnswer
  /** The raw status, as the flip's event shows it. */
  readonly shown: string
  /** How many served writes the timeline held by then, this request's own included. */
  readonly writes: number
}

/** One universe's answers so far: each persona's last answer per request and per document, and the served writes up to it. */
class AuthorityTimeline {
  readonly flips: AuthorityFlip[]
  private readonly forkId: string
  private readonly last: Map<string, PriorAnswer>
  /** The served writes so far, by id, in record order. */
  private readonly writes: string[]

  constructor(
    forkId: string,
    last: ReadonlyMap<string, PriorAnswer>,
    writes: readonly string[],
    flips: readonly AuthorityFlip[],
  ) {
    this.forkId = forkId
    this.last = new Map(last)
    this.writes = [...writes]
    this.flips = flips.map(flip => ({ ...flip, forkId }))
  }

  copyFor(forkId: string): AuthorityTimeline {
    return new AuthorityTimeline(forkId, this.last, this.writes, this.flips)
  }

  observe(row: AuthorityRow): void {
    const { id, origin, method, pathAndQuery, personaHandle, status, opId, reading } = row
    const { objectKey, document } = row.target
    const answer = authorityAnswerOf(row)
    const inBand = reading === 'refused_document'
    const shown = inBand ? `${status} with a typed refusal` : `${status}`
    const writesBefore = this.writes.length
    // An answer is stored with its own write counted, so no request is ever its own intervening write.
    if (statusMayHaveLanded(status) && !isSafeMethod(method)) this.writes.push(id)
    if (!personaHandle || answer === null) return
    const request = concreteRequestKeyOf({
      personaHandle,
      origin,
      method,
      pathAndQuery,
      opId,
      objectKey,
    })
    const asked = JSON.stringify([request, document])
    // An in-band refusal speaks for the document it answered alone; a status speaks for the whole request.
    const scopes = inBand ? [asked] : [request, asked]
    const priors = scopes.flatMap(scope => {
      const prior = this.last.get(scope)
      return prior !== undefined && writesBefore > prior.writes ? [prior] : []
    })
    for (const scope of scopes) this.last.set(scope, { answer, shown, writes: this.writes.length })
    const lineMoved = priors.find(
      prior =>
        (prior.answer === 'refused' && answer === 'served') ||
        (prior.answer === 'served' && answer === 'refused'),
    )
    const moved =
      lineMoved ?? priors.find(prior => prior.answer === 'missing' && answer === 'served')
    if (moved === undefined) return
    const path = pathAndQuery.split('?', 1)[0] ?? ''
    const event =
      `${method.toUpperCase()} ${path} answered one persona ${moved.shown}, then ${shown}, ` +
      'across a served write'
    const reach = lineMoved ? 'resource_family' : 'exact_target'
    const { forkId } = this
    const { target } = row
    const causedBy = this.writes.slice(moved.writes, writesBefore)
    this.flips.push({
      ...{ persona: personaHandle, origin, forkId, path, target, reach, causedBy, event },
    })
  }
}

/**
 * The first run flip that reaches one of the capsule's `facts`: the same persona on the same origin, on the flipped
 * resource family or the exact target (on a multiplexed endpoint, the same call on what may be the same object:
 * `targetOf`, `undefined` for an exchange the run never recorded, whose path alone speaks). Another persona, or an
 * unrelated route of the same one, is out of reach.
 */
export const flipReaching = (
  flips: readonly AuthorityFlip[],
  facts: readonly KisFact[],
  targetOf: (fact: KisFact) => WireTarget | undefined,
): AuthorityFlip | undefined => {
  const onTarget = (flip: AuthorityFlip, f: KisFact): boolean => {
    const target = targetOf(f)
    return f.path === flip.path && (target === undefined || mayNameSameObject(flip.target, target))
  }
  return flips.find(flip =>
    facts.some(
      f =>
        f.actorPersona === flip.persona &&
        f.origin === flip.origin &&
        (flip.reach === 'exact_target' ? onTarget(flip, f) : inFlippedFamily(flip.path, f.path)),
    ),
  )
}

/** What the run's authority flips say about one capsule. */
export type AuthorityFlipReach =
  /** `flip`: the first that reaches it. `causedBy`: the writes that bear on it, behind every flip that reaches it. */
  | {
      readonly kind: 'flipped'
      readonly flip: AuthorityFlip
      readonly causedBy: readonly string[]
    }
  /** Only a reading blind to universes finds a flip: the capsule's own universe saw none. */
  | { readonly kind: 'other_universe' }
  | { readonly kind: 'none' }

export type AuthorityFlipReader = (facts: readonly KisFact[]) => AuthorityFlipReach

/**
 * Reads the run's flips for the `facts` a capsule rests on. When they all ran against ONE attested universe, only that
 * universe's flips count. Facts of several universes compare answers of different states, and an unattested one may be of
 * any, so those take every universe's flips and the run read as one timeline (fail closed).
 *
 * A flip bears on the `facts` (the probe first) only when one of the writes behind it may have come before one of them and
 * is not the probe's own request, tried now or earlier: what the probe itself moved, or what moved after every answer the
 * capsule rests on, explains none of them. A fact the run never recorded has no place, so every flip bears on it.
 */
export function authorityFlipReader(rows: readonly AuthorityRow[]): AuthorityFlipReader {
  const placeOf = new Map(rows.map((r, i) => [r.id, i]))
  const rowOf = new Map(rows.map(r => [r.id, r]))
  const targetOf = (f: KisFact): WireTarget | undefined => rowOf.get(f.exchangeId)?.target
  const flips = authorityFlipsOf(rows)
  const pooled = [...authorityFlipsOf(rows.map(r => ({ ...r, forkId: null }))), ...flips]
  // Read lazily: only the writes of the probe's own sender are ever compared.
  const requestOf = (r: AuthorityRow): string =>
    concreteRequestKeyOf({
      ...{ personaHandle: r.personaHandle ?? '', origin: r.origin, method: r.method },
      ...{ pathAndQuery: r.pathAndQuery, opId: r.opId, objectKey: r.target.objectKey },
    })
  const bearsOn = (facts: readonly KisFact[]): ((writeId: string) => boolean) => {
    const places = facts.map(f => placeOf.get(f.exchangeId) ?? Infinity)
    const last = Math.max(...places)
    const [probe] = facts
    const probed = probe === undefined ? undefined : rowOf.get(probe.exchangeId)
    const tried = probed === undefined ? null : requestOf(probed)
    const isOwnTry = (id: string): boolean => {
      const row = rowOf.get(id)
      return (
        row !== undefined &&
        !isSafeMethod(row.method) &&
        row.personaHandle === probed?.personaHandle &&
        requestOf(row) === tried
      )
    }
    return id => (placeOf.get(id) ?? 0) <= last && !isOwnTry(id)
  }
  return facts => {
    const isBearing = bearsOn(facts)
    const bears = ({ causedBy }: AuthorityFlip): boolean => causedBy.some(isBearing)
    const universes = new Set(facts.map(f => rowOf.get(f.exchangeId)?.forkId ?? null))
    const [universe = null] = universes
    const isolated = universes.size === 1 && universe !== null
    const run = pooled.filter(bears)
    const own = isolated ? flips.filter(flip => flip.forkId === universe && bears(flip)) : run
    const reaching = own.filter(flip => flipReaching([flip], facts, targetOf) !== undefined)
    const [flip] = reaching
    if (flip !== undefined) {
      const causedBy = new Set(reaching.flatMap(f => f.causedBy.filter(isBearing)))
      return { kind: 'flipped', flip, causedBy: [...causedBy] }
    }
    return isolated && flipReaching(run, facts, targetOf) !== undefined
      ? { kind: 'other_universe' }
      : { kind: 'none' }
  }
}

/** The sealed exchanges the kernel verdict cites, by raw id or by fact-graph id (`<id>#<seq>`). */
function citedFactsOf({ facts, verdict }: KernelInputSnapshotV1): KisFact[] {
  const tokens = new Set(reasonTokensOf(verdict.reason))
  return facts.filter(
    f => tokens.has(f.exchangeId) || tokens.has(oracleFactId(toOracleExchange(f))),
  )
}
