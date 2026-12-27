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
 * An `explore_unproved` capsule has no kernel verdict of its own, so it inherits the run's, scoped to what can have
 * reached its cited reads: `sealedAuthorityTaintOf` (once per sealed attempt), then `authorityTaintReaches` (per lead).
 */
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { EXPLORE_UNPROVED_ORACLE } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import {
  canonicalLeadOperationKey,
  concreteRequestKeyOf,
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { bareKernelRejectCode } from '../leads/reject-lattice.ts'
import type { RunWireSummary, WireTarget } from '../leads/run-wire-rows.ts'
import { mutationMayHaveCommitted } from '../../kernel/fact-graph/builder.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../../kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isActorlessKisFact } from '../replay/kis-capsule-arms.ts'
import { mayHaveReached } from './fork-universe-scope.ts'
import {
  claimReferencedIds,
  mayNameSameObject,
  probeReachOf,
  responseLeavesOf,
  statusMayHaveLanded,
  rankingReadsOf,
  wirePeerDenialsOf,
} from './wire-facts.ts'

/**
 * `principal_authority`: a grant, share, membership or role changed what a principal may do (it outlives the round, so
 * it also taints the run's unproved explore reads); `round_state`: some write or session exchange landed in this
 * round's own window (it taints this round only).
 */
type PollutionScope = 'principal_authority' | 'round_state'

/** The host's own code: a persona's 403 / 2xx answer to one request flipped across a served write of the run. */
export const PERSONA_AUTHORITY_CHANGED = 'persona_authority_changed'

/** The host's own code: a sealed attempt of the run cannot be read, so it may hide any of the others (fail closed). */
export const RUN_CAPSULE_UNREADABLE = 'run_capsule_unreadable'

/** The host's own code: a sealed exchange of the capsule is an effective grant the probe may have run under. */
export const SEALED_GRANT_BEFORE_PROBE = 'sealed_grant_before_probe'

const POLLUTION_CODES: Readonly<Record<string, PollutionScope>> = {
  intervening_share_or_grant: 'principal_authority',
  intervening_share_grant: 'principal_authority',
  intervening_grant: 'principal_authority',
  intervening_role_mutation: 'principal_authority',
  membership_intervening_mutation: 'principal_authority',
  causal_intervening_grant: 'principal_authority',
  causal_prior_grant_unproven: 'principal_authority',
  prior_run_grant_veto: 'principal_authority',
  db_row_diff_grant_frontier_moved: 'principal_authority',
  [PERSONA_AUTHORITY_CHANGED]: 'principal_authority',
  [RUN_CAPSULE_UNREADABLE]: 'principal_authority',
  [SEALED_GRANT_BEFORE_PROBE]: 'principal_authority',
  intervening_mutation: 'round_state',
  intervening_mutations_not_excluded: 'round_state',
  intervening_victim_mutation: 'round_state',
  denied_commit_intervening_mutation: 'round_state',
  // AuthZ kernel closed round: one refusal on a fork and on the live target. A hop the round did not name ran in the window.
  in_fork_intervening_mutation: 'round_state',
  canonical_unlisted_hop: 'round_state',
  wire_rbac_intervening_hop: 'round_state',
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

/** `a` provably completed before `b` was sent: host stamps, else the sealed round order (never across scopes). */
export function surelyBefore(a: KisFact, b: KisFact, sameRound: boolean): boolean {
  if (typeof a.doneOrder === 'number' && typeof b.sentOrder === 'number')
    return a.doneOrder < b.sentOrder
  return sameRound && a.seq !== null && b.seq !== null && a.seq < b.seq
}

const sealedFactOf = (f: KisFact) => {
  const exchange = toOracleExchange(f)
  return buildOracleFactGraph([exchange]).exchangesById.get(oracleFactId(exchange))
}

/**
 * The sealed exchanges behind `SEALED_GRANT_BEFORE_PROBE`: each is an effective grant (the kernel's own `isEffectiveGrant`) that is
 * not provably sent after the probe and either names the probe actor, names the probed object, or landed inside the
 * round's window (not provably before its anchor). The claim's own arms are no grant to the actor, and a control replays
 * the probed operation, so it counts only when it names the actor. A run-wide sibling has no window: it must touch. A
 * safe-method read (RFC 9110 §9.2.1) changes nothing for anyone but its own sender (a redeemed link): another
 * principal's `GET` / `HEAD` is no grant, whatever its route or body names, unless the host flagged it as one.
 * Whatever universe each one ran on: `windowGrantsOf` scopes them to the round's own reads.
 */
function grantCandidatesOf(snapshot: KernelInputSnapshotV1): KisFact[] {
  const { claims, facts } = snapshot
  const probe = facts.find(f => f.exchangeId === claims.probe)
  // An actorless round's writes are its own arms: with no probe actor recorded, none is a grant to it.
  if (probe === undefined || isActorlessKisFact(probe)) return []
  const arms = new Set([claims.probe, claims.anchor, claims.before, claims.after])
  const controls = new Set([claims.privilegedControl, ...claims.controls])
  const openId = claims.anchor ?? claims.before ?? claims.privilegedControl
  const open = facts.find(f => f.exchangeId === openId)
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const reach = probeReachOf(snapshot, probe)
  const pollutes = (f: KisFact): boolean => {
    if (arms.has(f.exchangeId)) return false
    const inRound = !runWide.has(f.exchangeId)
    if (surelyBefore(probe, f, inRound)) return false
    const mayGrant = !isSafeMethod(f.method) || f.isShareOrGrantMutation === true
    if (!mayGrant && f.actorPersona !== probe.actorPersona) return false
    const sealed = sealedFactOf(f)
    if (sealed === undefined || !isEffectiveGrant(sealed, f.isShareOrGrantMutation)) return false
    if (reach.actor(f)) return true
    if (controls.has(f.exchangeId)) return false
    return reach.object(f) || (inRound && (open === undefined || !surelyBefore(f, open, true)))
  }
  return facts.filter(pollutes)
}

/**
 * What the round's claim rests on: its role-bearing exchanges, the peer denials it credits and the reads that rank its
 * principals. A rank read on a fork whose roles changed holds nothing where the probe ran.
 */
function restingReadsOf(snapshot: KernelInputSnapshotV1): KisFact[] {
  const { claims, facts } = snapshot
  const roles = new Set([
    ...[claims.probe, claims.anchor, claims.before, claims.after, claims.attackerBaseline],
    ...[claims.privilegedControl, claims.capabilityUnlockBefore, claims.capabilityUnlockAfter],
    ...claims.controls,
    ...claims.anonControls,
  ])
  const probe = facts.find(f => f.exchangeId === claims.probe)
  const credited = new Set(
    probe === undefined
      ? []
      : [...wirePeerDenialsOf(snapshot, probe), ...rankingReadsOf(snapshot, probe)],
  )
  return facts.filter(f => roles.has(f.exchangeId) || credited.has(f))
}

/** The grant candidates that may have reached the round: one on a lab fork its reads are all attested off did not. */
function windowGrantsOf(
  snapshot: KernelInputSnapshotV1,
  candidates: readonly KisFact[],
): readonly KisFact[] {
  if (candidates.length === 0) return candidates
  const reads = restingReadsOf(snapshot)
  return candidates.filter(g =>
    mayHaveReached(
      g,
      reads.filter(r => r !== g),
    ),
  )
}

/**
 * What polluted a witness. `events`: the raw recorded events behind it, never a reject code or a persona handle (`[]`: the
 * verdict names none).
 */
export interface PollutionFact {
  readonly code: string
  readonly events: readonly string[]
}

const rawEventOf = (f: KisFact): string => `${f.method.toUpperCase()} ${f.path} -> ${f.status}`

/** The capsule's own pollution: the code its verdict carries, else its own grant-window scan's; or `null`. */
function capsulePollutionOf(
  snapshot: KernelInputSnapshotV1,
  run: RunAuthority,
): PollutionFact | null {
  const [code] = pollutionCodesOf(snapshot)
  const cited =
    code === undefined
      ? []
      : citedFactsOf(snapshot).filter(f => f.exchangeId !== snapshot.claims.probe)
  const candidates = cited.length > 0 ? [] : grantCandidatesOf(snapshot)
  const behind = cited.length > 0 ? cited : windowGrantsOf(snapshot, candidates)
  if (code === undefined && behind.length === 0) {
    if (candidates.length > 0) run.onForkScoped(snapshot.claims.probe)
    return null
  }
  return { code: code ?? SEALED_GRANT_BEFORE_PROBE, events: behind.map(rawEventOf) }
}

/** What the run itself did to its principals' authority: every witness is settled under it. */
export interface RunAuthority {
  readonly flips: AuthorityFlipReader
  /** The authority taints of the run's sealed attempts, for the explore reads no kernel judged. */
  readonly sealedTaints: readonly SealedAuthorityTaint[]
  /** Told of a probe that kept its own settlement because the grant that would have polluted it ran on another fork. */
  readonly onForkScoped: (probeExchangeId: string) => void
}

/** The authority of a capsule read on its own, with no run recorded around it. */
export const NO_RUN_AUTHORITY: RunAuthority = {
  flips: () => ({ kind: 'none' }),
  sealedTaints: [],
  onForkScoped: () => undefined,
}

function flipPollutionOf({ flips }: RunAuthority, facts: readonly KisFact[]): PollutionFact | null {
  const reach = flips(facts)
  return reach.kind === 'flipped'
    ? { code: PERSONA_AUTHORITY_CHANGED, events: [reach.flip.event] }
    : null
}

function taintEventsOf(taint: SealedAuthorityTaint): readonly string[] {
  switch (taint.kind) {
    case 'run_wide':
      return []
    case 'window_grants':
      return taint.grants.map(rawEventOf)
    case 'exchanges':
      return [...taint.writes, ...taint.handleIssuers].map(rawEventOf)
    default:
      return assertNever(taint, 'SealedAuthorityTaint')
  }
}

/**
 * The run's pollution of an `explore_unproved` capsule, over the reads its claim rests on alone: the served probe and the
 * peer denials it credits (`wirePeerDenialsOf`, as for a sealed capsule). A cited refusal of another object, or of a
 * principal that restricts nobody, proves nothing here, so what changed it taints nothing. The earlier writes carried as
 * `claims.priorRunGrants` are what may have changed the reads, never reads of their own.
 */
function explorePollutionOf(
  explore: KernelInputSnapshotV1,
  run: RunAuthority,
): PollutionFact | null {
  const prior = new Set(explore.claims.priorRunGrants)
  const probe = explore.facts.find(f => f.exchangeId === explore.claims.probe)
  const credited = new Set(probe === undefined ? [] : [probe, ...wirePeerDenialsOf(explore, probe)])
  // A capsule without its probe names no read to scope by: every cited one stands (fail closed).
  const facts = explore.facts.filter(
    f => !prior.has(f.exchangeId) && (probe === undefined || credited.has(f)),
  )
  const reads = { ...explore, facts }
  const taint = run.sealedTaints.find(t => authorityTaintReaches(t, reads))
  if (taint !== undefined) return { code: taint.code, events: taintEventsOf(taint) }
  if (run.sealedTaints.some(t => taintReaches(t, reads, () => true)))
    run.onForkScoped(explore.claims.probe)
  return flipPollutionOf(run, reads.facts)
}

/**
 * THE pollution of one witness, or `null`. A sealed capsule answers for itself first, then to the run flip that reaches its
 * probe or a credited peer denial; an `explore_unproved` one, which no kernel judged, answers to the run first.
 */
export function statePollutionOf(
  snapshot: KernelInputSnapshotV1,
  run: RunAuthority,
): PollutionFact | null {
  if (snapshot.oracle === EXPLORE_UNPROVED_ORACLE)
    return explorePollutionOf(snapshot, run) ?? capsulePollutionOf(snapshot, run)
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
  /** The raw recorded answers, naming no persona. */
  readonly event: string
}

/** The folded path segments of a recorded path (concrete ids as `:id`). */
const foldedSegmentsOf = (path: string): string[] =>
  splitLeadOperationKey(canonicalLeadOperationKey('GET', path)).path.split('/').filter(Boolean)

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
  const live = new AuthorityTimeline(CANONICAL_UNIVERSE, new Map(), 0, [])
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
  readonly writes: number
}

/** One universe's answers so far: each persona's last answer per request and per document, and the served writes up to it. */
class AuthorityTimeline {
  readonly flips: AuthorityFlip[]
  private readonly forkId: string
  private readonly last: Map<string, PriorAnswer>
  private writes: number

  constructor(
    forkId: string,
    last: ReadonlyMap<string, PriorAnswer>,
    writes: number,
    flips: readonly AuthorityFlip[],
  ) {
    this.forkId = forkId
    this.last = new Map(last)
    this.writes = writes
    this.flips = flips.map(flip => ({ ...flip, forkId }))
  }

  copyFor(forkId: string): AuthorityTimeline {
    return new AuthorityTimeline(forkId, this.last, this.writes, this.flips)
  }

  observe(row: AuthorityRow): void {
    const { origin, method, pathAndQuery, personaHandle, status, opId, reading } = row
    const { objectKey, document } = row.target
    const answer = authorityAnswerOf(row)
    const inBand = reading === 'refused_document'
    const shown = inBand ? `${status} with a typed refusal` : `${status}`
    const writesBefore = this.writes
    // An answer is stored with its own write counted, so no request is ever its own intervening write.
    if (statusMayHaveLanded(status) && !isSafeMethod(method)) this.writes += 1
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
    for (const scope of scopes) this.last.set(scope, { answer, shown, writes: this.writes })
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
    this.flips.push({ persona: personaHandle, origin, forkId, path, target, reach, event })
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
  | { readonly kind: 'flipped'; readonly flip: AuthorityFlip }
  /** Only a reading blind to universes finds a flip: the capsule's own universe saw none. */
  | { readonly kind: 'other_universe' }
  | { readonly kind: 'none' }

export type AuthorityFlipReader = (facts: readonly KisFact[]) => AuthorityFlipReach

/**
 * Reads the run's flips for the `facts` a capsule rests on. When they all ran against ONE attested universe, only that
 * universe's flips count. Facts of several universes compare answers of different states, and an unattested one may be of
 * any, so those take every universe's flips and the run read as one timeline (fail closed).
 */
export function authorityFlipReader(
  rows: readonly (AuthorityRow & { readonly id: string })[],
): AuthorityFlipReader {
  const rowOf = new Map(rows.map(r => [r.id, r]))
  const targetOf = (f: KisFact): WireTarget | undefined => rowOf.get(f.exchangeId)?.target
  const flips = authorityFlipsOf(rows)
  const pooled = [...authorityFlipsOf(rows.map(r => ({ ...r, forkId: null }))), ...flips]
  return facts => {
    const universes = new Set(facts.map(f => rowOf.get(f.exchangeId)?.forkId ?? null))
    const [universe = null] = universes
    const isolated = universes.size === 1 && universe !== null
    const own = isolated ? flips.filter(flip => flip.forkId === universe) : pooled
    const flip = flipReaching(own, facts, targetOf)
    if (flip !== undefined) return { kind: 'flipped', flip }
    return isolated && flipReaching(pooled, facts, targetOf) !== undefined
      ? { kind: 'other_universe' }
      : { kind: 'none' }
  }
}

/**
 * The `principal_authority` pollution one sealed attempt carries into the run's unproved explore reads.
 * `run_wide`: the attempt names no exchange to scope it by, so it reaches every read. `exchanges`: the kernel vetoed the
 * attempt on an authority change; only these can have changed what a read was allowed, unless the host stamps place
 * each one after the read. `window_grants`: no kernel veto, only the host's own grant-window scan of the attempt
 * (`grantCandidatesOf`, of every universe: a grant foreign to THAT attempt may share a fork with the read); to another
 * read each such grant is a run-wide sibling, which has no window and reaches the read only when it touches it.
 */
export type SealedAuthorityTaint =
  | { readonly kind: 'run_wide'; readonly code: string }
  | {
      readonly kind: 'window_grants'
      readonly code: typeof SEALED_GRANT_BEFORE_PROBE
      /** The attempt's effective grants not provably sent after its own probe (`grantCandidatesOf`). */
      readonly grants: readonly KisFact[]
      readonly completed: CompletionStamps
    }
  | {
      readonly kind: 'exchanges'
      readonly code: string
      /** Grants, exchanges the kernel cites as one, and every state change that may have landed: they reach any read. */
      readonly writes: readonly KisFact[]
      /** Plain reads that issued a handle this attempt's own probe carried: they reach only a read they overlap. */
      readonly handleIssuers: readonly KisFact[]
      readonly completed: CompletionStamps
    }

/** The kernel's own words for a token overlap (never a grant); any other text keeps the cited exchange a grant. */
const HANDLE_OVERLAP_TEXT = 'victim-issued handle'

/**
 * Host completion stamps of one attempt's exchanges by id, one map per axis: `run` holds each `KisFact.runSpan`, `own`
 * the capsule's plain stamps. Stamps of two axes never compare.
 */
interface CompletionStamps {
  readonly own: ReadonlyMap<string, number>
  readonly run: ReadonlyMap<string, number>
}

function completionStampsOf(facts: readonly KisFact[]): CompletionStamps {
  const own = new Map<string, number>()
  const run = new Map<string, number>()
  for (const { exchangeId, doneOrder, runSpan } of facts) {
    if (runSpan !== undefined) run.set(exchangeId, runSpan.doneOrder)
    else if (typeof doneOrder === 'number') own.set(exchangeId, doneOrder)
  }
  return { own, run }
}

/** The host sent `f` after every one of `reads` completed, by stamps on the axis of `f` for all of them. */
function sentAfterAll(
  { sentOrder, runSpan }: KisFact,
  reads: readonly KisFact[],
  { own, run }: CompletionStamps,
): boolean {
  const [sent, doneOf] = runSpan === undefined ? [sentOrder, own] : [runSpan.sentOrder, run]
  if (typeof sent !== 'number') return false
  return reads.every(read => {
    const done = doneOf.get(read.exchangeId)
    return done !== undefined && done < sent
  })
}

/** The sealed exchanges the kernel verdict cites, by raw id or by fact-graph id (`<id>#<seq>`). */
function citedFactsOf({ facts, verdict }: KernelInputSnapshotV1): KisFact[] {
  const tokens = new Set(reasonTokensOf(verdict.reason))
  return facts.filter(
    f => tokens.has(f.exchangeId) || tokens.has(oracleFactId(toOracleExchange(f))),
  )
}

/** The authority taint of a sealed attempt, or `null`. A veto that cites no sealed exchange is `run_wide` (fail closed). */
export function sealedAuthorityTaintOf(
  snapshot: KernelInputSnapshotV1,
): SealedAuthorityTaint | null {
  const { facts, verdict } = snapshot
  const codes = pollutionCodesOf(snapshot).filter(c => POLLUTION_CODES[c] === 'principal_authority')
  const code = codes[0]
  if (code === undefined) {
    const grants = grantCandidatesOf(snapshot)
    if (grants.length === 0) return null
    return {
      kind: 'window_grants',
      code: SEALED_GRANT_BEFORE_PROBE,
      grants,
      completed: completionStampsOf(facts),
    }
  }
  const cited = new Set(citedFactsOf(snapshot))
  if (cited.size === 0) return { kind: 'run_wide', code }
  const isOverlap =
    codes.every(c => c === 'intervening_share_or_grant') &&
    verdict.reason.includes(HANDLE_OVERLAP_TEXT)
  // The kernel stops at its first hit, so every other grant or landed write of the attempt counts beside the cited one.
  const isWrite = (f: KisFact): boolean => {
    const sealed = sealedFactOf(f)
    if (sealed === undefined || isEffectiveGrant(sealed, f.isShareOrGrantMutation)) return true
    return !sealed.isReadOperation && mutationMayHaveCommitted(sealed)
  }
  const writes = facts.filter(f => (cited.has(f) && !isOverlap) || isWrite(f))
  const handleIssuers = [...cited].filter(f => !writes.includes(f))
  return { kind: 'exchanges', code, writes, handleIssuers, completed: completionStampsOf(facts) }
}

/**
 * Whether a window grant of another attempt touches one of the explore capsule's cited reads (the served probe or a peer
 * denial): it names, targets or returns the read's actor or an id the read names (`probeReachOf`, the test
 * `grantCandidatesOf` applies to a run-wide sibling), the read's own persona sent it (a redemption, a join), or its
 * response was cut so it may name anything (fail closed).
 */
function windowGrantTouches(grant: KisFact, explore: KernelInputSnapshotV1): boolean {
  if (carriesBrokerCutMark(grant.responseHeaders)) return true
  return explore.facts.some(read => {
    if (read.actorPersona !== null && grant.actorPersona === read.actorPersona) return true
    const reach = probeReachOf(explore, read)
    return reach.actor(grant) || reach.object(grant)
  })
}

/**
 * Whether a sealed attempt's taint may have reached the cited reads of an `explore_unproved` capsule. An exchange is out
 * of reach only when the host sent it after EVERY cited read completed (the served probe and each peer denial: a role
 * change between the two would fake the restriction), by stamps the attempt itself sealed for all of them; completion
 * order alone never proves it, nor does the origin. An exchange on a lab fork that every cited read is attested off is out
 * of reach too, unless it handed one of them a value (`mayHaveReached`). A `window_grants` taint (no kernel veto) also
 * stays out of reach of a read none of its grants touches (`windowGrantTouches`).
 */
export const authorityTaintReaches = (
  taint: SealedAuthorityTaint,
  explore: KernelInputSnapshotV1,
): boolean => taintReaches(taint, explore, f => mayHaveReached(f, explore.facts))

/** {@link authorityTaintReaches} over the exchanges `sharesState` admits (all of them: the run read as one universe). */
function taintReaches(
  taint: SealedAuthorityTaint,
  explore: KernelInputSnapshotV1,
  sharesState: (f: KisFact) => boolean,
): boolean {
  if (taint.kind === 'run_wide') return true
  const sentAfterReads = (f: KisFact): boolean => sentAfterAll(f, explore.facts, taint.completed)
  if (taint.kind === 'window_grants')
    return taint.grants.some(
      g => !sentAfterReads(g) && windowGrantTouches(g, explore) && sharesState(g),
    )
  if (taint.writes.some(w => !sentAfterReads(w) && sharesState(w))) return true
  const overlaps = (issuer: KisFact): boolean => {
    const { kind } = responseLeavesOf(issuer)
    // A response `probeReachOf` cannot read whole may have issued anything.
    if (carriesBrokerCutMark(issuer.responseHeaders) || (kind !== 'json' && kind !== 'markup'))
      return true
    return explore.facts.some(read => {
      const reach = probeReachOf(explore, read)
      return reach.actor(issuer) || reach.object(issuer)
    })
  }
  return taint.handleIssuers.some(f => !sentAfterReads(f) && overlaps(f) && sharesState(f))
}
