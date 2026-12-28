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
 */
import { isDeepStrictEqual } from 'node:util'
import { bracketMutationsOf } from '../../runtime/lab/lab-db-mutation-delta.ts'
import { mayName } from '../../runtime/lab/db-catalog-facts.ts'
import { rowKeySpellings } from '../../kernel/causal/db-row-actor-link.ts'
import { quiesced } from '../../kernel/causal/db-row-diff-run-vetoes.ts'
import {
  indexSnapshot,
  rowKey,
  type IndexedRow,
  type IndexedSnapshot,
} from '../../kernel/causal/db-row-ownership.ts'
import { frameStable, frontierRowStable } from '../../kernel/causal/frame-stable.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import { concreteRequestKeyOf, leadPathTemplateOf } from '../../core/url/lead-operation-key.ts'
import { bareKernelRejectCode } from '../leads/reject-lattice.ts'
import type { RunWireSummary, WireTarget } from '../leads/run-wire-rows.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../../kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isActorlessKisFact } from '../replay/kis-capsule-arms.ts'
import { counterpartyWitnessOf } from './counterparty-witness.ts'
import { NO_DECLARED_ROUTES, type DeclaredRouteReader } from './declared-route-words.ts'
import {
  evidenceScopeClauseOf,
  forkScopeClauseOf,
  ranOnForeignFork,
  type ForkScopeClause,
} from './fork-universe-scope.ts'
import {
  claimReferencedIds,
  mayNameSameObject,
  probeReachOf,
  statusMayHaveLanded,
  rankingReadsOf,
  wirePeerDenialsOf,
} from './wire-facts.ts'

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
  // AuthZ kernel closed round: one refusal on a fork and on the live target. A hop the round did not name ran in the window.
  // Its sibling `in_fork_intervening_safe_read` is left out: the kernel read every unlisted hop as a plain read or a
  // refusal, so none moved the round's state. `windowGrantsOf` and `authorityFlipsOf` still scan such a round.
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

/** `f` is a share or an effective grant, or the host cannot tell (fail closed). */
export function isGrantOnWire(f: KisFact): boolean {
  if (f.isShareOrGrantMutation === true || f.shareGrant !== undefined) return true
  const sealed = sealedFactOf(f)
  return sealed === undefined || isEffectiveGrant(sealed, f.isShareOrGrantMutation)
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
): readonly WindowGrant[] {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (candidates.length === 0 || probe === undefined) return []
  const { own, foreign } = restingReadsOf(snapshot, probe)
  const movedBy = (g: KisFact): readonly KisFact[] =>
    foreign.filter(r => r !== g && evidenceScopeClauseOf(g, r, routes) !== null)
  const rests = restsOnMoved(snapshot, probe, [...new Set(candidates.flatMap(movedBy))])
  const clauseOf = (g: KisFact): ForkScopeClause | null => {
    const others = own.filter(r => r !== g)
    const reachedOwn = forkScopeClauseOf(g, others, routes)
    if (reachedOwn !== null || !rests) return reachedOwn
    const [first] = movedBy(g)
    return first === undefined ? null : evidenceScopeClauseOf(g, first, routes)
  }
  return candidates.flatMap(grant => {
    const clause = clauseOf(grant)
    return clause === null ? [] : [{ grant, clause }]
  })
}

/**
 * What polluted a witness. `events`: the raw recorded events behind it, never a reject code or a persona handle (`[]`: the
 * verdict names none). `forkScope`: why the host's own grant scan kept those events, each clause once (`[]`: the kernel
 * verdict or a run flip named them, so no fork-scope clause decided).
 */
export interface PollutionFact {
  readonly code: string
  readonly events: readonly string[]
  readonly forkScope: readonly ForkScopeClause[]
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

/** Two reads hold the same bracket rows, each in presence, owner custody and every cell. */
const sameBracketRows = (a: IndexedSnapshot, b: IndexedSnapshot): boolean =>
  a.rows.size === b.rows.size &&
  [...a.rows].every(([key, row]) => {
    const other = b.rows.get(key)
    return other !== undefined && frontierRowStable(row, other)
  })

/** Nothing the host read moved between two reads: one ownership plane, one grant frontier, the same bracket rows. */
const unmovedBetween = (a: IndexedSnapshot, b: IndexedSnapshot): boolean =>
  frameStable([a, b]).kind === 'stable' && sameBracketRows(a, b)

/**
 * The rows `at` walked its frontier around, by key: the bracket rows and their declared-FK ancestors. A bracket row gone
 * from `at` is walked from the cells `other` read it with, as the host's own walk does. `null`: no FK edges were read.
 */
function walkedRowsOf(
  at: IndexedSnapshot,
  other: IndexedSnapshot,
): ReadonlyMap<string, IndexedRow> | null {
  const edges = at.fact.capture.kind === 'complete' ? at.fact.capture.fkEdges : undefined
  if (edges === undefined) return null
  const walked = new Map(
    [...at.rows].map(([key, row]) => [
      key,
      row.row.presence === 'present' ? row : (other.rows.get(key) ?? row),
    ]),
  )
  // A map iterates the entries added while it is walked: one pass is the whole closure (cycles included).
  for (const [, { row, cells }] of walked)
    for (const { table, column, refTable } of edges) {
      const value = table === row.table ? cells.get(column)?.value : undefined
      if (value?.kind !== 'text') continue
      const key = rowKey(refTable, value.spelling)
      const parent = at.links.get(key)
      if (parent !== undefined && !walked.has(key)) walked.set(key, parent)
    }
  return walked
}

/**
 * A cell of `link` may name the row `to`: by its declared FK to that table, or by a value no single-column FK types as
 * another table's key (a share table may declare none). A key the engine drew itself names no other row.
 */
function linkNames(link: IndexedRow, to: IndexedRow, { fact }: IndexedSnapshot): boolean {
  const catalog = fact.linkCatalog?.tables.find(t => t.table === link.row.table)
  const declared = catalog?.foreignKeys ?? []
  const drawn = catalog?.pkEngineFilled === true ? catalog.primaryKey : []
  return [...link.cells.values()].some(({ column, valueClass, value }) => {
    if (value.kind !== 'text' || valueClass === 'temporal' || valueClass === 'boolean') return false
    if (drawn.includes(column)) return false
    const typed = declared.filter(fk => fk.columns.length === 1 && fk.columns[0] === column)
    if (typed.length > 0 && !typed.some(fk => fk.refTable === to.row.table)) return false
    return rowKeySpellings(to.row.pk).some(key => mayName(value.spelling, key))
  })
}

/**
 * Every frontier row `at` alone holds was out of `other`'s reach: `at` walked an ancestor `other` did not, and the row
 * names none that `other` walked. One that does was written between the two reads (a membership of the row's project).
 */
function reachedOnlyBy(at: IndexedSnapshot, other: IndexedSnapshot): boolean {
  const alone = [...at.links].flatMap(([key, link]) => (other.links.has(key) ? [] : [link]))
  if (alone.length === 0) return true
  const [walked, covered] = [walkedRowsOf(at, other), walkedRowsOf(other, at)]
  if (walked === null || covered === null) return false
  return (
    [...walked.keys()].some(key => !covered.has(key)) &&
    alone.every(link => [...covered.values()].every(row => !linkNames(link, row, at)))
  )
}

/** The frontier moved between two reads only because the bracket row's own FKs lead elsewhere: no grant was written. */
const frontierOnlyRewalked = (a: IndexedSnapshot, b: IndexedSnapshot): boolean =>
  [...a.links].every(([key, link]) => {
    const other = b.links.get(key)
    return other === undefined || frontierRowStable(link, other)
  }) &&
  reachedOnlyBy(a, b) &&
  reachedOnlyBy(b, a)

/**
 * The frontier drift of the capsule's DB bracket is the probe's own side effect (its write set an audit FK): the broker
 * attests no foreign mutation over the bracket, the four whole, ordered reads of one catalog show nothing moved before the
 * probe (`s0 -> s1`) or after it (`s2 -> s3`), a bracket row changed across it, and the frontier moved only by where that
 * row's FKs now lead. The broker does not see the app's own background jobs, so a link born or gone around an ancestor both
 * reads walked is never credited to the probe. Any other bracket, or none, keeps the pollution (fail closed).
 */
function isProbeOwnFrontierDrift({ causal }: KernelInputSnapshotV1): boolean {
  const bracket = causal !== undefined && 'dbRowDiff' in causal ? causal.dbRowDiff : undefined
  if (bracket?.kind !== 'db_row_diff' || !quiesced(bracket, null)) return false
  const facts = [bracket.s0PreControl, bracket.s1PreProbe, bracket.s2PostProbe, bracket.s3Persist]
  // The host verified each signature under its own key on capture; a persisted read is checked for shape and digest.
  const reads = facts.flatMap(fact => {
    const read = indexSnapshot(fact, null)
    return typeof read === 'string' ? [] : [read]
  })
  const [s0, s1, s2, s3] = reads
  if (s0 === undefined || s1 === undefined || s2 === undefined || s3 === undefined) return false
  const ordered = facts.every((fact, i) => {
    const next = facts[i + 1]
    return next === undefined || fact.span.endOrder < next.span.startOrder
  })
  if (!ordered || facts.some(f => f.catalogDigest !== s0.fact.catalogDigest)) return false
  if (!unmovedBetween(s0, s1) || !unmovedBetween(s2, s3)) return false
  if (!frontierOnlyRewalked(s1, s2)) return false
  const [before, after] = [s1.fact.capture, s2.fact.capture]
  if (before.kind !== 'complete' || after.kind !== 'complete') return false
  return bracketMutationsOf(before, after).length > 0
}

/** The capsule's own pollution: the code its verdict carries, else its own grant-window scan's; or `null`. */
function capsulePollutionOf(
  snapshot: KernelInputSnapshotV1,
  run: RunAuthority,
): PollutionFact | null {
  const codes = pollutionCodesOf(snapshot)
  const probeOwnDrift = codes.includes(GRANT_FRONTIER_MOVED) && isProbeOwnFrontierDrift(snapshot)
  const [code] = probeOwnDrift ? codes.filter(c => c !== GRANT_FRONTIER_MOVED) : codes
  const cited =
    code === undefined
      ? []
      : citedFactsOf(snapshot).filter(f => f.exchangeId !== snapshot.claims.probe)
  const candidates = cited.length > 0 ? [] : grantCandidatesOf(snapshot)
  const kept = windowGrantsOf(snapshot, candidates, run.declaredRoute)
  const behind = cited.length > 0 ? cited : kept.map(({ grant }) => grant)
  if (code === undefined && behind.length === 0) {
    if (candidates.length > 0) run.onForkScoped(snapshot.claims.probe)
    return null
  }
  return {
    code: code ?? SEALED_GRANT_BEFORE_PROBE,
    events: behind.map(rawEventOf),
    forkScope: [...new Set(kept.map(({ clause }) => clause))],
  }
}

/** What the run itself did to its principals' authority: every witness is settled under it. */
export interface RunAuthority {
  readonly flips: AuthorityFlipReader
  /** Told of a probe that kept its own settlement because the grant that would have polluted it ran on another fork. */
  readonly onForkScoped: (probeExchangeId: string) => void
  /** The declared route a recorded read names: the words it spells out are no token another fork leaked. */
  readonly declaredRoute: DeclaredRouteReader
}

/** The authority of a capsule read on its own, with no run recorded around it. */
export const NO_RUN_AUTHORITY: RunAuthority = {
  flips: () => ({ kind: 'none' }),
  onForkScoped: () => undefined,
  declaredRoute: NO_DECLARED_ROUTES,
}

function flipPollutionOf({ flips }: RunAuthority, facts: readonly KisFact[]): PollutionFact | null {
  const reach = flips(facts)
  return reach.kind === 'flipped'
    ? { code: PERSONA_AUTHORITY_CHANGED, events: [reach.flip.event], forkScope: [] }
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

/** The sealed exchanges the kernel verdict cites, by raw id or by fact-graph id (`<id>#<seq>`). */
function citedFactsOf({ facts, verdict }: KernelInputSnapshotV1): KisFact[] {
  const tokens = new Set(reasonTokensOf(verdict.reason))
  return facts.filter(
    f => tokens.has(f.exchangeId) || tokens.has(oracleFactId(toOracleExchange(f))),
  )
}
