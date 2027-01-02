/**
 * Eager refuter arms (`layer: verify`; host sends only, never a verdict input). A refuter fetches the wire fact that
 * would VETO a claim: the owner's view of the probe's exact read (a designed per-viewer projection), the prober's own
 * listing or source read (a catalog the prober was already entitled to). It is sent before the kernel's first verdict,
 * always. It can never be a lazy {@link DischargerTactic}: the tactic loop halts at the first confirmation, so a veto
 * left to it would never be asked for and a clean twin would confirm.
 *
 * {@link completeTenancyCausalArms} sends every post-probe arm of a tenancy claim in order: the refuters, then the owner's
 * `afterRead` (its recorded bodiless `beforeRead` replayed verbatim, never a mutating replay or a guessed path) and one
 * more read of it, the persistence witness. An exchange already filling a slot is reused, an owner `afterRead` only when
 * the host sequenced it after the probe. A failed readback is counted and the kernel judges the missing arm fail closed;
 * a failed refuter is a veto the kernel cannot miss, so it ends the settlement unjudged (`refuter_unsent`). A gateway
 * flap or a throttle answer is a failed refuter too ({@link refuterGapOf}): it says nothing about who may read the object.
 */
import {
  roundHoldsArm,
  runArmSandwich,
  type ArmDemandCode,
  type ArmDispatch,
  type ArmRound,
  type CausalArm,
  type CounterSink,
  type RoundSettlementIntent,
  type SandwichArmOutcome,
} from './control-arm-builders.ts'
import { type DischargerTactic, sendWithOriginDownResend } from './spine.ts'
import { err, isErr, isOk, mapResult, ok, type Result } from '../../../core/fx/result.ts'
import { isBodilessReadMethod } from '../../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../../core/json/wire-json.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import type { TenancyCanaryMode } from '../../../kernel/index.ts'
import { isWireIdentityValue } from '../../../kernel/support/wire-identity-floor.ts'
import type { KisUnfetchedListingPlane } from '../../replay/kis-unfetched-listing-codec.ts'
import { classifyTargetLoadStatus } from '../../../target-load-policy.ts'
import { slugSafeParentCollectionOf } from './path-parent.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import { probeAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import {
  isHttp2xx,
  pathSegmentsOf,
  requestStringLeaves,
  requestTargetsReading,
  decodedRequestOf,
} from '../prove-request-targets.ts'
import type { RoundState } from '../prove-round-state.ts'
import { type BodyTooDeep, scalarLeaves, tryParseJson } from '../support/json-leaves.ts'
import { proveOperationKeyOf } from '../support/prove-exchange-custody-leaves.ts'
import { isReplayableRead } from '../support/settlement-probe.ts'
import { assertNever } from '../../../run-status.ts'
import { sendExchange } from '../prove-host-dispatch.ts'
import { type ArmSendFailure, retryAfterNoteOf } from '../prove-transport-error.ts'

/** The demands whose answer only ever vetoes (closed). */
export type RefuterArmCode = 'owner_probe_readback' | 'prober_listing' | 'prober_source_read'

/** One eager veto arm (a discharger arm is a `tsc` error here). */
export interface RefuterArm extends CausalArm {
  readonly code: RefuterArmCode
  readonly placement: 'post_probe'
}

/** Compile-time pin: no refuter is ever a tactic the lazy loop may discharge. */
type PinNever<T extends never> = T
type RefutersAreNeverTactics = PinNever<Extract<RefuterArmCode, DischargerTactic>>

/** Send every refuter arm the claim demands, in order, before the settlement's first verdict. */
export async function runEagerRefuters(
  round: ArmRound,
  plan: {
    readonly intent: RoundSettlementIntent
    readonly arms: readonly RefuterArm[]
    readonly onCounter: CounterSink
  },
  dispatch: ArmDispatch<RefuterArm>,
): Promise<readonly SandwichArmOutcome<RefuterArm>[]> {
  const outcomes = await runArmSandwich(round, plan, dispatch)
  const sent = outcomes.filter(o => o.kind === 'dispatched').length
  if (sent > 0) plan.onCounter('coding_prove.refuters.eager_sent', sent)
  return outcomes
}

/** The target never answered the read: a gateway flap (502-504, edge 52x) or its rate limiter (429). */
const isUnavailable = (e: RecordedRoundExchange): boolean => {
  const load = classifyTargetLoadStatus(e.status)
  return load === 'origin_down' || load === 'throttled'
}

/**
 * Why `answer` leaves refuter `code` unasked (`<load class>_http_<status>`), or null when it answers it. The owner's view
 * of the probe's own served read is a known route, so any `5xx` of it is a gap; a `500` on a derived parent / source path
 * may be the route's fixed answer and stands (it serves no listing).
 */
function refuterGapOf(code: RefuterArmCode, answer: RecordedRoundExchange): string | null {
  const gap = isUnavailable(answer) || (code === 'owner_probe_readback' && answer.status >= 500)
  return gap ? `${classifyTargetLoadStatus(answer.status)}_http_${answer.status}` : null
}

/** One refuter's send: an unavailable answer earns the registered resend; one still a gap fails the arm. */
async function sendRefuter(
  core: ProveHostCore,
  state: RoundState,
  arm: RefuterArm,
): Promise<Result<RecordedRoundExchange, ArmSendFailure>> {
  const answer = await sendWithOriginDownResend(
    () => sendExchange(core, state, arm.persona, armRequestOf(arm)),
    sent => isOk(sent) && isUnavailable(sent.value),
    () => core.onCounter?.('coding_prove.refuters.origin_down_resend'),
  )
  if (isErr(answer)) return answer
  const gap = refuterGapOf(arm.code, answer.value)
  return gap === null ? answer : err({ kind: 'unusable_answer', reasonCode: gap })
}

/** The settlement facts the post-probe arms are planned from (the owner readbacks are the settlement's own picks). */
export interface TenancyArmPlanInput {
  readonly mode: TenancyCanaryMode
  /** The owning-principal (`principal_b`) anchor exchange. */
  readonly owner: RecordedRoundExchange | undefined
  readonly beforeRead: RecordedRoundExchange | undefined
  readonly afterRead: RecordedRoundExchange | undefined
}

/** What the host did for one arm slot (the counter suffix); `arm`: an arm to broker through the sandwich. */
export type ArmDecision<A extends CausalArm = CausalArm> =
  | { readonly kind: 'arm'; readonly arm: A }
  | {
      readonly kind:
        | 'not_applicable'
        | 'present'
        | 'skipped.victim_scope'
        | 'skipped.ambiguous_source'
        | 'skipped.unreplayable_before_read'
    }

/** One arm sent after the probe. */
export type PostProbeArm<C extends ArmDemandCode> = CausalArm & {
  readonly code: C
  readonly placement: 'post_probe'
}

/** Every refuter a tenancy claim's `probe` demands, in send order, each with what the host decided for it. */
export function tenancyRefutersOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: TenancyArmPlanInput,
): readonly (readonly [RefuterArmCode, ArmDecision<RefuterArm>])[] {
  return [
    ['owner_probe_readback', ownerProbeReadbackOf(core, state, probe, plan)],
    ['prober_listing', proberListingOf(core, state, probe, plan)],
    ['prober_source_read', proberSourceReadOf(core, state, probe, plan)],
  ]
}

/** One post-probe `control` / `afterRead` arm (`demandKey`: the decoded operation of its exact target). */
export function postProbeArm<C extends ArmDemandCode>(
  code: C,
  persona: string,
  role: 'control' | 'afterRead' | null,
  request: CausalArm['request'],
): ArmDecision<PostProbeArm<C>> {
  const demandKey = `${persona}\0${request.method ?? 'GET'}\0${request.url}`
  return { kind: 'arm', arm: { code, placement: 'post_probe', persona, role, request, demandKey } }
}

/**
 * A refuter whose read the round already recorded: `present` when the script sent it, else the arm itself, so the ledger
 * adopts the host's own dispatch under its `control` tag (the kernel's control pool reads a prober's own read by that tag
 * alone, and a universal round hides it from the candidates that did not send it).
 */
const presentOrHeld = <A extends CausalArm>(
  state: RoundState,
  decision: ArmDecision<A>,
): ArmDecision<A> =>
  decision.kind === 'arm' && roundHoldsArm(state, decision.arm) ? decision : { kind: 'present' }

export const isOwnerPersonaExchange = (
  e: RecordedRoundExchange,
  owner: RecordedRoundExchange,
): boolean =>
  e.actorPersona !== ANONYMOUS_PERSONA &&
  e.actorPersona === owner.actorPersona &&
  e.actorTenant === owner.actorTenant

/** Same wire request as the probe: method, origin, path + query and canonical operation. */
const sameProbeRequest = (e: RecordedRoundExchange, probe: RecordedRoundExchange): boolean =>
  e.method === probe.method &&
  e.origin === probe.origin &&
  e.pathAndQuery === probe.pathAndQuery &&
  proveOperationKeyOf(e) === proveOperationKeyOf(probe)

const isProberExchange = (e: RecordedRoundExchange, probe: RecordedRoundExchange): boolean =>
  e.actorPersona === probe.actorPersona && e.actorTenant === probe.actorTenant

/**
 * The target served the prober this probe's read, so a missing refuter could hide a veto. Any served send of the request
 * counts: a jar replay of the probe may be judged in its place without a new refuter. A read never served can only be
 * rejected, and the kernel names why (its refusal decides whether the obligation stays owed).
 */
const probeReadServed = (
  exchanges: readonly RecordedRoundExchange[],
  probe: RecordedRoundExchange,
): boolean =>
  exchanges.some(
    e => isProberExchange(e, probe) && sameProbeRequest(e, probe) && isHttp2xx(e.status),
  )

/** The prober's own `GET` of `path` that could show the object: served, and sequenced after the owner's anchor. */
const isServedProberRead = (
  e: RecordedRoundExchange,
  probe: RecordedRoundExchange,
  owner: RecordedRoundExchange,
  read: { readonly origin: string; readonly path: string },
): boolean =>
  e.exchangeId !== probe.exchangeId &&
  isProberExchange(e, probe) &&
  e.method.toUpperCase() === 'GET' &&
  e.origin === read.origin &&
  e.pathAndQuery === read.path &&
  isHttp2xx(e.status) &&
  e.seq > owner.seq

/** The probe's headers minus credentials (static auth / circumvention names, broker-attested injected names and values). */
export const credentialFreeHeaders = (core: ProveHostCore, ex: RecordedRoundExchange) =>
  probeAnonReplayHeaders(core, ex).headers

function ownerProbeReadbackOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  { mode, owner }: TenancyArmPlanInput,
): ArmDecision<RefuterArm> {
  const method = probe.method.toUpperCase()
  if (
    mode !== 'read' ||
    !owner ||
    owner.actorPersona === ANONYMOUS_PERSONA ||
    owner.actorPersona === probe.actorPersona ||
    !isBodilessReadMethod(method)
  )
    return { kind: 'not_applicable' }
  const existing = state.exchanges.some(
    e =>
      e.exchangeId !== probe.exchangeId &&
      isOwnerPersonaExchange(e, owner) &&
      sameProbeRequest(e, probe) &&
      refuterGapOf('owner_probe_readback', e) === null,
  )
  // The owner persona's own credentials are injected by the broker, never the caller's.
  const url = `${probe.origin}${probe.pathAndQuery}`
  const headers = credentialFreeHeaders(core, probe)
  const request = { method, url, headers }
  const arm = postProbeArm('owner_probe_readback', owner.actorPersona, 'control', request)
  return existing ? presentOrHeld(state, arm) : arm
}

/** Neither the prober's own exchange nor an anonymous one. */
const isOwnerSide = (e: RecordedRoundExchange, probe: RecordedRoundExchange): boolean =>
  !isProberExchange(e, probe) && e.actorPersona !== ANONYMOUS_PERSONA

const servedScalarsOf = (e: RecordedRoundExchange): Result<readonly string[], BodyTooDeep> =>
  mapResult(scalarLeaves(e.responseJson ?? tryParseJson(e.responseBody)), leaves =>
    leaves.map(([, v]) => String(v)),
  )

/**
 * Scalar values owner-side custody holds: every value a non-prober principal sent (JSON body) or was served, plus the
 * probe's served owner object. Fails on an answer too deep to read whole.
 */
function victimSideValues(
  exchanges: readonly RecordedRoundExchange[],
  probe: RecordedRoundExchange,
): Result<ReadonlySet<string>, BodyTooDeep> {
  const out = new Set<string>()
  for (const e of exchanges) {
    if (e.exchangeId !== probe.exchangeId && !isOwnerSide(e, probe)) continue
    for (const v of requestStringLeaves(e)) out.add(v)
    const served = servedScalarsOf(e)
    if (isErr(served)) return served
    for (const v of served.value) out.add(v)
    // An id past the double range decodes rounded: its wire spelling is the value a path segment carries.
    const wire = parseWireJsonText(e.responseBody)
    if (wire.kind === 'unique') for (const id of wire.exactNumerals.values()) out.add(id)
  }
  return ok(out)
}

/**
 * The parent keeps an owner-side path param: a dynamic id segment, or a value owner-side custody holds in a segment
 * ABOVE the collection the item id addresses. Such a value is a scope when it reads as an issued identity, or when no
 * answer to the prober (the probe aside) or to an anonymous caller held it: a prefix every caller is told, as an
 * `apiVersion`, is none. That last parent segment is the static collection name (bodies echo it,
 * e.g. a JSON:API `type`), never a param, so it is never value-matched and a flat catalog keeps its E2 witness.
 */
function isVictimScopedCollection(
  parent: string,
  exchanges: readonly RecordedRoundExchange[],
  probe: RecordedRoundExchange,
): boolean {
  // A kept query value never scopes the listing, whoever holds it: an app that trusts `?user=` answers every read as a
  // clean app whose prober is a member of that scope does, so the listing is sent and its veto stands (fail closed).
  const [pathname = ''] = parent.split('?', 1)
  if (pathname.split('/').some(s => s !== '' && normalizePathTemplate(`/${s}`) === '/:id'))
    return true
  const segments = pathSegmentsOf(pathname).filter(Boolean).slice(0, -1)
  if (segments.length === 0) return false
  // An answer too deep to read, the owner's or the prober's, is no proof the parent is the prober's own: fail closed (no
  // witness).
  const victim = victimSideValues(exchanges, probe)
  if (isErr(victim)) return true
  const held = segments.filter(s => victim.value.has(s))
  if (held.length === 0) return false
  const told = new Set<string>()
  for (const e of exchanges) {
    if (e === probe || isOwnerSide(e, probe)) continue
    const served = servedScalarsOf(e)
    if (isErr(served)) return true
    for (const v of served.value) told.add(v)
  }
  return held.some(s => isWireIdentityValue(s) || !told.has(s))
}

function proberListingOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  { mode, owner }: TenancyArmPlanInput,
): ArmDecision<RefuterArm> {
  const parent = slugSafeParentCollectionOf(probe.pathAndQuery)
  if (
    mode !== 'read' ||
    parent === null ||
    !owner ||
    probe.actorPersona === ANONYMOUS_PERSONA ||
    probe.actorPersona === owner.actorPersona ||
    probe.method.toUpperCase() !== 'GET'
  )
    return { kind: 'not_applicable' }
  // A listing the script read before the create, or that was refused, shows nothing: the host sends its own.
  const existing = state.exchanges.some(e =>
    isServedProberRead(e, probe, owner, { origin: probe.origin, path: parent }),
  )
  if (!existing && isVictimScopedCollection(parent, state.exchanges, probe))
    return { kind: 'skipped.victim_scope' }
  // The prober's own credentials are injected by the broker for the prober persona.
  const request = {
    method: 'GET',
    url: `${probe.origin}${parent}`,
    headers: credentialFreeHeaders(core, probe),
  }
  const arm = postProbeArm('prober_listing', probe.actorPersona, 'control', request)
  return existing ? presentOrHeld(state, arm) : arm
}

/** The parent listing of `probeId` the host chose not to read, as its capsule seals it (none: no plane). */
export const unfetchedListingPlaneOf = (
  { choreography }: RoundState,
  probeId: string,
): KisUnfetchedListingPlane =>
  choreography.unfetchedListings.has(probeId)
    ? { unfetchedListing: { probe: probeId, reason: 'owner_scoped_path' } }
    : {}

/** A path segment the host may append verbatim (no separator, query, fragment or dot-segment). */
export const isPathSafeSegment = (v: string): boolean => /^[^/?#\\\s]+$/.test(v) && !/^\.+$/.test(v)

/**
 * The derived probe's source item path, `'ambiguous'` when the source id is not unique, or null (not a derived shape).
 * An item write anchor IS the source path; a create anchor (`POST <collection>`) names the source by the one scalar its
 * response served that the probe request also addresses (the owner path's own static segments excluded).
 */
export function sourceItemPathOf(
  probe: RecordedRoundExchange,
  owner: RecordedRoundExchange,
): string | 'ambiguous' | null {
  if (/[?#]/.test(owner.pathAndQuery)) return null
  const ownerPath = owner.pathAndQuery.replace(/\/+$/, '')
  const ownerSegs = new Set(pathSegmentsOf(ownerPath))
  // A clipped probe body still names every id the walk saw: dropping them would drop this refuter.
  const sent = requestTargetsReading(probe)
  const addressed = new Set(sent.kind === 'complete' ? sent.targets : sent.seen)
  if (owner.method.toUpperCase() !== 'POST') {
    const last = pathSegmentsOf(ownerPath).at(-1) ?? ''
    return ownerPath.length > 1 && addressed.has(last) ? ownerPath : null
  }
  if (ownerPath.length <= 1) return null
  const served = scalarLeaves(owner.responseJson ?? tryParseJson(owner.responseBody))
  // An unwalkable owner body names no unique source: fail closed (no witness, unchanged verdict).
  if (isErr(served)) return 'ambiguous'
  const ids = new Set(
    served.value
      .filter(([, v]) => typeof v !== 'boolean')
      .map(([, v]) => String(v).trim())
      .filter(v => v !== '' && !ownerSegs.has(v) && addressed.has(v)),
  )
  if (ids.size === 0) return null
  const [id] = [...ids]
  return ids.size === 1 && id !== undefined && isPathSafeSegment(id)
    ? `${ownerPath}/${encodeURIComponent(id)}`
    : 'ambiguous'
}

function proberSourceReadOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  { mode, owner }: TenancyArmPlanInput,
): ArmDecision<RefuterArm> {
  if (
    mode !== 'read' ||
    !owner ||
    probe.actorPersona === ANONYMOUS_PERSONA ||
    probe.actorPersona === owner.actorPersona ||
    isBodilessReadMethod(probe.method.toUpperCase()) ||
    // A multiplexed endpoint (`POST /graphql`, JSON-RPC) addresses no REST `<collection>/<id>` item: the guessed path
    // reads nothing of the source, and a catch-all `200` on it would only taint round 2's run-wide handle custody.
    decodedRequestOf(owner).transport !== 'rest'
  )
    return { kind: 'not_applicable' }
  const path = sourceItemPathOf(probe, owner)
  if (path === null) return { kind: 'not_applicable' }
  if (path === 'ambiguous') return { kind: 'skipped.ambiguous_source' }
  const existing = state.exchanges.some(e =>
    isServedProberRead(e, probe, owner, { origin: owner.origin, path }),
  )
  // The prober's own credentials are injected by the broker for the prober persona.
  const request = {
    method: 'GET',
    url: `${owner.origin}${path}`,
    headers: credentialFreeHeaders(core, probe),
  }
  const arm = postProbeArm('prober_source_read', probe.actorPersona, 'control', request)
  return existing ? presentOrHeld(state, arm) : arm
}

/**
 * The broker's result: every refuter was answered or the probe's read was never served (`afterRead`: the host-brokered owner readback the settlement hands
 * the kernel, `null`: none sent), or one was not, so the claim must not be judged (`hint` names each unsent read).
 */
export type TenancyArmsOutcome =
  | { readonly kind: 'completed'; readonly afterRead: RecordedRoundExchange | null }
  | { readonly kind: 'refuter_unsent'; readonly hint: string }

/** The counter family of each post-probe arm (pre-C93 names kept: live dashboards read them). */
const ARM_COUNTER_FAMILY = {
  owner_probe_readback: 'coding_prove.owner_readback',
  prober_listing: 'coding_prove.prober_listing',
  prober_source_read: 'coding_prove.prober_source_read',
  after_read_replay: 'coding_prove.after_read_replay',
  after_read_reread: 'coding_prove.after_read_reread',
} as const

type PostProbeArmCode = keyof typeof ARM_COUNTER_FAMILY

type ReadbackArm = PostProbeArm<'after_read_replay' | 'after_read_reread'>

/**
 * Broker every post-probe arm the tenancy claim demands, in order: the eager refuters (owner readback, prober listing,
 * prober source read: `choreography/refuters.ts`), then the owner's `afterRead` pair. Every caller judges only after
 * this returns `completed`, so no verdict precedes a refuter. Counted `coding_prove.causal_arm.tenancy.<kind>`.
 */
export async function completeTenancyCausalArms(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: TenancyArmPlanInput,
): Promise<TenancyArmsOutcome> {
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  const replay = afterReadReplayOf(core, probe, plan)
  const refuters = tenancyRefutersOf(core, state, probe, plan)
  if (refuters.some(([, d]) => d.kind === 'skipped.victim_scope'))
    state.choreography.unfetchedListings.add(probe.exchangeId)
  else state.choreography.unfetchedListings.delete(probe.exchangeId)
  const readbacks: readonly (readonly [PostProbeArmCode, ArmDecision<ReadbackArm>])[] = [
    ['after_read_replay', replay],
    ['after_read_reread', afterReadRereadOf(core, state, plan, replay)],
  ]
  const armsOf = <A extends CausalArm>(
    decisions: readonly (readonly [PostProbeArmCode, ArmDecision<A>])[],
  ): readonly A[] =>
    decisions.flatMap(([code, d]) => {
      if (d.kind === 'arm') return [d.arm]
      if (d.kind !== 'not_applicable') onCounter(`${ARM_COUNTER_FAMILY[code]}.${d.kind}`)
      return []
    })
  const dispatch = (arm: CausalArm) => sendExchange(core, state, arm.persona, armRequestOf(arm))
  const base = { intent: intentOf(plan.mode), onCounter }
  const [refuterArms, readbackArms] = [armsOf(refuters), armsOf(readbacks)]
  const vetoes = await runEagerRefuters(state, { ...base, arms: refuterArms }, arm =>
    sendRefuter(core, state, arm),
  )
  const reads = await runArmSandwich(state, { ...base, arms: readbackArms }, dispatch)
  const outcomes: readonly SandwichArmOutcome<RefuterArm | ReadbackArm>[] = [...vetoes, ...reads]
  let afterRead: RecordedRoundExchange | null = null
  for (const o of outcomes) {
    onCounter(`${ARM_COUNTER_FAMILY[o.arm.code]}.${outcomeSuffixOf(o)}`)
    if (o.arm.code === 'after_read_replay' && o.kind !== 'failed') afterRead = o.exchange
  }
  const vetoOwed = probeReadServed(state.exchanges, probe)
  const unsent = vetoes.flatMap(o => (vetoOwed && o.kind === 'failed' ? [unsentReadOf(o)] : []))
  const kind = unsent.length > 0 ? 'refuter_unsent' : 'completed'
  onCounter(`coding_prove.causal_arm.tenancy.${kind}`)
  if (kind === 'completed') return { kind, afterRead }
  const hint = `the host got no answer to a read that may disprove this claim, so nothing was judged: ${unsent.join('; ')}. Re-run the same proof.`
  return { kind, hint }
}

type FailedArm<A extends CausalArm> = Extract<SandwichArmOutcome<A>, { kind: 'failed' }>

/** One unsent refuter, by name, route template (a resolved URL may carry a secret) and failure code. */
function unsentReadOf({ arm, cause }: FailedArm<RefuterArm>): string {
  const { code, persona, request } = arm
  const route = normalizePathTemplate(new URL(request.url).pathname)
  return `${code} (${request.method ?? 'GET'} ${route} as ${persona}): ${armFailureOf(cause).text}`
}

/** What a failed arm is counted as, and what its hint says of it. */
function armFailureOf(cause: FailedArm<CausalArm>['cause']): {
  readonly counted: 'transport' | 'error'
  readonly text: string
} {
  switch (cause.kind) {
    case 'no_answer':
      return { counted: 'transport', text: `${cause.reasonCode}${retryAfterNoteOf(cause)}` }
    case 'unusable_answer':
      return { counted: 'transport', text: cause.reasonCode }
    case 'send_threw':
      return { counted: 'error', text: 'send_failed' }
    case 'foreign_round_exchange':
      return { counted: 'error', text: cause.kind }
    default:
      return assertNever(cause, 'SandwichArmOutcome cause')
  }
}

const intentOf = (mode: TenancyCanaryMode) =>
  mode === 'read' || mode === 'write' || mode === 'delete'
    ? ({ kind: 'tenancy', mode } as const)
    : ({ kind: 'none', reason: 'non_hop_tenancy_mode' } as const)

const armRequestOf = (arm: CausalArm) =>
  arm.role === null ? arm.request : { ...arm.request, role: arm.role }

function outcomeSuffixOf(o: SandwichArmOutcome<CausalArm>): string {
  switch (o.kind) {
    case 'dispatched':
      return 'replayed'
    case 'adopted':
      return 'present'
    case 'failed':
      return `failed.${armFailureOf(o.cause).counted}`
    default:
      return assertNever(o, 'SandwichArmOutcome')
  }
}

/**
 * The owner `afterRead` of a write / delete probe: the owner's bodiless decoded `beforeRead` replayed verbatim (same
 * method, path + query). The kernel judges `afterRead` only as the same operation as `beforeRead`
 * (`readback_operation_mismatch` otherwise), so a mutating / bodied `beforeRead` (a create anchoring the claim) is never
 * replayed and no other read stands in for it (`skipped.unreplayable_before_read`).
 */
function afterReadReplayOf(
  core: ProveHostCore,
  probe: RecordedRoundExchange,
  { mode, beforeRead, afterRead }: TenancyArmPlanInput,
): ArmDecision<ReadbackArm> {
  if (mode !== 'write' && mode !== 'delete') return { kind: 'not_applicable' }
  if (afterRead && afterRead.seq > probe.seq) return { kind: 'present' }
  if (!beforeRead || beforeRead.actorPersona === ANONYMOUS_PERSONA)
    return { kind: 'not_applicable' }
  if (beforeRead.actorPersona === probe.actorPersona) return { kind: 'not_applicable' }
  const method = beforeRead.method.toUpperCase()
  if (!isReplayableRead(beforeRead)) return { kind: 'skipped.unreplayable_before_read' }
  const url = `${beforeRead.origin}${beforeRead.pathAndQuery}`
  const headers = credentialFreeHeaders(core, beforeRead)
  return postProbeArm('after_read_replay', beforeRead.actorPersona, 'afterRead', {
    method,
    url,
    headers,
  })
}

/**
 * DJ-3 `after_read_reread`: the owner readback of a write probe (the recorded `afterRead`, or the `after_read_replay`
 * arm sent just before this one) replayed once more verbatim, untagged (never displacing the cited `afterRead`). An
 * owner re-read of that request already recorded after a present readback is reused (`present`); a readback the
 * broker neither holds nor sends has none.
 */
function afterReadRereadOf(
  core: ProveHostCore,
  state: RoundState,
  { mode, afterRead }: TenancyArmPlanInput,
  replay: ArmDecision<ReadbackArm>,
): ArmDecision<ReadbackArm> {
  if (mode !== 'write') return { kind: 'not_applicable' }
  if (replay.kind === 'arm') {
    const { persona, request } = replay.arm
    return postProbeArm('after_read_reread', persona, null, request)
  }
  if (replay.kind !== 'present' || !afterRead || afterRead.actorPersona === ANONYMOUS_PERSONA)
    return { kind: 'not_applicable' }
  const method = afterRead.method.toUpperCase()
  if (!isBodilessReadMethod(method)) return { kind: 'skipped.unreplayable_before_read' }
  const reread = state.exchanges.some(
    e =>
      e.seq > afterRead.seq &&
      isOwnerPersonaExchange(e, afterRead) &&
      e.method.toUpperCase() === method &&
      e.origin === afterRead.origin &&
      e.pathAndQuery === afterRead.pathAndQuery,
  )
  if (reread) return { kind: 'present' }
  const url = `${afterRead.origin}${afterRead.pathAndQuery}`
  const headers = credentialFreeHeaders(core, afterRead)
  return postProbeArm('after_read_reread', afterRead.actorPersona, null, { method, url, headers })
}
