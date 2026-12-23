/**
 * Post-probe tenancy causal-arm broker (`layer: verify`, C93 M2 / SE-C93-06): after a tenancy round's `role: 'probe'`
 * the host brokers the arms the tenancy kernel judges beside it, each through the shared round-local sandwich
 * (`prove-arm-sandwich.ts`: one dispatch per demand per round, R1 / R2 isolated, zero numeric cap). A script-authored
 * exchange already filling a slot is reused (`present`), never duplicated; a failed send is counted, never silent, and
 * the kernel judges the missing arm fail-closed.
 *
 * - `owner_probe_readback` (read): the probe's exact safe read (`GET` / `HEAD`) replayed once as the owner anchor's
 *   persona (credentials stripped from the probe headers, the broker injects the owner's), so the kernel's
 *   sanitized-subset veto has the owner's view of the byte-identical request. A mutating probe is never replayed.
 * - `prober_listing` (read, query-less REST item `GET`): the probe's parent collection read once as the PROBER; when
 *   the prober's own listing already serves the owner's canary the kernel's E2 boundary witness
 *   (`attacker_already_entitled`) refuses the claim. The parent is the prober's OWN listing only when it carries no
 *   owner-side path param (a dynamic id segment, or a value owner-side custody served or sent above the static
 *   collection name); otherwise nothing is sent, so the kernel never sees an owner-scoped E2 witness.
 * - `prober_source_read` (read, derived mutating probe): the prober's read of the anchored SOURCE object (an item write
 *   anchor's path, or `<create path>/<id>` for the ONE owner-served scalar the probe addresses); ambiguous: none.
 * - `after_read_replay` (write / delete, no owner `afterRead` recorded): the owner's `beforeRead` replayed after the
 *   probe when it is a decoded bodiless read (the kernel's same-operation readback pair). Never a mutating replay,
 *   never a guessed path.
 * - `after_read_reread` (write, DJ-3): that owner readback's exact request replayed once more, untagged, strictly after
 *   it: the persistence witness (`afterAgain`) a multi-leaf JSON delta and an owner-calibrated command owe the kernel.
 */
import { isBodilessReadMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { PersonaTenancy } from '../../kernel/causal/neg-control.ts'
import type { TenancyCanaryMode } from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import type { CausalArm, CounterSink } from './prove-arm-plan.ts'
import { runArmSandwich, type SandwichArmOutcome } from './prove-arm-sandwich.ts'
import { type RefuterArm, runEagerRefuters } from './tactics/causal-refuters.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  parentCollectionOf,
  pathSegmentsOf,
  requestStringLeaves,
  requestTargetsOf,
} from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { proveOperationKeyOf } from './prove-tenant-choreography.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from './support/json-leaves.ts'
import { liveTenantOf, thirdTenantPeerOf } from './support/prove-armer-helpers.ts'
import { peerHopPlaceholderMiss } from './support/prove-forgery-plane-custody.ts'

/** The settlement facts the post-probe arms are planned from (the owner readbacks are the settlement's own picks). */
export interface TenancyArmPlanInput {
  readonly mode: TenancyCanaryMode
  /** The owning-principal (`principal_b`) anchor exchange. */
  readonly owner: RecordedRoundExchange | undefined
  readonly beforeRead: RecordedRoundExchange | undefined
  readonly afterRead: RecordedRoundExchange | undefined
}

/** The broker's result: the host-brokered owner `afterRead` the settlement hands the kernel (`null`: none sent). */
export interface TenancyArmsCompleted {
  readonly afterRead: RecordedRoundExchange | null
}

/** What the host did for one arm slot (the counter suffix); `arm`: an arm to broker through the sandwich. */
type ArmDecision<A extends CausalArm = CausalArm> =
  | { readonly kind: 'arm'; readonly arm: A }
  | {
      readonly kind:
        | 'not_applicable'
        | 'present'
        | 'skipped.victim_scope'
        | 'skipped.ambiguous_source'
        | 'skipped.unreplayable_before_read'
    }

/** The counter family of each post-probe arm (pre-C93 names kept: live dashboards read them). */
const ARM_COUNTER_FAMILY = {
  owner_probe_readback: 'coding_prove.owner_readback',
  prober_listing: 'coding_prove.prober_listing',
  prober_source_read: 'coding_prove.prober_source_read',
  after_read_replay: 'coding_prove.after_read_replay',
  after_read_reread: 'coding_prove.after_read_reread',
} as const
type PostProbeArmCode = keyof typeof ARM_COUNTER_FAMILY
type PostProbeArm<C extends PostProbeArmCode = PostProbeArmCode> = CausalArm & {
  readonly code: C
  readonly placement: 'post_probe'
}
type ReadbackArm = PostProbeArm<'after_read_replay' | 'after_read_reread'>

/**
 * Broker every post-probe arm the tenancy claim demands, in order: the eager refuters (owner readback, prober listing,
 * prober source read: `tactics/causal-refuters.ts`), then the owner's `afterRead` pair. Every caller judges only after
 * this returns, so no verdict precedes a refuter. Counted `coding_prove.causal_arm.tenancy.completed`.
 */
export async function completeTenancyCausalArms(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: TenancyArmPlanInput,
): Promise<TenancyArmsCompleted> {
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  const replay = afterReadReplayOf(core, probe, plan)
  const refuters: readonly (readonly [PostProbeArmCode, ArmDecision<RefuterArm>])[] = [
    ['owner_probe_readback', ownerProbeReadbackOf(core, state, probe, plan)],
    ['prober_listing', proberListingOf(core, state, probe, plan)],
    ['prober_source_read', proberSourceReadOf(core, state, probe, plan)],
  ]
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
  const dispatch = (arm: CausalArm) =>
    dispatchExchange(core, state, arm.persona, armRequestOf(arm))
  const base = { intent: intentOf(plan.mode), onCounter }
  const [refuterArms, readbackArms] = [armsOf(refuters), armsOf(readbacks)]
  const vetoes = await runEagerRefuters(
    state.exchanges,
    { ...base, arms: refuterArms },
    dispatch,
  )
  const reads = await runArmSandwich(state.exchanges, { ...base, arms: readbackArms }, dispatch)
  const outcomes: readonly SandwichArmOutcome<RefuterArm | ReadbackArm>[] = [...vetoes, ...reads]
  let afterRead: RecordedRoundExchange | null = null
  for (const o of outcomes) {
    onCounter(`${ARM_COUNTER_FAMILY[o.arm.code]}.${outcomeSuffixOf(o)}`)
    if (o.arm.code === 'after_read_replay' && o.kind !== 'failed') afterRead = o.exchange
  }
  onCounter('coding_prove.causal_arm.tenancy.completed')
  return { afterRead }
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
      return o.error instanceof ProveHttpTransportError ? 'failed.transport' : 'failed.error'
    default:
      return assertNever(o, 'SandwichArmOutcome')
  }
}

/** One post-probe `control` / `afterRead` arm (`demandKey`: the decoded operation of its exact target). */
function postProbeArm<C extends PostProbeArmCode>(
  code: C,
  persona: string,
  role: 'control' | 'afterRead' | null,
  request: CausalArm['request'],
): ArmDecision<PostProbeArm<C>> {
  const demandKey = `${persona}\0${request.method ?? 'GET'}\0${request.url}`
  return { kind: 'arm', arm: { code, placement: 'post_probe', persona, role, request, demandKey } }
}

const isOwnerPersonaExchange = (e: RecordedRoundExchange, owner: RecordedRoundExchange): boolean =>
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

/** The probe's headers minus credentials (static auth / circumvention names, broker-attested injected names and values). */
const credentialFreeHeaders = (core: ProveHostCore, ex: RecordedRoundExchange) =>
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
      sameProbeRequest(e, probe),
  )
  if (existing) return { kind: 'present' }
  // The owner persona's own credentials are injected by the broker, never the caller's.
  const url = `${probe.origin}${probe.pathAndQuery}`
  const headers = credentialFreeHeaders(core, probe)
  return postProbeArm('owner_probe_readback', owner.actorPersona, 'control', {
    method,
    url,
    headers,
  })
}

/**
 * Scalar values owner-side custody holds: every value a non-prober principal sent (JSON body) or was served, plus the
 * probe's served owner object. Throws `NonAuthzLeafDepthExceededError` past the registered leaf-depth ceiling.
 */
function victimSideValues(
  exchanges: readonly RecordedRoundExchange[],
  probe: RecordedRoundExchange,
): Set<string> {
  const out = new Set<string>()
  for (const e of exchanges) {
    if (
      e.exchangeId !== probe.exchangeId &&
      (isProberExchange(e, probe) || e.actorPersona === ANONYMOUS_PERSONA)
    )
      continue
    for (const v of requestStringLeaves(e)) out.add(v)
    for (const [, v] of scalarLeaves(e.responseJson ?? tryParseJson(e.responseBody)))
      out.add(String(v))
  }
  return out
}

/**
 * The parent keeps an owner-side path param: a dynamic id segment, or a value owner-side custody holds in a segment
 * ABOVE the collection the item id addresses. That last parent segment is the static collection name (bodies echo it,
 * e.g. a JSON:API `type`), never a param, so it is never value-matched and a flat catalog keeps its E2 witness.
 */
function isVictimScopedCollection(
  parent: string,
  exchanges: readonly RecordedRoundExchange[],
  probe: RecordedRoundExchange,
): boolean {
  if (parent.split('/').some(s => s !== '' && normalizePathTemplate(`/${s}`) === '/:id'))
    return true
  const segments = pathSegmentsOf(parent).filter(Boolean).slice(0, -1)
  if (segments.length === 0) return false
  try {
    const victim = victimSideValues(exchanges, probe)
    return segments.some(s => victim.has(s))
  } catch (err) {
    // An unwalkable owner body is no proof the parent is the prober's own: fail closed (no witness).
    if (err instanceof NonAuthzLeafDepthExceededError) return true
    throw err
  }
}

function proberListingOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  { mode, owner }: TenancyArmPlanInput,
): ArmDecision<RefuterArm> {
  const parent = parentCollectionOf(probe.pathAndQuery)
  if (
    mode !== 'read' ||
    parent === null ||
    !owner ||
    probe.actorPersona === ANONYMOUS_PERSONA ||
    probe.actorPersona === owner.actorPersona ||
    probe.method.toUpperCase() !== 'GET'
  )
    return { kind: 'not_applicable' }
  const existing = state.exchanges.some(
    e =>
      e.exchangeId !== probe.exchangeId &&
      isProberExchange(e, probe) &&
      e.method.toUpperCase() === 'GET' &&
      e.origin === probe.origin &&
      e.pathAndQuery === parent,
  )
  if (existing) return { kind: 'present' }
  if (isVictimScopedCollection(parent, state.exchanges, probe))
    return { kind: 'skipped.victim_scope' }
  // The prober's own credentials are injected by the broker for the prober persona.
  const request = {
    method: 'GET',
    url: `${probe.origin}${parent}`,
    headers: credentialFreeHeaders(core, probe),
  }
  return postProbeArm('prober_listing', probe.actorPersona, 'control', request)
}

/** A path segment the host may append verbatim (no separator, query, fragment or dot-segment). */
export const isPathSafeSegment = (v: string): boolean => /^[^/?#\\\s]+$/.test(v) && !/^\.+$/.test(v)

/**
 * The derived probe's source item path, `'ambiguous'` when the source id is not unique, or null (not a derived shape).
 * An item write anchor IS the source path; a create anchor (`POST <collection>`) names the source by the one scalar its
 * response served that the probe request also addresses (the owner path's own static segments excluded).
 */
function sourceItemPathOf(
  probe: RecordedRoundExchange,
  owner: RecordedRoundExchange,
): string | 'ambiguous' | null {
  if (/[?#]/.test(owner.pathAndQuery)) return null
  const ownerPath = owner.pathAndQuery.replace(/\/+$/, '')
  const ownerSegs = new Set(pathSegmentsOf(ownerPath))
  const addressed = new Set(requestTargetsOf(probe))
  if (owner.method.toUpperCase() !== 'POST') {
    const last = pathSegmentsOf(ownerPath).at(-1) ?? ''
    return ownerPath.length > 1 && addressed.has(last) ? ownerPath : null
  }
  if (ownerPath.length <= 1) return null
  let served: readonly (readonly [unknown, string | number | boolean])[]
  try {
    served = scalarLeaves(owner.responseJson ?? tryParseJson(owner.responseBody))
  } catch (err) {
    // An unwalkable owner body names no unique source: fail closed (no witness, unchanged verdict).
    if (err instanceof NonAuthzLeafDepthExceededError) return 'ambiguous'
    throw err
  }
  const ids = new Set(
    served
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
    isBodilessReadMethod(probe.method.toUpperCase())
  )
    return { kind: 'not_applicable' }
  const path = sourceItemPathOf(probe, owner)
  if (path === null) return { kind: 'not_applicable' }
  if (path === 'ambiguous') return { kind: 'skipped.ambiguous_source' }
  const existing = state.exchanges.some(
    e =>
      isProberExchange(e, probe) &&
      e.method.toUpperCase() === 'GET' &&
      e.origin === owner.origin &&
      e.pathAndQuery === path,
  )
  if (existing) return { kind: 'present' }
  // The prober's own credentials are injected by the broker for the prober persona.
  const request = {
    method: 'GET',
    url: `${owner.origin}${path}`,
    headers: credentialFreeHeaders(core, probe),
  }
  return postProbeArm('prober_source_read', probe.actorPersona, 'control', request)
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
  if (afterRead) return { kind: 'present' }
  if (!beforeRead || beforeRead.actorPersona === ANONYMOUS_PERSONA)
    return { kind: 'not_applicable' }
  if (beforeRead.actorPersona === probe.actorPersona) return { kind: 'not_applicable' }
  const method = beforeRead.method.toUpperCase()
  if (!decodedRequestOf(beforeRead).isReadOperation || !isBodilessReadMethod(method))
    return { kind: 'skipped.unreplayable_before_read' }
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

/**
 * C95-S1B: host persona custody of a control principal relative to an actor (`PersonaTenancy`, the `NegControl`
 * tenancy). Reads only the host-custodied `tenant` of each configured, authenticated persona — never a persona-name
 * guess; a missing persona or an anonymous / unassigned tenant fails closed.
 */
export type PersonaTenancyDerivation =
  | { readonly ok: true; readonly tenancy: PersonaTenancy }
  | {
      readonly ok: false
      readonly reason: 'missing_persona' | 'missing_tenant'
      readonly persona: string
    }

type PersonaCustodyMap = ReadonlyMap<string, CodingProvePersonaInfo>
type TenantCustody =
  | { readonly ok: true; readonly tenant: string }
  | { readonly ok: false; readonly reason: 'missing_persona' | 'missing_tenant' }

function tenantCustodyOf(personaMap: PersonaCustodyMap, persona: string): TenantCustody {
  const info = personaMap.get(persona) ?? personaMap.get(canonicalPersonaId(persona))
  if (info === undefined || info.id === ANONYMOUS_PERSONA)
    return { ok: false, reason: 'missing_persona' }
  if (!info.authenticated || info.tenant === null || info.tenant === '')
    return { ok: false, reason: 'missing_tenant' }
  return { ok: true, tenant: info.tenant }
}

export function derivePersonaTenancy(
  personaMap: PersonaCustodyMap,
  actorPersona: string,
  ownerPersona: string,
): PersonaTenancyDerivation {
  const actor = tenantCustodyOf(personaMap, actorPersona)
  if (!actor.ok) return { ok: false, reason: actor.reason, persona: actorPersona }
  const owner = tenantCustodyOf(personaMap, ownerPersona)
  if (!owner.ok) return { ok: false, reason: owner.reason, persona: ownerPersona }
  return { ok: true, tenancy: actor.tenant === owner.tenant ? 'same_tenant' : 'cross_tenant' }
}

/**
 * The narrow replay port: re-send `probe`'s exact request (method, URL, body) as `personaId`. The implementation strips
 * the probe's credentials and injects the persona's own (`probeAnonReplayHeaders` + the broker), and returns the
 * recorded exchange; a transport failure throws.
 */
export interface ForeignPeerReplayPort {
  readonly personaMap: PersonaCustodyMap
  readonly replayAsPersona: (
    personaId: string,
    probe: RecordedRoundExchange,
  ) => Promise<RecordedRoundExchange>
}

export interface ForeignPeerControlInput {
  /** Host-custodied tenant of the owner anchor's owner. */
  readonly ownerTenantId: string
  readonly proberPersona: string
  /** The served probe the control contrasts (its exact method / URL / body). */
  readonly probe: RecordedRoundExchange
  /** Host seq of the anchor's create: only a denial recorded after it is post-create. */
  readonly anchorSeq: number
  /** The round's already-recorded exchanges, in host order. */
  readonly recorded: readonly RecordedRoundExchange[]
}

/** A `peer_denied` control arm, or the explicit reason none exists (every miss fails closed). */
export type ForeignPeerControlOutcome =
  | {
      readonly ok: true
      readonly source: 'recorded' | 'replayed'
      readonly peerPersona: string
      readonly exchangeId: string
      readonly exchange: RecordedRoundExchange
      /** The peer's tenancy relative to the prober (always `cross_tenant` here; the kernel re-checks it). */
      readonly tenancy: PersonaTenancy
    }
  | {
      readonly ok: false
      readonly reason:
        | 'prober_tenant_unattested'
        | 'no_foreign_tenant_persona'
        | 'control_first_peer_missing'
    }
  | { readonly ok: false; readonly reason: 'replay_failed'; readonly error: string }
  | {
      /** DJ-BL3: the peer's denial rode a wire the echo gate left an attested placeholder literal on. */
      readonly ok: false
      readonly reason: 'peer_placeholder_unfilled'
      readonly peerPersona: string
      readonly exchangeId: string
    }
  | {
      readonly ok: false
      readonly reason: 'peer_not_denied'
      readonly peerPersona: string
      readonly status: number
      readonly exchangeId: string
    }

/** `neg-control.ts` `peer_denied`: another tenant's principal wire-`403` / `404`-denied on the same request. */
const isPeerDenialStatus = (status: number): boolean => status === 403 || status === 404

const sameRequest = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.rawRequestUrl === b.rawRequestUrl &&
  a.rawRequestBody === b.rawRequestBody

/**
 * Gap 2A W0a2: the host's CONTROL_FIRST control of an unsafe `probe` (`prove-control-first-arms.ts`): a host
 * `role: 'control'` send of the probe's exact method + origin + path + query strictly before it. Its body may differ
 * from the probe's only by the peer's own re-armed anti-forgery carriers (`ForgeryPlaneCustody`), so raw body equality
 * never gates it. A safe-read probe has none (its controls are verbatim replays).
 */
export function isControlFirstControlOf(
  e: RecordedRoundExchange,
  probe: RecordedRoundExchange,
): boolean {
  return (
    !isReplaySafeReadMethod(probe.method) &&
    e.roleTag === 'control' &&
    e.seq < probe.seq &&
    e.method.toUpperCase() === probe.method.toUpperCase() &&
    e.origin === probe.origin &&
    e.pathAndQuery === probe.pathAndQuery
  )
}

/**
 * Arms the `cross_tenant` negative control beside a served tenancy probe: a principal of a THIRD tenant (neither the
 * owner's nor the prober's, by host custody) denied the probe's exact request after the anchor's create. A recorded
 * such exchange is reused (a recorded served one fails closed); otherwise the `thirdTenantPeerOf` peer (equal-rank
 * first) replays the probe once. An unsafe probe cites its CONTROL_FIRST control (`isControlFirstControlOf`, the
 * latest pre-probe denial) over any post-probe one, so a script's own post-probe replay never displaces it; with none
 * recorded it is `control_first_peer_missing` (DJ-3): a post-probe replay of an unsafe write may itself commit and
 * controls nothing the kernel credits, so the host never sends one.
 */
export async function armForeignTenantPeerControl(
  deps: ForeignPeerReplayPort,
  input: ForeignPeerControlInput,
): Promise<ForeignPeerControlOutcome> {
  const prober = tenantCustodyOf(deps.personaMap, input.proberPersona)
  if (!prober.ok) return { ok: false, reason: 'prober_tenant_unattested' }
  const isForeign = (persona: string): boolean => {
    const tenant = liveTenantOf(deps.personaMap, persona)
    return tenant !== null && tenant !== input.ownerTenantId && tenant !== prober.tenant
  }
  const settle = (
    source: 'recorded' | 'replayed',
    peer: string,
    ex: RecordedRoundExchange,
  ): ForeignPeerControlOutcome => {
    if (!isPeerDenialStatus(ex.status))
      return {
        ok: false,
        reason: 'peer_not_denied',
        peerPersona: peer,
        status: ex.status,
        exchangeId: ex.exchangeId,
      }
    const miss = peerHopPlaceholderMiss(ex)
    if (miss !== null)
      return { ok: false, reason: miss, peerPersona: peer, exchangeId: ex.exchangeId }
    const tenancy = derivePersonaTenancy(deps.personaMap, peer, input.proberPersona)
    if (!tenancy.ok || tenancy.tenancy !== 'cross_tenant')
      return { ok: false, reason: 'no_foreign_tenant_persona' }
    return {
      ok: true,
      source,
      peerPersona: peer,
      exchangeId: ex.exchangeId,
      exchange: ex,
      tenancy: tenancy.tenancy,
    }
  }
  const recorded = input.recorded.filter(
    e =>
      e.seq > input.anchorSeq &&
      e.exchangeId !== input.probe.exchangeId &&
      isForeign(e.actorPersona) &&
      (sameRequest(e, input.probe) || isControlFirstControlOf(e, input.probe)),
  )
  // R3-05: any foreign-tenant principal served on the exact request voids the control (no cherry-picked denial).
  const served = recorded.find(e => !isPeerDenialStatus(e.status))
  if (served !== undefined) return settle('recorded', served.actorPersona, served)
  const denied = recorded.findLast(e => isControlFirstControlOf(e, input.probe)) ?? recorded[0]
  if (denied !== undefined) return settle('recorded', denied.actorPersona, denied)
  const peer = thirdTenantPeerOf(
    deps.personaMap,
    input.ownerTenantId,
    prober.tenant,
    input.proberPersona,
  )
  if (peer === null) return { ok: false, reason: 'no_foreign_tenant_persona' }
  if (!isReplaySafeReadMethod(input.probe.method))
    return { ok: false, reason: 'control_first_peer_missing' }
  let replayed: RecordedRoundExchange
  try {
    replayed = await deps.replayAsPersona(peer, input.probe)
  } catch (err) {
    return {
      ok: false,
      reason: 'replay_failed',
      error: err instanceof Error ? err.message : String(err),
    }
  }
  return settle('replayed', peer, replayed)
}
