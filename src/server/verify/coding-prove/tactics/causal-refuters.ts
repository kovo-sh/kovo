/**
 * Eager refuter arms (`layer: verify`; host sends only, never a verdict input). A refuter fetches the wire fact that
 * would VETO a claim: the owner's view of the probe's exact read (a designed per-viewer projection), the prober's own
 * listing or source read (a catalog the prober was already entitled to). It is sent before the kernel's first verdict,
 * always. It can never be a lazy {@link DischargerTactic}: the tactic loop halts at the first confirmation, so a veto
 * left to it would never be asked for and a clean twin would confirm.
 */
import type {
  ArmDemandCode,
  CausalArm,
  CounterSink,
  RoundSettlementIntent,
} from '../prove-arm-plan.ts'
import {
  type ArmDispatch,
  type ArmRoundTranscript,
  runArmSandwich,
  type SandwichArmOutcome,
} from '../prove-arm-sandwich.ts'
import type { DischargerTactic } from '../opengoal-tactic-engine.ts'
import { isBodilessReadMethod } from '../../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../../core/json/wire-json.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import type { TenancyCanaryMode } from '../../../kernel/index.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import { probeAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import {
  parentCollectionOf,
  pathSegmentsOf,
  requestStringLeaves,
  requestTargetsOf,
} from '../prove-request-targets.ts'
import type { RoundState } from '../prove-round-state.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from '../support/json-leaves.ts'
import { proveOperationKeyOf } from '../support/prove-exchange-custody-leaves.ts'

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
  round: ArmRoundTranscript,
  plan: {
    readonly intent: RoundSettlementIntent
    readonly arms: readonly RefuterArm[]
    readonly onCounter: CounterSink
  },
  dispatch: ArmDispatch<CausalArm>,
): Promise<readonly SandwichArmOutcome<RefuterArm>[]> {
  const outcomes = await runArmSandwich(round, plan, dispatch)
  const sent = outcomes.filter(o => o.kind === 'dispatched').length
  if (sent > 0) plan.onCounter('coding_prove.refuters.eager_sent', sent)
  return outcomes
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
    // An id past the double range decodes rounded: its wire spelling is the value a path segment carries.
    const wire = parseWireJsonText(e.responseBody)
    if (wire.kind === 'unique') for (const id of wire.exactNumerals.values()) out.add(id)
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
