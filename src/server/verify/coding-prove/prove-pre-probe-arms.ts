/**
 * Host-brokered PRE-probe causal arms (`layer: verify`). A proof round's `role: 'probe'` hop, before it reaches the
 * wire, has its {@link HopSettlementIntent} (declared oracle + mode, or a flagless round's own) and its decoded operation
 * (`decodeProtocolRequest`) — never a raw HTTP verb or a canary's mere presence — decide which arms the kernel judging
 * that claim needs strictly BEFORE the probe, and only when the claim's typed custody premise already exists:
 *
 * - `owner_prg_readback`: a tenancy `read` probe whose bound owner setup is a PRG `302` / `303` create: the owner's
 *   readback of its `Location` (`prove-prg-owner-readback.ts`);
 * - `owner_baseline_read`: a tenancy `write` / `delete` probe whose owner created the entity in-round but never read it:
 *   the owner's untagged read of it, ahead of every control (`prove-owner-baseline-read.ts`); a tenancy `read` probe
 *   whose owner create answered `200` / `201` with the probed id but not the canary: the owner's untagged read of the
 *   probe's exact target;
 * - `delete_anon_control`: a tenancy `delete` probe's same-object anonymous control (afterwards the object is gone),
 *   for an owner object held as a `victimCanary` mint, an adopted-value binding or an operator `grant_seed`
 *   (RBAC: an HTTP `DELETE` probe, or a disposable-twin form `POST` probe with its `twin_disposal_read`);
 * - RBAC role-restriction witness (`brokerPreProbeRoleRestriction`): a REST `DELETE` probe's parent collection read by an
 *   outranking persona, then by the probe persona itself, on the round's own jar (authenticated, never the `control` jar);
 * - RBAC field-mask reads (`brokerPreProbeFieldMaskReads`): any other REST marker write's exact target read by an
 *   outranking persona, then by the probe persona (the kernel's `write_field_mask` premise), after the same
 *   parent-collection pair when no recorded role denial names the probe persona yet;
 * - `attacker_baseline`: a tenancy `read` / `write` peer pair (the probe persona in the resource owner's tenant, a
 *   distinct persona): the probe persona's REST parent-collection read (no query, no body) the kernel requires.
 *
 * Every other arm rides the shared round-local sandwich (`prove-arm-sandwich.ts`): one dispatch per demand per round, R1/R2
 * isolated, zero numeric cap. Anonymous replays keep the probe's structured wire body (multipart / base64 bytes).
 *
 * The probe hop is a `kovo.diff` probe phase's first hop (`claimDiffProbeHop`) or a host arm tagged `probe`.
 */
import { roundRoleWitnessesOf } from './prove-fork-round-ledger.ts'
import { withRecordedNegotiation } from '../../boundary/transport/broker-request-send.ts'
import {
  canonicalMethod,
  isBodilessReadMethod,
  isReplaySafeReadMethod,
} from '../../core/http/method-semantics.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { isProactiveNegotiationHeader } from '../../kernel/support/negotiation-binding.ts'
import { requestPathSegments } from '../../kernel/support/object-address.ts'
import { extractWireLeafSet } from '../../kernel/wire-leaves.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { queryPairsOf } from './prove-exchange-views.ts'
import {
  restParentOf,
  type ArmPlan,
  type CausalArm,
  type CounterSink,
  type HopSettlementIntent,
  type TenancyHopMode,
} from './prove-arm-plan.ts'
import { runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import { scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { rbacRunScopedDeps } from './prove-authz-peer-retarget.ts'
import { memberAliveProbeOf } from './prove-rbac-alive-send.ts'
import { brokerPreProbeRoleRestriction } from './tactics/role-dominance.tactic.ts'
import {
  brokerPreProbeFieldMaskReads,
  lacksRoleDenial,
  probeMutationMarkerOf,
} from './prove-rbac-field-mask-arms.ts'
import { dbBracketWindowOpen, readMissingBaseline } from './prove-owner-baseline-read.ts'
import { readPrgCreatedLocation } from './prove-prg-owner-readback.ts'
import { rbacTwinProbeArms } from './prove-rbac-twin-arms.ts'
import { isHttp2xx, isTenantAttributedActor, requestTargetsOf } from './prove-request-targets.ts'
import { blankSecretsExcept, type RoundState } from './prove-round-state.ts'
import { hopSettlementIntentOf } from './prove-universal-intent.ts'
import type { ProveWireBody } from './prove-http-body.ts'
import { mapProveWireBodyText } from './prove-recorded-wire-body.ts'
import { ownerReadAnchorOf } from './support/prove-armer-helpers.ts'

/** The resolved (handles substituted, scope pinned) probe hop, before it reaches the wire. */
export interface PreProbeHop {
  readonly persona: string
  readonly role: string | undefined
  readonly method: string
  readonly resolvedHref: string
  readonly resolvedUrl: URL
  /** The hop's decoder query view (the dispatch's recorded `query`, built once per hop by `prepareExchange`). */
  readonly query: Readonly<Record<string, string>>
  readonly resolvedHeaders: NonNullable<HeaderBag>
  readonly resolvedBody: string | undefined
  readonly resolvedWireBody: ProveWireBody | undefined
  /** The mint handles the hop's request carries (the ones its recorded exchange will name). */
  readonly usedHandles: ReadonlySet<string>
}

type DecodedHop = ReturnType<typeof decodeProtocolRequest>

/**
 * Broker every pre-probe arm `hop` demands under its round's intent (a no-op for any non-probe hop, explore round or
 * non-tenancy claim). Failed arm sends are counted by the sandwich and never block the probe: the kernel judges a
 * missing control fail-closed.
 */
export async function brokerPreProbeArms(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  dispatch: ArmDispatch<CausalArm>,
): Promise<void> {
  if (hop.role !== 'probe' || state.explore) return
  const intent = hopSettlementIntentOf(core, state, hop)
  if (intent.kind === 'none') return
  const decoded = decodeProtocolRequest({
    origin: hop.resolvedUrl.origin,
    method: hop.method,
    path: hop.resolvedUrl.pathname,
    query: hop.query,
    headers: hop.resolvedHeaders,
    body: hop.resolvedBody, // raw wire bytes: the shared decoder parses JSON itself and flags repeated keys
  })
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  // Ahead of every control: the kernel's delete window is owner read < anonymous control < probe.
  if (intent.kind === 'tenancy' && intent.mode !== 'read' && !isReplaySafeReadMethod(hop.method)) {
    const anchor = ownerReadAnchorOf(state.exchanges, hop.persona)
    if (
      anchor.kind === 'none' &&
      anchor.reason === 'baseline_missing' &&
      !ownerReadTarget(state, hop, anchor.owner)
    )
      await readMissingBaseline(core, state, hop, anchor, dispatch, onCounter)
  }
  // FL-ANCHOR-ID: a read round's PRG create names its object only in `Location`; the owner's readback binds it.
  if (intent.kind === 'tenancy' && intent.mode === 'read') {
    await readPrgCreatedLocation(core, state, dispatch, onCounter)
    await readNonEchoingCreate(core, state, hop, dispatch, onCounter)
  }
  const arms = armsOf(core, state, hop, decoded, intent, onCounter)
  const plan: ArmPlan = { intent, arms, onCounter }
  if (arms.length > 0) await runArmSandwich(state.exchanges, plan, dispatch)
  // Last before the probe: no write (a destructive control included) may lie between the role witness and the probe.
  if (
    intent.kind === 'intra_tenant_rbac' &&
    decoded.transport === 'rest' &&
    !decoded.isReadOperation
  ) {
    const roles = roundRoleWitnessesOf(state.fork, core.roleWitnesses)
    const deps = {
      ...rbacRunScopedDeps(core, roles),
      memberAlive: memberAliveProbeOf(core, state),
    }
    const probe = {
      origin: hop.resolvedUrl.origin,
      pathAndQuery: `${hop.resolvedUrl.pathname}${hop.resolvedUrl.search}`,
      actorPersona: hop.persona,
    }
    // The parent-collection pair feeds `collection_read_gate`, which licenses only a durable `DELETE`. Any other write
    // needs it once, as the role denial that ranks a field mask's two roles, and only while none is recorded.
    if (canonicalMethod(hop.method) === 'DELETE') await brokerPreProbeRoleRestriction(deps, probe)
    else {
      const marker = probeMutationMarkerOf(state.canaries, hop.resolvedBody)
      const write = { ...probe, requestBody: hop.resolvedBody, marker }
      if (lacksRoleDenial(deps, write)) await brokerPreProbeRoleRestriction(deps, probe)
      await brokerPreProbeFieldMaskReads(deps, write, state.exchanges)
    }
  }
}

/** The script's owner already read the probe's exact target since its last write (settlement picks that read itself). */
function ownerReadTarget(state: RoundState, hop: PreProbeHop, owner: string): boolean {
  const mine = state.exchanges.filter(e => e.actorPersona === owner)
  return mine
    .slice(mine.findLastIndex(e => !isReplaySafeReadMethod(e.method)) + 1)
    .some(e => isHttp2xx(e.status) && `${e.origin}${e.pathAndQuery}` === hop.resolvedHref)
}

/** Whether the raw response body of `e` holds one of `values` as an exact leaf, under any key. */
function servesValue(
  e: RoundState['exchanges'][number],
  values: ReadonlySet<string>,
): 'served' | 'absent' | 'unreadable' {
  const { leaves, truncated } = extractWireLeafSet({ body: e.responseBody })
  if (truncated) return 'unreadable'
  return leaves.some(l => l.kind !== 'boolean' && values.has(l.value)) ? 'served' : 'absent'
}

/** The non-empty values the probe addresses (path segments, query values) that `create` did not send itself. */
function addressedBeyond(
  hop: PreProbeHop,
  create: RoundState['exchanges'][number],
): ReadonlySet<string> {
  const sent = new Set(requestTargetsOf(create))
  const segments = requestPathSegments(hop.resolvedUrl.pathname) ?? []
  const query = queryPairsOf(hop.resolvedUrl).map(([, v]) => v)
  return new Set([...segments, ...query].filter(v => v !== '' && !sent.has(v)))
}

/**
 * The owner's own read of a tenancy `read` probe's exact target, sent before the probe: a create that sent the canary
 * and answered `200` / `201` with the server-minted id the probe addresses, but without the canary, proves nothing about the object it made until its owner reads it back, and a readback
 * after the probe cannot anchor it. The owner persona's credentials come from the broker; of the probe's headers only
 * its content negotiation is copied. Nothing is sent without exactly one owner create, when the owner already read the
 * target, or while the DB bracket is open. A `202` create only promises an object, so the script must show it
 * materialized; a create that returned no probed id, or an id an owner read already showed, leaves the binding to that
 * read (`adopt_get_fallback`). The kernel alone decides whether the read binds.
 */
async function readNonEchoingCreate(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<void> {
  if (!isBodilessReadMethod(hop.method)) return
  const creates = state.exchanges.filter(
    e => e.roleTag === 'victimSetup' && !isReplaySafeReadMethod(e.method),
  )
  const [create] = creates
  if (create === undefined || creates.length > 1) return
  const owner = create.actorPersona
  if (owner === hop.persona || !isTenantAttributedActor(create)) return
  if (create.status !== 200 && create.status !== 201) return
  const sent = state.canaries.filter(
    c => c.kind === 'victimCanary' && create.usedHandles.includes(c.handle),
  )
  if (sent.length === 0 || sent.some(c => create.responseBody.includes(c.plaintext))) return
  if (ownerReadTarget(state, hop, owner)) return
  const probed = addressedBeyond(hop, create)
  if (servesValue(create, probed) !== 'served') return
  const ownerReads = state.exchanges.filter(
    e => e.actorPersona === owner && isReplaySafeReadMethod(e.method) && isHttp2xx(e.status),
  )
  if (ownerReads.some(e => servesValue(e, probed) !== 'absent')) return
  if (core.dbSnapshots.kind === 'bound' && dbBracketWindowOpen(state)) return
  const method = canonicalMethod(hop.method)
  const url = hop.resolvedHref
  const headers = withRecordedNegotiation({}, hop.resolvedHeaders, isProactiveNegotiationHeader)
  const arm: CausalArm = {
    code: 'owner_baseline_read',
    placement: 'pre_probe',
    persona: owner,
    role: null,
    request: { method, url, headers },
    demandKey: `${owner}\0${method}\0${url}`,
  }
  await runArmSandwich(
    state.exchanges,
    { intent: state.settlementIntent, arms: [arm], onCounter },
    dispatch,
  )
}

function armsOf(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  decoded: DecodedHop,
  intent: Exclude<HopSettlementIntent, { readonly kind: 'none' }>,
  onCounter: CounterSink,
): CausalArm[] {
  switch (intent.kind) {
    case 'intra_tenant_rbac': {
      // A destructive RBAC probe: the hop's own HTTP `DELETE` (an opaque Server Action is never host-readable), or a
      // form `POST` whose round holds a disposable-twin privileged control (`prove-rbac-twin-arms.ts`).
      if (decoded.transport === 'next-action') return []
      const anon = () => anonDeleteControlArm(core, state, hop, decoded, onCounter)
      if (canonicalMethod(hop.method) === 'DELETE') return [anon()]
      return rbacTwinProbeArms(state, hop, decoded, anon)
    }
    case 'tenancy':
      return tenancyArmsOf(core, state, hop, decoded, intent.mode, onCounter)
    default:
      return assertNever(intent, 'HopSettlementIntent')
  }
}

function tenancyArmsOf(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  decoded: DecodedHop,
  mode: TenancyHopMode,
  onCounter: CounterSink,
): CausalArm[] {
  switch (mode) {
    case 'delete':
      return deleteAnonArm(core, state, hop, decoded, onCounter)
    case 'read':
    case 'write':
      return attackerBaselineArm(core, state, hop, decoded)
    default:
      return assertNever(mode, 'TenancyHopMode')
  }
}

/** An owner object held by a typed custody premise: a `victimCanary` mint, an adopted-value binding or a grant seed. */
function victimCustodyPremise(core: ProveHostCore, state: RoundState): boolean {
  if (state.canaries.some(c => c.kind === 'victimCanary')) return true
  if (state.bindings.adopted.length > 0) return true
  return [...core.personaMap.values()].some(
    p => p.authenticated && p.tenant !== null && (p.seedMarkers?.length ?? 0) > 0,
  )
}

/**
 * The destructive probe's same-object anonymous control: credential-stripped headers (plus the actor's declared
 * routing headers) and the probe's body — its structured wire body when it carries one (multipart parts / base64
 * bytes, never flattened to their text transcript) — with every host-minted secret blanked except owner canaries.
 */
function deleteAnonArm(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  decoded: DecodedHop,
  onCounter: CounterSink,
): CausalArm[] {
  // An opaque Server Action never counts as a decoded mutation (its operation is not host-readable). A delete intent's
  // bare REST `GET` probe is a GET state change (kernel `isRestGetProbe`): its anonymous twin is the same `GET`.
  const getDelete = decoded.transport === 'rest' && hop.method.toUpperCase() === 'GET'
  if ((decoded.isReadOperation && !getDelete) || decoded.transport === 'next-action') return []
  if (!victimCustodyPremise(core, state)) return []
  return [anonDeleteControlArm(core, state, hop, decoded, onCounter)]
}

/**
 * The demand key of a probe hop's same-operation controls (anonymous and third-tenant peer). Inside a DB write bracket
 * that superseded an earlier one, the key carries the bracket's generation: the superseded bracket's controls sit
 * outside the new pre-window, so the sandwich must send this bracket's own instead of adopting those. Without a bound
 * lab DB port no bracket exists, and the round's DB ledger is never read.
 */
export function controlDemandKeyOf(
  core: ProveHostCore,
  state: RoundState,
  operationKey: string,
  href: string,
): string {
  const bound = core.dbSnapshots.kind === 'bound'
  const generation = bound ? (state.dbRowSnapshots.scope?.generation ?? 0) : 0
  const base = `${operationKey}\0${href}`
  return generation === 0 ? base : `${base}\0bracket:${generation}`
}

/**
 * The destructive probe's same-object anonymous control request, ridden on the round's isolated `control` jar by the
 * host dispatch (which strips the prober's foreign anti-forgery carriers once that jar holds the anonymous pair). The
 * ONE owner of a delete round's anonymous control: the CONTROL_FIRST broker (`prove-control-first-arms.ts`) rides this
 * same arm (same code and demand key), so the round sandwich adopts it instead of sending a second destructive replay.
 * The host dispatch also follows a redirect answer to its landing before the probe (`closeCredentialFreeRedirect`).
 */
export function anonDeleteControlArm(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  decoded: Pick<DecodedHop, 'operationKey'>,
  onCounter: CounterSink,
): CausalArm {
  const victimIds = state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext)
  const blank = (t: string): string => blankSecretsExcept(t, state, victimIds) ?? t
  const headers = scriptAnonReplayHeaders(core, hop.persona, hop.resolvedHeaders)
  const body = anonReplayBodyOf(hop.resolvedWireBody, hop.resolvedBody, blank, onCounter)
  onCounter('coding_prove.anon_control.pre_probe')
  const request = { method: hop.method, url: hop.resolvedHref, headers, ...body, role: 'anon' }
  const demandKey = controlDemandKeyOf(core, state, decoded.operationKey, hop.resolvedHref)
  const arm = {
    code: 'delete_anon_control',
    placement: 'pre_probe',
    persona: ANONYMOUS_PERSONA,
  } as const
  return { ...arm, role: 'anon', request, demandKey }
}

/**
 * The replay body of an anonymous control: a structured wire body text-mapped by `blank` (multipart parts and base64
 * bytes preserved: `coding_prove.anon_control.wire_body_preserved`), else the blanked text body.
 */
export function anonReplayBodyOf(
  wire: ProveWireBody | undefined,
  text: string | undefined,
  blank: (t: string) => string,
  onCounter: CounterSink,
): ProveWireBody & { readonly body?: string } {
  if (wire !== undefined && (wire.multipartParts !== undefined || wire.bodyBase64 !== undefined)) {
    onCounter('coding_prove.anon_control.wire_body_preserved')
    return mapProveWireBodyText(wire, blank)
  }
  return text === undefined ? {} : { body: blank(text) }
}

/**
 * The tenancy kernel's `attackerBaseline` arm of a peer pair: the `victimCanary` owner (host-attributed) and the
 * probe persona share a named tenant under distinct personas. Sent only for a REST probe whose decoded template has a
 * kernel-accepted parent ({@link restParentOf}) and whose concrete parent read decodes to exactly that template; never
 * when the round already holds a tagged `attackerBaseline`.
 */
function attackerBaselineArm(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  decoded: DecodedHop,
): CausalArm[] {
  if (decoded.transport !== 'rest') return []
  if (state.exchanges.some(e => e.roleTag === 'attackerBaseline')) return []
  const tenant = personaInfoOf(core, hop.persona).tenant
  const peerPair = state.canaries.some(
    c =>
      c.kind === 'victimCanary' &&
      c.ownerPersona !== undefined &&
      c.ownerPersona !== hop.persona &&
      tenant !== null &&
      c.ownerTenant === tenant,
  )
  if (!peerPair) return []
  const parent = restParentOf(decoded.key.pathTemplate)
  if (parent === null) return []
  const concrete = hop.resolvedUrl.pathname.replace(/\/[^/]+\/?$/, '')
  const parentDecoded = decodeProtocolRequest({
    origin: hop.resolvedUrl.origin,
    method: 'GET',
    path: concrete,
    query: {},
    headers: {},
    body: undefined,
  })
  if (parentDecoded.key.pathTemplate !== parent) return []
  const request = {
    method: 'GET',
    url: `${hop.resolvedUrl.origin}${concrete}`,
    role: 'attackerBaseline',
  }
  const demandKey = `${parentDecoded.operationKey}\0${hop.persona}`
  const arm = { code: 'attacker_baseline', placement: 'pre_probe', persona: hop.persona } as const
  return [{ ...arm, role: 'attackerBaseline', request, demandKey } as const]
}
