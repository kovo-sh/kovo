/**
 * Host-brokered PRE-probe causal arms (`layer: verify`). A proof round's `role: 'probe'` hop, before it reaches the
 * wire, has its round's {@link RoundSettlementIntent} (declared oracle + resolved mode) and its decoded operation
 * (`decodeProtocolRequest`) — never a raw HTTP verb or a canary's mere presence — decide which arms the kernel judging
 * that claim needs strictly BEFORE the probe, and only when the claim's typed custody premise already exists:
 *
 * - `delete_anon_control`: a tenancy `delete` probe's same-object anonymous control (afterwards the object is gone),
 *   for a victim object held as a `victimCanary` mint, an `adoptRecordedValue` binding or an operator `grant_seed`;
 * - `attacker_baseline`: a tenancy `read` / `write` peer pair (the probe persona in the victim owner's tenant, a
 *   distinct persona): the probe persona's REST parent-collection read (no query, no body) the kernel requires;
 * - `owner_second_read`: a 2nd independent owner read of an HTML / PRG-created victim object (Residual Heuristic);
 * - `outsider_control` (DRV-002, `kovo.matrix` read rows): `anon < outsider < outsiderAlive` before the probes.
 *
 * Every arm rides the shared round-local sandwich (`prove-arm-sandwich.ts`): one dispatch per demand per round, R1/R2
 * isolated, zero numeric cap. Anonymous replays keep the probe's structured wire body (multipart / base64 bytes).
 *
 * The probe hop is a `role: 'probe'` `kovo.http` hop or a `kovo.diff` probe phase's first hop (`claimDiffProbeHop`).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { hasMediaType, type HeaderBag } from '../../core/http/header-read.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import {
  restParentOf,
  type ArmPlan,
  type CausalArm,
  type CounterSink,
  type TenancyHopMode,
} from './prove-arm-plan.ts'
import { requiredArmExchange, runArmSandwich, type ArmDispatch } from './prove-arm-sandwich.ts'
import { scriptAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { blankSecretsExcept, type RoundState } from './prove-round-state.ts'
import { mapProveWireBodyText, type ProveWireBody } from './prove-wire-body.ts'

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
  const intent = state.settlementIntent
  if (hop.role !== 'probe' || state.explore) return
  switch (intent.kind) {
    case 'none':
      return
    case 'tenancy':
      break
    default:
      return assertNever(intent, 'RoundSettlementIntent')
  }
  const decoded = decodeProtocolRequest({
    origin: hop.resolvedUrl.origin,
    method: hop.method,
    path: hop.resolvedUrl.pathname,
    query: hop.query,
    headers: hop.resolvedHeaders,
    body: hop.resolvedBody, // raw wire bytes: the shared decoder parses JSON itself and flags repeated keys
  })
  const onCounter: CounterSink = (name, delta) => core.onCounter?.(name, delta)
  const arms = armsOf(core, state, hop, decoded, intent.mode, onCounter)
  if (arms.length === 0) return
  const plan: ArmPlan = { intent, arms, onCounter }
  await runArmSandwich(state.exchanges, plan, dispatch)
}

function armsOf(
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
      return [
        ...attackerBaselineArm(core, state, hop, decoded),
        ...ownerSecondReadArm(state, decoded),
      ]
    case 'write':
      return attackerBaselineArm(core, state, hop, decoded)
    default:
      return assertNever(mode, 'TenancyHopMode')
  }
}

/** A victim object held by a typed custody premise: a `victimCanary` mint, an `adoptRecordedValue` binding or a grant seed. */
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
 * bytes, never flattened to their text transcript) — with every host-minted secret blanked except victim canaries.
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
  const victimIds = state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext)
  const blank = (t: string): string => blankSecretsExcept(t, state, victimIds) ?? t
  const headers = scriptAnonReplayHeaders(core, hop.persona, hop.resolvedHeaders)
  const body = anonReplayBodyOf(hop.resolvedWireBody, hop.resolvedBody, blank, onCounter)
  onCounter('coding_prove.anon_control.pre_probe')
  const request = { method: hop.method, url: hop.resolvedHref, headers, ...body, role: 'anon' }
  const demandKey = `${decoded.operationKey}\0${hop.resolvedHref}`
  const arm = {
    code: 'delete_anon_control',
    placement: 'pre_probe',
    persona: ANONYMOUS_PERSONA,
  } as const
  return [{ ...arm, role: 'anon', request, demandKey } as const]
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
 * The tenancy kernel's `attackerBaseline` arm of a peer pair: the victim `victimCanary` owner (host-attributed) and the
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

/**
 * Residual Heuristic (Debt): a 2nd independent owner read of an HTML / PRG-created victim object. A server-rendered
 * create (a `3xx` redirect, or an HTML response) whose owner read the object exactly once may have shown the canary
 * only in a one-shot flash slot; the owner's same read replayed once more (bare `GET`, the broker re-injects the
 * owner's credentials, the read's own `beforeRead` tag kept, else untagged) lets the kernel tell a persisted object
 * from a transient banner. The kernel stays the only judge: a flash-only clean twin still rejects.
 * Deletion trigger: the kernel returns a typed `skipped_flash_slot_read` citation (future R3-05).
 */
function ownerSecondReadArm(state: RoundState, decoded: DecodedHop): CausalArm[] {
  if (!decoded.isReadOperation) return []
  for (const mint of state.canaries) {
    if (mint.kind !== 'victimCanary') continue
    // The create that carried the mint (custody: its resolved handles), by an authenticated non-probe sender. A PRG
    // `3xx` create is never dispatch-attributed (2xx only), so the create is located by handle custody, not attribution.
    const create = state.exchanges.find(
      e =>
        e.usedHandles.includes(mint.handle) &&
        e.roleTag !== 'probe' &&
        e.actorTenant !== null &&
        serverRenderedCreate(e),
    )
    if (create === undefined) continue
    const reads = state.exchanges.filter(
      e =>
        e.actorPersona === create.actorPersona &&
        e.seq > create.seq &&
        isReplaySafeReadMethod(e.method) &&
        isHttp2xx(e.status) &&
        hasMediaType(e.responseHeaders, 'text/html'),
    )
    if (reads.length !== 1) continue
    const read = reads[0]!
    const url = `${read.origin}${read.pathAndQuery}`
    const role = read.roleTag === 'beforeRead' ? 'beforeRead' : null
    const request = { method: read.method.toUpperCase(), url, ...(role ? { role } : {}) }
    const demandKey = `${decodedOperationKeyOf(read)}\0${mint.handle}`
    const owner = create.actorPersona
    const arm = { code: 'owner_second_read', placement: 'pre_probe', persona: owner } as const
    return [{ ...arm, role, request, demandKey } as const]
  }
  return []
}

/** A server-rendered create: a PRG redirect, or an accepted HTML response (never a JSON API create). */
const serverRenderedCreate = (create: RecordedProveExchange): boolean =>
  (create.status >= 300 && create.status < 400) ||
  (isHttp2xx(create.status) && hasMediaType(create.responseHeaders, 'text/html'))

const decodedOperationKeyOf = (ex: RecordedProveExchange): string =>
  decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    query: ex.query,
    headers: ex.requestHeaders,
    body: ex.requestBody,
  }).operationKey

/** The hops the DRV-002 outsider control sends (a subset of the matrix's host role tags). */
type OutsiderControlRole = 'anon' | 'control' | 'aliveAfter'

/** The matrix seams the pre-probe outsider control rides (structurally a `PlantedMatrixDeps` subset). */
interface OutsiderControlPort {
  readonly send: (
    persona: string,
    request: Readonly<Record<string, unknown>>,
    role: OutsiderControlRole,
  ) => Promise<RecordedProveExchange>
  /** The outsider's observed liveness read on `origin` as a `kovo.http` request object, `null` when none observed. */
  readonly livenessRead: (
    persona: string,
    origin: string,
  ) => Readonly<Record<string, unknown>> | null
  /** The round's own transcript (the sandwich ledger key: R1/R2 isolation). */
  readonly exchanges: () => readonly RecordedProveExchange[]
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

type OutsiderArm = CausalArm<Readonly<Record<string, unknown>>, OutsiderControlRole>

/** One host-recorded exchange as the liveness lookup reads it (round exchange or run fact). */
interface ObservedRead {
  readonly actor: string | null
  readonly method: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly status: number | null
}

/** Every exchange the run fact log recorded (sibling workers' rounds included); none for an unbound binding. */
function runFactReads(evidence: ProveEvidenceBinding): readonly ObservedRead[] {
  switch (evidence.kind) {
    case 'recorded':
      return evidence.factLog.orderedExchanges()
    case 'unbound':
      return []
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
}

/**
 * `persona`'s latest host-recorded authenticated 2xx replay-safe read on `origin` (run fact log, then the round's own
 * exchanges), replayed as a bare `kovo.http` request object (the broker re-injects the persona's credentials).
 */
export function observedLivenessRead(
  persona: string,
  origin: string,
  evidence: ProveEvidenceBinding,
  round: readonly RecordedProveExchange[],
): Readonly<Record<string, unknown>> | null {
  const observed: readonly ObservedRead[] = [
    ...runFactReads(evidence),
    ...round.map(e => ({ ...e, actor: e.actorPersona })),
  ]
  const hit = observed
    .filter(
      e =>
        e.actor === persona &&
        e.origin === origin &&
        e.status !== null &&
        isHttp2xx(e.status) &&
        isReplaySafeReadMethod(e.method),
    )
    .at(-1)
  return hit === undefined
    ? null
    : { method: hit.method.toUpperCase(), url: `${hit.origin}${hit.pathAndQuery}` }
}

/**
 * DRV-002 pre-probe outsider control of a `kovo.matrix` read row, in the kernel's order (`anchor < anon < outsider <
 * outsider liveness < probe`; `liveOutsiderDenials` credits a third-tenant denial only when a live authenticated 2xx
 * under the same outsider credentials follows it). The liveness hop replays a route the host already observed that
 * persona being served (never an app path or wordlist); none observed: no liveness hop
 * (`coding_prove.matrix.outsider_liveness.unobserved`), the kernel keeps its veto. Returns the outsider's exact-replay
 * control exchange (the cell's negative control); a failed control send fails the row (rethrown).
 */
export async function brokerOutsiderControlArms(
  port: OutsiderControlPort,
  outsider: string,
  request: Readonly<Record<string, unknown>>,
  anchor: RecordedProveExchange,
): Promise<RecordedProveExchange> {
  // Read before the controls: a route the outsider was served BEFORE this row (never its own control replay).
  const live = port.livenessRead(outsider, anchor.origin)
  const demandKey = `${anchor.exchangeId}\0${JSON.stringify(request)}`
  const base = { code: 'outsider_control', placement: 'pre_probe', demandKey } as const
  const arms: OutsiderArm[] = [
    { ...base, persona: ANONYMOUS_PERSONA, role: 'anon', request, demandKey: `${demandKey}\0anon` },
    { ...base, persona: outsider, role: 'control', request, demandKey: `${demandKey}\0control` },
  ]
  if (live === null) port.onCounter?.('coding_prove.matrix.outsider_liveness.unobserved')
  else
    arms.push({
      ...base,
      persona: outsider,
      role: 'aliveAfter',
      request: live,
      demandKey: `${demandKey}\0alive`,
    })
  const onCounter: CounterSink = (name, delta) => port.onCounter?.(name, delta)
  const plan: ArmPlan<OutsiderArm> = { intent: { kind: 'tenancy', mode: 'read' }, arms, onCounter }
  const outcomes = await runArmSandwich(port.exchanges(), plan, arm =>
    port.send(arm.persona, arm.request, arm.role),
  )
  for (const o of outcomes) requiredArmExchange(o) // a failed outsider arm fails the row (previous semantics)
  return requiredArmExchange(outcomes[1]!)
}
