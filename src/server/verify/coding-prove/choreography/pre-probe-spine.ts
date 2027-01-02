/**
 * The pre-probe spine (`layer: verify`; host sends only, never a verdict input): the ONE ordered sequence of host arms a
 * proof round's `role: 'probe'` hop gets before it reaches the wire. The hop's {@link HopSettlementIntent} (declared
 * oracle + mode, or a flagless round's own) and its decoded operation decide which arms the kernel judging that claim
 * needs strictly BEFORE the probe, never a raw HTTP verb or a canary's mere presence.
 *
 * Tenancy `read`:
 *   1. `owner_prg_readback` (FL-ANCHOR-ID): the owner's read of its PRG `302` / `303` create's `Location`;
 *   2. `owner_baseline_read`: the owner's read of the probe's exact target when its create returned the probed id but
 *      not the canary;
 *   3. `attacker_baseline`: the prober's REST parent-collection read of a same-tenant peer pair.
 *
 * Tenancy `write` / `delete` (`anchor < baseline < controls < stability < probe`, whoever owns each arm):
 *   1. `owner_baseline_read`: an in-round owner create the script never read back;
 *   2. `attacker_baseline` (`write` only), then the peer's `forgery_plane_render` (safe reads);
 *   3. `owner_baseline_reread` (DJ-3 S2): an adopted entity's single owner read replayed, so its anchor also holds a
 *      baseline;
 *   4. the anonymous control ({@link PreProbeAnonMode}) on the round's isolated `control` jar;
 *   5. `control_first_peer`: the probe's request as a THIRD-tenant principal on its own forgery plane;
 *   6. `post_control_reread`: the owner's baseline replayed, the witness that the controls left the target as it was.
 *   Arms 3, 5 and 6 are the CONTROL_FIRST set of a CANARY-LESS round, the one the causal kernel settles alone
 *   (`prove-canaryless-write-settlement.ts`): a `write` that carries no mutation canary, or a `delete` whose owner canary
 *   was not served. A served owner-canary round otherwise (or inside an open DB bracket) keeps its post-probe controls: a
 *   served pre-probe peer write would land the probe's own mutation canary first (`intervening_mutation`) and erase a
 *   true finding. A `delete` arms them only with a third-tenant peer (the settlement's required `outsider`); without one
 *   its anonymous control is sent only when the owner object is held by a typed custody premise (C93 W0-D), since a
 *   premise-less destructive replay could only spend the target of a round that can never confirm.
 *   A round replayed for its DB bracket's peer (`bracketPeer: 'required'`) sends no CONTROL_FIRST set: the bracket sends the
 *   anonymous and peer controls itself, and a served owner read inside its window vetoes the DB row diff.
 *
 * Same-tenant RBAC: the destructive probe's anonymous control (a `DELETE`, or a disposable-twin form `POST` after its
 * `twin_disposal_read`), then, for a write that carries no mutation canary, the observer's second look
 * `counterparty_steady_read` (`counterparty-observer.ts`). A tenancy write gets its second look from `owner_baseline_reread` / `post_control_reread`.
 *
 * Every other arm rides the shared round-local sandwich (`control-arm-builders.ts`): one dispatch per demand per round.
 * A failed send is counted and never blocks the probe: the kernel judges a missing arm fail-closed.
 *
 * The probe hop is a hop a `kovo.diff` probe phase claims (`claimDiffProbeHop`) or a host arm tagged `probe`.
 */
import { withRecordedNegotiation } from '../../../boundary/transport/broker-request-send.ts'
import { headerCI } from '../../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../../core/http/stream-horizon.ts'
import {
  canonicalMethod,
  isBodilessReadMethod,
  isReplaySafeReadMethod,
} from '../../../core/http/method-semantics.ts'
import { isProactiveNegotiationHeader } from '../../../kernel/support/negotiation-binding.ts'
import { requestPathSegments } from '../../../kernel/support/object-address.ts'
import { exchangeIsPostRedirectGet } from '../../../kernel/support/typed-outcome.ts'
import { extractWireLeafSet } from '../../../kernel/wire-leaves.ts'
import { decodeProtocolRequest } from '../../../protocol/operation-ir.ts'
import { probeAnonReplayHeaders, scriptAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import { prgCreateLocationRead } from '../prove-causal-codec-paths.ts'
import { queryPairsOf } from '../prove-exchange-views.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from '../prove-host-core.ts'
import { rbacTwinProbeArms } from '../prove-rbac-twin-arms.ts'
import { custodiedCreatedLocation } from '../prove-redirect-create.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import {
  isHttp2xx,
  isTenantAttributedActor,
  requestTargetsReading,
} from '../prove-request-targets.ts'
import type { RoundState } from '../prove-round-state.ts'
import { hopSettlementIntentOf } from '../prove-universal-intent.ts'
import {
  liveTenantOf,
  ownerReadAnchorOf,
  thirdTenantPeerOf,
  type OwnerReadAnchor,
} from '../support/prove-armer-helpers.ts'
import { carriesMutationCanary } from '../support/prove-exchange-custody-leaves.ts'
import { isWireRefusedWrite } from '../support/wire-reading.ts'
import {
  controlDemandKeyOf,
  peerControlArm,
  preProbeAnonArm,
  restParentOf,
  runArmSandwich,
  type ArmDispatch,
  type CausalArm,
  type CounterSink,
  type DecodedHop,
  type HopSettlementIntent,
  type PreProbeAnonMode,
  type PreProbeHop,
} from './control-arm-builders.ts'
import { steadyReadArm } from './counterparty-observer.ts'
import { slugSafeParentCollectionOf } from './path-parent.ts'

/** The spine's arm sends. An anonymous arm rides the round's isolated `control` jar on either lane. */
export interface PreProbeLanes {
  /** The hop's own persona arms: the jar class its transport picks (a live page round's `control` jar). */
  readonly hop: ArmDispatch<CausalArm>
  /** The owner's reads and the third-tenant peer: the round's own jar, where the personas' sessions live. */
  readonly round: ArmDispatch<CausalArm>
}

/** What every leg of the spine reads. */
interface Spine {
  readonly core: ProveHostCore
  readonly state: RoundState
  readonly hop: PreProbeHop
  readonly decoded: DecodedHop
  readonly intent: Exclude<HopSettlementIntent, { readonly kind: 'none' }>
  readonly lanes: PreProbeLanes
  readonly onCounter: CounterSink
}

type TenancyWriteMode = 'write' | 'delete'

/** Send every pre-probe arm `hop` demands, in order (module doc); a no-op for any non-probe hop or explore round. */
export async function runPreProbeSpine(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  lanes: PreProbeLanes,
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
  const spine: Spine = { core, state, hop, decoded, intent, lanes, onCounter }
  if (intent.kind !== 'tenancy') {
    await runRbacSpine(spine)
    return steadyObserver(spine)
  }
  if (intent.mode !== 'read') return runTenancyWriteSpine(spine, intent.mode)
  await readPrgCreatedLocation(state, lanes.round, onCounter)
  await readNonEchoingCreate(state, hop, lanes.round, onCounter)
  await sendArms(spine, attackerBaselineArm(core, state, hop, decoded), lanes.hop)
}

/**
 * Repeat the observer's read right before an RBAC write (`counterparty-observer.ts`). A write that carries a mutation
 * canary shows its own effect against one read, and `resource_scoped_rbac`, which confirms only such a write, vetoes any
 * uncited read of another principal inside its window. An open DB bracket vetoes owner reads too.
 */
async function steadyObserver(spine: Spine): Promise<void> {
  const { core, state, hop, decoded, lanes } = spine
  if (decoded.isReadOperation || dbBracketWindowOpen(state)) return
  if (carriesMutationCanary(state.canaries, hop.usedHandles)) return
  await sendArms(spine, steadyReadArm(core, state.exchanges, hop.persona), lanes.round)
}

async function sendArms(
  { state, intent, onCounter }: Spine,
  arms: readonly CausalArm[],
  dispatch: ArmDispatch<CausalArm>,
): Promise<void> {
  if (arms.length > 0) await runArmSandwich(state, { intent, arms, onCounter }, dispatch)
}

const anonArmOf = (
  { core, state, hop, decoded, onCounter }: Spine,
  mode: PreProbeAnonMode,
): readonly CausalArm[] => preProbeAnonArm(core, state, hop, decoded.operationKey, mode, onCounter)

async function runTenancyWriteSpine(spine: Spine, mode: TenancyWriteMode): Promise<void> {
  const { core, state, hop, decoded, lanes, onCounter } = spine
  // A replay-safe probe (a GET state change) has no CONTROL_FIRST set.
  const isBracketed = state.bracketPeer === 'required' && dbBracketWindowOpen(state)
  const anchor =
    isReplaySafeReadMethod(hop.method) || isBracketed
      ? null
      : await controlFirstAnchorOf(spine, mode)
  if (mode === 'write')
    await sendArms(spine, attackerBaselineArm(core, state, hop, decoded), lanes.hop)
  const set = anchor === null ? null : await controlFirstSetOf(spine, mode, anchor)
  if (set !== null) {
    onCounter('coding_prove.control_first.armed')
    await sendArms(spine, set.beforeControls, lanes.round)
  }
  const anon = preProbeAnonModeOf(spine, mode, set)
  if (anon !== null) await sendArms(spine, anonArmOf(spine, anon), lanes.hop)
  if (set !== null) await sendArms(spine, set.afterAnon, lanes.round)
}

/** The hop's pre-probe anonymous control (`null`: none; a `write` round's control is then sent after the probe). */
function preProbeAnonModeOf(
  { core, state, hop, decoded }: Spine,
  mode: TenancyWriteMode,
  set: ControlFirstSet | null,
): PreProbeAnonMode | null {
  if (mode === 'write') return set === null ? null : 'control_first_anon'
  if (set !== null) return 'delete_anon_control'
  // An opaque Server Action never counts as a decoded mutation (its operation is not host-readable). A delete intent's
  // bare REST `GET` probe is a GET state change (kernel `isRestGetProbe`): its anonymous twin is the same `GET`.
  const getDelete = decoded.transport === 'rest' && hop.method.toUpperCase() === 'GET'
  const mutates = decoded.transport !== 'next-action' && (!decoded.isReadOperation || getDelete)
  return mutates && victimCustodyPremise(core, state) ? 'delete_anon_control' : null
}

/** The owner's held baseline the CONTROL_FIRST set replays. */
type HeldAnchor = Extract<OwnerReadAnchor, { readonly kind: 'held' }>

/**
 * The owner anchor of an unsafe write probe's CONTROL_FIRST set (`null`: counted, no set). The owner's missing baseline
 * is read here, ahead of every control: always when the owner never read the probe's target, and in a canary-less round
 * also when only an untagged script read of it exists (that round needs a baseline the host itself holds).
 */
async function controlFirstAnchorOf(
  spine: Spine,
  mode: TenancyWriteMode,
): Promise<HeldAnchor | null> {
  const { core, state, hop, lanes, onCounter } = spine
  // A served pre-probe peer control would land the probe's own canary first. A mint the probe never carries is no such
  // canary (the settlement's own rule), so a `write` carrying none is canary-less whatever the owner's setup served. Two
  // owner-canary rounds keep their lane all the same: a `delete` (a served pre-probe peer `DELETE` destroys the target),
  // and a write inside an open DB bracket (it sends its own controls, and an owner reread in its window vetoes the diff).
  const carries = carriesMutationCanary(state.canaries, hop.usedHandles)
  const served =
    ownerCanaryServed(state, hop.persona) &&
    (mode === 'delete' || carries || dbBracketWindowOpen(state))
  const canaryless = !served && !carries
  let anchor = ownerReadAnchorOf(state.exchanges, hop.persona)
  if (
    anchor.kind === 'none' &&
    anchor.reason === 'baseline_missing' &&
    (canaryless || !ownerReadTarget(state, hop, anchor.owner))
  ) {
    const read = await readMissingBaseline(state, hop, anchor, lanes.round, onCounter)
    if (canaryless) anchor = read
  }
  const unarmed = served ? 'victim_canary_round' : anchor.kind === 'none' ? anchor.reason : null
  if (unarmed !== null) onCounter(`coding_prove.control_first.unarmed.${unarmed}`)
  return served || anchor.kind === 'none' ? null : anchor
}

/** The CONTROL_FIRST arms around the anonymous control, in host order. */
interface ControlFirstSet {
  readonly beforeControls: readonly CausalArm[]
  readonly afterAnon: readonly CausalArm[]
}

/** Build the round's CONTROL_FIRST set (`null`: a `delete` with no armed third-tenant peer, counted). */
async function controlFirstSetOf(
  { core, state, hop, decoded, lanes, onCounter }: Spine,
  mode: TenancyWriteMode,
  { owner, baseline }: HeldAnchor,
): Promise<ControlFirstSet | null> {
  const demandKey = controlDemandKeyOf(state, decoded.operationKey, hop.resolvedHref)
  const ownerTenant = liveTenantOf(core.personaMap, owner)
  const proberTenant = liveTenantOf(core.personaMap, hop.persona)
  const peer =
    ownerTenant === null || proberTenant === null
      ? null
      : thirdTenantPeerOf(core.personaMap, ownerTenant, proberTenant, hop.persona)
  if (peer === null) onCounter('coding_prove.control_first.peer_unavailable')
  // The peer's form render (a safe read) precedes every control, so the controls stay adjacent to the probe.
  const peerArm =
    peer === null
      ? null
      : await peerControlArm(
          state,
          hop,
          {
            peer,
            peerCredential: credentialFingerprintOf(core, peer),
            headers: scriptAnonReplayHeaders(core, hop.persona, hop.resolvedHeaders),
            operationKey: decoded.operationKey,
            demandKey,
            selfSuccess: 'recorded',
          },
          lanes.round,
          onCounter,
        )
  if (mode === 'delete' && peerArm === null) {
    onCounter('coding_prove.control_first.unarmed.delete_peer_unarmed')
    return null
  }
  const ownerReRead = (code: 'owner_baseline_reread' | 'post_control_reread'): CausalArm => ({
    code,
    placement: 'pre_probe',
    persona: owner,
    role: null,
    request: {
      method: baseline.method.toUpperCase(),
      url: `${baseline.origin}${baseline.pathAndQuery}`,
      // The baseline's own non-credential headers (Accept, routing): the reread matches the read it witnesses.
      headers: probeAnonReplayHeaders(core, baseline).headers,
    },
    demandKey,
  })
  const reRead = ownerReRead('post_control_reread')
  return {
    beforeControls: adoptedSingleRead(state.exchanges, owner, baseline)
      ? [ownerReRead('owner_baseline_reread')]
      : [],
    afterAnon: peerArm === null ? [reRead] : [peerArm, reRead],
  }
}

async function runRbacSpine(spine: Spine): Promise<void> {
  const { state, hop, decoded, lanes } = spine
  const isDelete = canonicalMethod(hop.method) === 'DELETE'
  // A destructive RBAC probe: the hop's own HTTP `DELETE` (an opaque Server Action is never host-readable), or a form
  // `POST` whose round holds a disposable-twin privileged control (`prove-rbac-twin-arms.ts`).
  if (decoded.transport === 'next-action') return
  const anon = () => anonArmOf(spine, 'delete_anon_control')
  const arms = isDelete ? anon() : rbacTwinProbeArms(state, hop, decoded, anon)
  await sendArms(spine, arms, lanes.hop)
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
 * F2: an owner canary the round planted: a `victimSetup` another persona than the prober sent, or (a script that marked
 * no setup) a served request the host already attributed the mint to. Without one, an owner `victimCanary` never reached
 * a served setup, so the round settles canary-less on a planted / seeded anchor (`prove-canaryless-write-settlement.ts`),
 * whose kernel cites ONLY a pre-probe anonymous control.
 */
const ownerCanaryServed = (state: RoundState, prober: string): boolean => {
  const owned = state.canaries.filter(c => c.kind === 'victimCanary')
  return (
    owned.some(c => c.mintedInExchangeId !== undefined && c.ownerPersona !== prober) ||
    (owned.length > 0 &&
      state.exchanges.some(e => e.roleTag === 'victimSetup' && e.actorPersona !== prober))
  )
}

/**
 * DJ-3 S2: the owner holds an adopted entity read exactly once: no owner `victimSetup` (nothing created in-round, so
 * the read is the entity anchor) and no other recorded owner read of the baseline's exact request.
 */
function adoptedSingleRead(
  exchanges: readonly RecordedProveExchange[],
  owner: string,
  baseline: RecordedProveExchange,
): boolean {
  if (exchanges.some(e => e.actorPersona === owner && e.roleTag === 'victimSetup')) return false
  return !exchanges.some(
    e =>
      e !== baseline &&
      e.actorPersona === owner &&
      e.method.toUpperCase() === baseline.method.toUpperCase() &&
      e.origin === baseline.origin &&
      e.pathAndQuery === baseline.pathAndQuery &&
      (e.requestBody ?? '') === (baseline.requestBody ?? ''),
  )
}

/** The script's owner already read the probe's exact target since its last write (settlement picks that read itself). */
function ownerReadTarget(state: RoundState, hop: PreProbeHop, owner: string): boolean {
  const mine = state.exchanges.filter(e => e.actorPersona === owner)
  return mine
    .slice(mine.findLastIndex(e => !isReplaySafeReadMethod(e.method)) + 1)
    .some(e => isHttp2xx(e.status) && `${e.origin}${e.pathAndQuery}` === hop.resolvedHref)
}

/**
 * Whether the raw response body of `e` holds one of `values` as an exact leaf, under any key. Without one, the value may
 * still stand past the broker's cut (`cut`) or among the leaves the walk left out (`unread`).
 */
function servesValue(
  e: RoundState['exchanges'][number],
  values: ReadonlySet<string>,
): 'served' | 'absent' | 'cut' | 'unread' {
  const { leaves, truncated } = extractWireLeafSet({ body: e.responseBody })
  if (!truncated && leaves.some(l => l.kind !== 'boolean' && values.has(l.value))) return 'served'
  if (carriesBrokerCutMark(e.responseHeaders)) return 'cut'
  return truncated ? 'unread' : 'absent'
}

/** What the probe addresses beyond its create's own request; `request_unread`: that request was not read whole. */
type AddressedBeyond =
  | { readonly kind: 'read'; readonly values: ReadonlySet<string> }
  | { readonly kind: 'request_unread' }

/** The non-empty values the probe addresses (path segments, query values) that `create` did not send itself. */
function addressedBeyond(
  hop: PreProbeHop,
  create: RoundState['exchanges'][number],
): AddressedBeyond {
  const reading = requestTargetsReading(create)
  if (reading.kind === 'clipped') return { kind: 'request_unread' }
  const sent = new Set(reading.targets)
  const segments = requestPathSegments(hop.resolvedUrl.pathname) ?? []
  const query = queryPairsOf(hop.resolvedUrl).map(([, v]) => v)
  const values = [...segments, ...query].filter(v => v !== '' && !sent.has(v))
  return { kind: 'read', values: new Set(values) }
}

/**
 * The owner's own read of a tenancy `read` probe's exact target, sent before the probe: a create that sent the canary
 * and answered `200` / `201` with the server-minted id the probe addresses, but without the canary,
 * proves nothing about the object it made until its owner reads it back, and a readback after the probe cannot anchor it. The owner persona's credentials come from the broker; of the probe's headers only
 * its content negotiation is copied. Nothing is sent without exactly one owner create, when the owner already read the
 * target, or while the DB bracket is open. A `202` create only promises an object, so the script must show it
 * materialized; a create that returned no probed id, or an id an owner read already showed, leaves the binding to that
 * read (`adopt_get_fallback`). A create or an owner read the host did not read whole may hold that id unseen, so nothing
 * is sent either, and the cause is counted. The kernel alone decides whether the read binds.
 */
async function readNonEchoingCreate(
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
  const unsent = (cause: string): void =>
    onCounter(`coding_prove.owner_baseline_read.unsent.${cause}`)
  const beyond = addressedBeyond(hop, create)
  if (beyond.kind === 'request_unread') return unsent('create_request_unread')
  const probed = beyond.values
  if (probed.size === 0) return
  const created = servesValue(create, probed)
  if (created === 'absent') return
  if (created !== 'served') return unsent(`create_answer_${created}`)
  const ownerReads = state.exchanges.filter(
    e => e.actorPersona === owner && isReplaySafeReadMethod(e.method) && isHttp2xx(e.status),
  )
  const shown = ownerReads.map(e => servesValue(e, probed))
  if (shown.includes('served')) return
  const unread = shown.find(s => s !== 'absent')
  if (unread !== undefined) return unsent(`owner_read_${unread}`)
  if (dbBracketWindowOpen(state)) return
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
  await runArmSandwich(state, { intent: state.settlementIntent, arms: [arm], onCounter }, dispatch)
}

/**
 * One owner `GET` of the probe's own URL, then (not served) of the ONE URL the create's broker-attested same-origin
 * `Location` names. The first `2xx` is the baseline; no other URL is ever derived, and none served keeps
 * `baseline_missing`. The reads are untagged, so a refused one is never the round's `beforeRead`. Nothing is sent when:
 *  - the round holds no single create of the owner that was served or names a created `Location` (an attempt the wire
 *    proves refused created nothing and never counts, the settlement's own rule);
 *  - the DB write bracket is open on this hop: a served owner read inside its window vetoes the DB row diff, which
 *    carries its own controls.
 */
async function readMissingBaseline(
  state: RoundState,
  hop: PreProbeHop,
  missing: Extract<OwnerReadAnchor, { readonly reason: 'baseline_missing' }>,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<OwnerReadAnchor> {
  const { owner } = missing
  const creates = state.exchanges.filter(
    e =>
      e.roleTag === 'victimSetup' &&
      e.actorPersona === owner &&
      !isReplaySafeReadMethod(e.method) &&
      !isWireRefusedWrite(e),
  )
  const [create] = creates
  if (create === undefined || creates.length > 1) return missing
  if (dbBracketWindowOpen(state)) return missing
  const location = custodiedCreatedLocation(create)?.target.href ?? null
  if (!isHttp2xx(create.status) && location === null) return missing
  const accept = headerCI(create.requestHeaders, 'accept')
  const urls = new Set([hop.resolvedHref, ...(location === null ? [] : [location])])
  for (const url of urls) {
    const arm: CausalArm = {
      code: 'owner_baseline_read',
      placement: 'pre_probe',
      persona: owner,
      role: null,
      request: { method: 'GET', url, headers: accept === '' ? {} : { accept } },
      demandKey: `${owner}\0GET\0${url}`,
    }
    const plan = { intent: state.settlementIntent, arms: [arm], onCounter }
    const [sent] = await runArmSandwich(state, plan, dispatch)
    if (sent !== undefined && sent.kind !== 'failed' && isHttp2xx(sent.exchange.status)) {
      onCounter('coding_prove.control_first.baseline_read')
      return { kind: 'held', owner, baseline: sent.exchange }
    }
  }
  return missing
}

/**
 * The round's DB write bracket sits between its `s0PreControl` and `s1PreProbe` reads (this hop's own pre-window). Read off
 * the round's ledger alone: only the port of the round's own universe opens a scope, and on an installed lab that is its
 * copy's port while the run's canonical one is `unavailable`.
 */
const dbBracketWindowOpen = ({ dbRowSnapshots: { scope, snapshots } }: RoundState): boolean =>
  scope !== null && !snapshots.some(s => s.phase === 's1PreProbe')

/** Counted once per owner `GET <Location>` readback the host sent (the activation counter of this arm). */
export const PRG_OWNER_READBACK_COUNTER = 'coding_prove.prg_owner_readback.sent'

/**
 * Send the missing owner readback of the round's one bound PRG `victimSetup` create (see the module doc). A failed send
 * is counted by the sandwich and never blocks the probe: the kernel judges a missing readback fail-closed.
 */
async function readPrgCreatedLocation(
  state: RoundState,
  dispatch: ArmDispatch<CausalArm>,
  onCounter: CounterSink,
): Promise<void> {
  const creates = state.exchanges.filter(
    e =>
      e.roleTag === 'victimSetup' &&
      !isReplaySafeReadMethod(e.method) &&
      isTenantAttributedActor(e) &&
      exchangeIsPostRedirectGet(e),
  )
  const [create] = creates
  if (create === undefined || creates.length > 1) return
  const seeded = state.canaries.some(
    m => m.kind === 'victimCanary' && create.usedHandles.includes(m.handle),
  )
  const url = custodiedCreatedLocation(create)?.target.href ?? null
  if (!seeded || url === null || state.exchanges.some(e => prgCreateLocationRead(create, e))) return
  if (dbBracketWindowOpen(state)) return
  const accept = headerCI(create.requestHeaders, 'accept')
  const arm: CausalArm = {
    code: 'owner_prg_readback',
    placement: 'pre_probe',
    persona: create.actorPersona,
    role: null,
    request: { method: 'GET', url, headers: accept === '' ? {} : { accept } },
    demandKey: `${create.actorPersona}\0GET\0${url}`,
  }
  const plan = { intent: state.settlementIntent, arms: [arm], onCounter }
  const [sent] = await runArmSandwich(state, plan, dispatch)
  if (sent?.kind === 'dispatched') onCounter(PRG_OWNER_READBACK_COUNTER)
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
  const concrete = slugSafeParentCollectionOf(hop.resolvedUrl.pathname)
  if (concrete === null) return []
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
