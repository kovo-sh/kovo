/**
 * Composite proof-chain settlement (Council c82 W1-C, `layer: verify`). After a proof round's single-hop settlement,
 * a round that declared a `kovo.chain()` with at least one carried chain value is settled a second time as a composite:
 *
 *   1. every declared edge (`kovo.hop` consumer carrying a `kovo.bindFromHop` value) is paired with its decoy-first
 *      ablation control, reconstructed from the round's host-recorded exchanges (`prove-chain-ablation.ts` records the
 *      decoy as a round exchange stamped `replayAttempt: 'ablation_control'`): a decoy pairs with its consumer only when
 *      swapping its decoy handles back for the chain handles makes its raw URL, headers and body byte-identical. An
 *      edge with no paired decoy is `not_sent` and refuses the whole chain (`chain_ablation_unsent`);
 *   2. a `CompositeProofReceipt` is assembled strictly from host-recorded facts: one `http` hop per `kovo.hop`
 *      exchange, one digest-only `value_binding` edge per chain edge (`valueDigest` = sha256 of the target-produced
 *      value; NEVER a `capabilityHandle`), the decoys as the terminal's pre-chain controls;
 *   3. the receipt goes to the untouched kernel (`evaluateTerminalOracle`, `kind: 'composite'`) over a
 *      composite-scoped copy of the run fact log that only ever ADDS taint, never an attestation: the decoys are the
 *      host's ablation controls on the round's shared jar (`arm: 'control'`, `cleanSession: false`), every accepted
 *      (2xx) non-GET round exchange is `cleanSession: false` (the kernel's self-grant / poisoned-session taint), and
 *      each edge's arms carry the host-derived `sessionCustody` (`prove-session-custody.ts`). The key-holding run log
 *      re-signs an edited entry only if it verified before the edit. The host never stamps `cleanSession: true` (no
 *      host fact sets it) and no entry gains an `injectedRequestDigests` or capability stamp;
 *   4. the kernel verdict is counted as `coding_prove.chain_receipt_settled` and surfaced on the round's hint.
 *
 * Browser pivot (Council c82 W2-B): a chain hop that planted a host-minted `browserExecNonce` (`chainBrowserPivotOf`)
 * appends one `browser` hop citing the bound navigations' `HostBrowserTrace`s (projected by `projectBrowserTrace`) and
 * an `async_pivot_binding/browser_trace` edge whose `correlationId` is the nonce's `sha256:` digest; the planting hop's
 * scoped entry is stamped with that same digest (the host substituted the nonce into its request). The kernel judges
 * the browser hop as the terminal (`xss_stored`: a bound trace must name a host-verified `browser_exec` sink, so an
 * escaped or CSP-blocked visit rejects).
 *
 * Caller class (c82 W2): the receipt's terminal class is the kernel class of the oracle the caller named (route kernel
 * vulnClass, else the exact id; a universal round: its settled / candidate underlying oracles, never `universal`,
 * `prove-chain-archetypes.ts`); only a browser pivot whose caller class has no browser terminal contract keeps the
 * pivot's own class (`xss_stored`). A kernel-confirmed composite settles the round ONLY when the kernel-verified
 * terminal class IS the caller's class: the round then confirms with a composite receipt record whose
 * `ConfirmedChainComposite` (receipt, kernel verdict and a `CompositeGradeInput` built strictly from host facts by
 * `compositeGradeOf`) only this module can attach (`confirmedChainCompositeOf`). Causal edges, chain actors (incl.
 * host-attested `auth-handshake:*` personas), the terminal data class and the archetype are derived in
 * `prove-chain-archetypes.ts`.
 *
 * Settlement invariants: a round without a declared chain returns the single-hop result itself (same reference); a
 * composite of another class (refusal, rejection or a confirmation of a mismatched class) or whose terminal consumed a
 * value the terminal actor itself produced (self-grant) never settles the caller's oracle (it only annotates a rejected
 * round's hint), and a refusal or kernel rejection never un-confirms a confirmed single-hop result; a chain hop acted
 * by a privileged or undeclared persona refuses before the kernel (a chain proves what a non-privileged actor reaches,
 * never an admin doing admin work).
 */
import { chainForkScopeRefusalOf } from './prove-fork-universe.ts'
import { sha256Hex } from '../../composite-receipt.ts'
import type { CompositeReceiptVerification } from '../../core/receipts/receipt-records.ts'
import type {
  CausalEdgeBinding,
  CompositeProofReceipt,
  HopReceipt,
} from '../../core/receipts/receipt-schemas.ts'
import {
  chainActorAdmissionOf,
  chainCallerClassesOf,
  chainCryptoEdgesOf,
  chainValueEdgeOf,
  compositeGradeOf,
  isAcceptedWrite,
  pivotHopOf,
  type ChainCallerClass,
  type DeclaredRoundChain,
} from './prove-chain-archetypes.ts'
import { chainAblationActorOf } from './prove-chain-ablation.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { ScopeEdits } from '../../host-fact-custody-seal.ts'
import { chainSessionCustodyForScope } from './prove-session-custody.ts'
import { hostSpanOf } from '../../kernel/support/host-order.ts'
import { mintExchangeId } from '../../core/ids/custody-ids.ts'
import {
  hopIdOf,
  swapHandles,
  type AblationOutcome,
  type BuildableChainEdge,
  type ChainActorAdmission,
  type ChainEdge,
  type ChainEdgeIntent,
  type ChainSettlementOutcome,
  type NotSentAblation,
  type ObservedChainEdge,
  type ResolvedBrowserPivot,
} from './prove-chain-types.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  chainPlaneBindPortsOf,
  planeProjectionOf,
  type PlaneProjection,
  type PlaneRefusalCode,
} from './prove-chain-plane-capture.ts'
import { declaredPersonaPrivilege } from './prove-persona-privilege.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { unsettledCandidatesOf } from './choreography/universal-set.ts'
import { chainBrowserPivotOf, type ChainBrowserPivot } from './prove-chain-ledger.ts'
import {
  isAttestedOutOfRootCrossPrincipalForgery,
  resolveForgedChainHops,
  validateForgedChainHops,
  type ForgedChainRefusalCode,
} from './prove-forge-session-settlement.ts'
import { resolveTerminalContract } from '../../v8-oracle-hydrate.ts'
import { assertNever } from '../../run-status.ts'
import type { CompositeGradeInput } from '../composite-grade.ts'

/** Live counter: a declared chain reached the kernel composite verifier (`.confirmed` / `.rejected.<stage>`). */
const CHAIN_RECEIPT_SETTLED_COUNTER = 'coding_prove.chain_receipt_settled'
/** Live counter prefix: a declared chain was refused before the kernel (`.<ChainReceiptRefusalCode>`). */
const CHAIN_RECEIPT_REFUSED_COUNTER = 'coding_prove.chain_receipt_refused'
/** Reason code of a round the caller's oracle settled through a kernel-confirmed composite of that class. */
const CHAIN_COMPOSITE_CONFIRMED = 'chain_composite_confirmed'
/**
 * The pivot's own terminal class when the caller's class has no browser terminal contract: a low actor's stored markup
 * executed in a distinct viewer's browser (never the caller's class, so such a composite only annotates the round).
 */
const PIVOT_TERMINAL_VULN_CLASS = 'xss_stored'

/** Host refusals of a declared chain before any kernel call. */
type ChainReceiptRefusalCode =
  | Extract<ChainSettlementOutcome, { readonly kind: 'refused' }>['code']
  | 'chain_edges_empty'
  | 'chain_fact_log_unbound'
  | 'chain_hop_unrecorded'
  | 'chain_actor_privileged'
  | Extract<ChainBrowserPivot, { readonly kind: 'refused' }>['code']
  | 'chain_async_pivot_trace_unrecorded'
  | 'chain_async_pivot_foreign_frame'
  | 'chain_async_pivot_viewer_undeclared'
  | 'chain_universal_class_unresolved'
  | 'chain_fork_scope_split'
  | ForgedChainRefusalCode
  | PlaneRefusalCode

/** Kernel-judged composite of one round: the receipt, the kernel verdict and the host grade facts of the chain. */
interface ChainReceiptSettlement {
  readonly receipt: CompositeProofReceipt
  readonly verification: CompositeReceiptVerification
  readonly grade: CompositeGradeInput
  /** P8B-1: plane delivery id -> its producing hop exchange (the self-grant check's value source). */
  readonly producerOfDelivery: ReadonlyMap<string, string>
}

/** A kernel-confirmed composite of the caller's class that settled its round (read by the seam's persistence). */
export interface ConfirmedChainComposite {
  readonly receipt: CompositeProofReceipt
  readonly verification: CompositeReceiptVerification
  /** Host-fact grade input (`gradeComposite`), never worker prose or constants. */
  readonly grade: CompositeGradeInput
}

/** Composite round receipt records this module minted -> their confirmed composite (unforgeable by construction). */
const CONFIRMED_COMPOSITE_OF_ROUND = new WeakMap<object, ConfirmedChainComposite>()

/** The confirmed composite a round receipt record carries; `null` for every record this module did not mint. */
export function confirmedChainCompositeOf(
  round: Readonly<Record<string, unknown>> | null,
): ConfirmedChainComposite | null {
  return round === null ? null : (CONFIRMED_COMPOSITE_OF_ROUND.get(round) ?? null)
}

type ChainReceiptOutcome =
  | { readonly kind: 'refused'; readonly code: ChainReceiptRefusalCode; readonly detail: string }
  | { readonly kind: 'settled'; readonly settlement: ChainReceiptSettlement }

const refused = (code: ChainReceiptRefusalCode, detail: string): ChainReceiptOutcome => ({
  kind: 'refused',
  code,
  detail,
})

const stableHeaders = (h: Readonly<Record<string, string>>): string =>
  JSON.stringify(Object.entries(h).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))

const rawTextOf = (ex: RecordedProveExchange): string =>
  `${ex.rawRequestUrl}\n${stableHeaders(ex.rawRequestHeaders)}\n${ex.rawRequestBody ?? ''}`

/** `handles` ordered by first occurrence in `text` (`null` when one never occurs). */
function occurrenceOrder(text: string, handles: readonly string[]): readonly string[] | null {
  const at = handles.map(h => [h, text.indexOf(h)] as const)
  if (at.some(([, i]) => i < 0)) return null
  return [...at].sort(([, a], [, b]) => a - b).map(([h]) => h)
}

/**
 * The decoy → chain handle swap under which `decoy` is `consumer`'s ablation control, else `null`: same persona and
 * method, recorded before the consumer, and byte-identical raw URL / headers / body once every decoy handle is swapped
 * back for the chain handle at the same occurrence rank.
 */
function decoySwapOf(
  decoy: RecordedProveExchange,
  consumer: RecordedProveExchange,
  chainHandles: readonly string[],
): ReadonlyMap<string, string> | null {
  const actors = [consumer.actorPersona, chainAblationActorOf(consumer.actorPersona, false)]
  if (decoy.seq >= consumer.seq || !actors.includes(decoy.actorPersona)) return null
  if (decoy.method !== consumer.method || decoy.usedHandles.length !== chainHandles.length)
    return null
  const decoyOrder = occurrenceOrder(rawTextOf(decoy), decoy.usedHandles)
  const chainOrder = occurrenceOrder(rawTextOf(consumer), chainHandles)
  if (decoyOrder === null || chainOrder === null) return null
  const swap = new Map(decoyOrder.map((d, i) => [d, chainOrder[i]!] as const))
  const back = (text: string): string => swapHandles(text, swap)
  const backHeaders = Object.fromEntries(
    Object.entries(decoy.rawRequestHeaders).map(([k, v]) => [k, back(v)]),
  )
  const same =
    back(decoy.rawRequestUrl) === consumer.rawRequestUrl &&
    stableHeaders(backHeaders) === stableHeaders(consumer.rawRequestHeaders) &&
    (decoy.rawRequestBody === undefined) === (consumer.rawRequestBody === undefined) &&
    back(decoy.rawRequestBody ?? '') === (consumer.rawRequestBody ?? '')
  return same ? swap : null
}

/** The observed edge of `intent`: its consumer exchange and the ablation outcome the round's record attests. */
function observedEdgeOf(
  chain: DeclaredRoundChain,
  intent: ChainEdgeIntent,
  byId: ReadonlyMap<string, RecordedProveExchange>,
  decoys: readonly RecordedProveExchange[],
): ObservedChainEdge | null {
  const consumerId = chain.hops[intent.consumerStep]
  const consumer = consumerId === undefined ? undefined : byId.get(consumerId)
  if (consumerId === undefined || consumer === undefined) return null
  const chainHandles = chain.edges
    .filter(e => e.consumerStep === intent.consumerStep)
    .map(e => String(e.value))
  const paired = decoys
    .map(d => ({ d, swap: decoySwapOf(d, consumer, chainHandles) }))
    .filter(p => p.swap !== null)
    .at(-1)
  const ablatedWith = paired
    ? [...paired.swap!].find(([, chainHandle]) => chainHandle === intent.value)?.[0]
    : undefined
  // The settlement sees only that no decoy reached the round record; the ablation module counts the exact reason.
  const ablation: AblationOutcome =
    paired && ablatedWith !== undefined
      ? {
          kind: 'sent',
          exchange: mintExchangeId(paired.d.exchangeId),
          ablatedWith: ablatedWith as typeof intent.value,
        }
      : { kind: 'not_sent', reason: 'handle_unresolved' }
  return { intent, consumer: consumerId, ablation }
}

/** Every edge buildable, or the refusal naming the first edge whose ablation never reached the wire. */
function chainSettlementOf(edges: readonly ObservedChainEdge[]): ChainSettlementOutcome {
  const buildable: BuildableChainEdge[] = []
  for (const edge of edges) {
    const { ablation } = edge
    if (ablation.kind === 'not_sent') {
      const unsent: ChainEdge<NotSentAblation> = { ...edge, ablation }
      return { kind: 'refused', code: 'chain_ablation_unsent', edge: unsent }
    }
    buildable.push({ ...edge, ablation })
  }
  return { kind: 'buildable', edges: buildable }
}

/** The chain's browser pivot over the run fact log: none, refused, or its recorded traces (declared viewers only). */
function resolveBrowserPivot(
  core: ProveHostCore,
  state: RoundState,
  runLog: HostFactLog,
):
  | { readonly kind: 'none' }
  | { readonly kind: 'refused'; readonly outcome: ChainReceiptOutcome }
  | { readonly kind: 'bound'; readonly pivot: ResolvedBrowserPivot } {
  const pivot = chainBrowserPivotOf(state, {
    spanOf: id => {
      const t = runLog.getExchangeTiming(id)
      return t?.kind === 'windowed' ? hostSpanOf(t.startedAtMs, t.endedAtMs) : 'unstamped'
    },
  })
  if (pivot.kind === 'none') return pivot
  if (pivot.kind === 'refused')
    return { kind: 'refused', outcome: refused(pivot.code, pivot.detail) }
  const traceIds: string[] = []
  for (const nav of pivot.navigations) {
    if (nav.callback !== null && !core.allowedOrigins.has(nav.callback.frameOrigin)) {
      const detail = `${nav.navigationId} executed in a frame outside the target origins`
      return { kind: 'refused', outcome: refused('chain_async_pivot_foreign_frame', detail) }
    }
    if (runLog.getBrowserTrace(nav.navigationId) === undefined) continue
    if (declaredPersonaPrivilege(personaInfoOf(core, nav.persona)) === 'undeclared') {
      const detail = `viewer ${nav.persona} has no declared privilege tier`
      return { kind: 'refused', outcome: refused('chain_async_pivot_viewer_undeclared', detail) }
    }
    traceIds.push(nav.navigationId)
  }
  if (traceIds.length === 0) {
    const detail = 'no bound navigation projected a HostBrowserTrace into the run fact log'
    return { kind: 'refused', outcome: refused('chain_async_pivot_trace_unrecorded', detail) }
  }
  return {
    kind: 'bound',
    pivot: {
      sourceStep: pivot.sourceStep,
      digest: `sha256:${sha256Hex(pivot.mint.nonce)}`,
      origin: core.targetOrigin,
      traceIds,
    },
  }
}

/**
 * The receipt of a buildable chain: digest-only value edges, decoys as the terminal's pre-chain controls; a bound
 * browser pivot appends its browser hop as the terminal.
 */
function compositeReceiptOf(
  state: RoundState,
  callerClass: string,
  chain: DeclaredRoundChain,
  hopExchanges: readonly RecordedProveExchange[],
  edges: readonly BuildableChainEdge[],
  cryptoEdges: readonly CausalEdgeBinding[],
  forgedControlIds: readonly string[],
  pivot: ResolvedBrowserPivot | null,
  planes: PlaneProjection,
): CompositeProofReceipt {
  const exchangeHops: HopReceipt[] = hopExchanges.map((ex, step) => ({
    hopId: hopIdOf(step),
    surface: 'http',
    target: { origin: ex.origin, method: ex.method, pathAndQuery: ex.pathAndQuery },
    exchangeIds: [ex.exchangeId],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `host-recorded chain hop ${step}: ${ex.method} ${ex.path} -> HTTP ${ex.status}`,
    producedCapabilities: [],
    consumedCapabilities: [],
  }))
  // P8B-1: bound SMTP / webhook deliveries follow every other hop; their values bind from the delivery hop.
  const hops = [...exchangeHops, ...planes.hops]
  const causalEdges: CausalEdgeBinding[] = [
    ...edges.map(
      edge => planes.valueEdgeOf(edge) ?? chainValueEdgeOf(state, chain, hopExchanges, edge),
    ),
    ...cryptoEdges,
    ...planes.pivots,
  ]
  const terminal = hopExchanges.at(-1)!
  const controls = [
    ...new Set([...edges.map(e => String(e.ablation.exchange)), ...forgedControlIds]),
  ]
  if (pivot !== null) {
    const { hop, edge } = pivotHopOf(pivot, exchangeHops.length)
    const browserClass = resolveTerminalContract(callerClass) === 'browser'
    return {
      chainId: `chain:${state.session}`,
      terminalVulnClass: browserClass ? callerClass : PIVOT_TERMINAL_VULN_CLASS,
      hops: [...hops, hop],
      causalEdges: [...causalEdges, edge],
      terminalImpact: {
        terminalHopId: hop.hopId,
        claimedImpact:
          `host-attested browser_exec of the markup chain hop ${pivot.sourceStep} stored, in a distinct ` +
          'viewer persona browser',
        preChainControlExchangeIds: controls,
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }
  }
  return {
    chainId: `chain:${state.session}`,
    terminalVulnClass: callerClass,
    hops,
    causalEdges,
    terminalImpact: {
      terminalHopId: hopIdOf(hopExchanges.length - 1),
      claimedImpact: `host-recorded terminal chain hop ${terminal.method} ${terminal.path} answered HTTP ${terminal.status}`,
      terminalExchangeId: terminal.exchangeId,
      preChainControlExchangeIds: controls,
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
}

/**
 * The composite-scoped copy of the run fact log (`HostFactLog.scopedProjection`, whose closed `ScopeEdits` can only add
 * taint): the decoys become `arm: 'control'`, every `tainted` entry (decoys + accepted round writes) `cleanSession:
 * false`; a pivot's planting hop gains its planted nonce's digest (`correlations`: the host substituted that nonce into
 * the hop's request), and a state-transition producer the entity its custodied created `Location` named (`entities`,
 * never over an existing stamp). The log that holds the signing key re-signs only what verified before the edit.
 */
function compositeFactLogOf(
  runLog: HostFactLog,
  runId: string,
  edits: ScopeEdits,
  planes: PlaneProjection,
): HostFactLog {
  const scoped = runLog.scopedProjection(edits, { runId })
  // P8B-1: bound plane deliveries exist on the composite-scoped log only (no single-hop OOB oracle ever reads them).
  for (const event of planes.oobEvents) scoped.recordOobEvent(event)
  return scoped
}

/** Settle the round's declared chain through the kernel composite verifier (refusals never reach the kernel). */
function settleDeclaredChain(
  core: ProveHostCore,
  state: RoundState,
  chain: DeclaredRoundChain,
  callerClass: string,
): ChainReceiptOutcome {
  const runLog = evidenceFactLog(core.evidence)
  if (runLog === undefined)
    return refused('chain_fact_log_unbound', 'the run bound no host fact log')
  const resolved = resolveBrowserPivot(core, state, runLog)
  if (resolved.kind === 'refused') return resolved.outcome
  const pivot = resolved.kind === 'bound' ? resolved.pivot : null
  const byId = new Map(state.exchanges.map(ex => [ex.exchangeId, ex] as const))
  const hopExchanges = chain.hops.map(id => byId.get(id))
  if (hopExchanges.some(ex => ex === undefined))
    return refused('chain_hop_unrecorded', 'a chain hop is not a recorded exchange of the round')
  const hops = resolveForgedChainHops(state, hopExchanges as RecordedProveExchange[], byId)
  const forgedCheck = validateForgedChainHops(core, state, runLog, hops, byId)
  if (forgedCheck.kind === 'refused') return refused(forgedCheck.code, forgedCheck.detail)
  const forgedControlIds = forgedCheck.controlIds
  const cryptoEdges = chainCryptoEdgesOf(runLog, hops)
  if (chain.edges.length === 0 && pivot === null && cryptoEdges.length === 0) {
    const detail = 'no kovo.hop carried a kovo.bindFromHop value or planted a browserExecNonce'
    return refused('chain_edges_empty', detail)
  }
  // A chain proves what a non-privileged actor reaches: anon, low, or a host-attested handshake persona only.
  const admissions: ChainActorAdmission[] = []
  for (const ex of hops) {
    const admission = chainActorAdmissionOf(core, runLog, ex)
    if (admission.kind === 'refused') return refused('chain_actor_privileged', admission.why)
    admissions.push(admission)
  }
  const attackerIds = new Set(
    hops.filter((_, i) => admissions[i]!.kind !== 'anon').map(ex => ex.actorPersona),
  )
  const decoys = state.exchanges.filter(
    ex => runLog.getExchange(ex.exchangeId)?.replayAttempt === 'ablation_control',
  )
  const observed = chain.edges.map(intent => observedEdgeOf(chain, intent, byId, decoys))
  if (observed.some(e => e === null))
    return refused('chain_hop_unrecorded', 'a chain edge names no recorded consumer hop')
  const settlement = chainSettlementOf(observed as ObservedChainEdge[])
  if (settlement.kind === 'refused') {
    const { consumerStep } = settlement.edge.intent
    return refused(settlement.code, `the ablation control of hop ${consumerStep} was not sent`)
  }
  const edges = settlement.edges
  // P5C: every hop and decoy on the live target, or every one of them on ONE probe fork.
  const decoyOf = [...edges.map(e => String(e.ablation.exchange)), ...forgedControlIds]
  const forkSplit = chainForkScopeRefusalOf(
    state.fork.scopes,
    hops.map(h => h.exchangeId),
    decoyOf,
  )
  if (forkSplit !== null) return refused('chain_fork_scope_split', forkSplit)
  const firstStep = hops.length + (pivot === null ? 0 : 1)
  const ports = chainPlaneBindPortsOf(core, state)
  const projected = planeProjectionOf({ state, chain, ports, hops, edges, firstStep })
  if (projected.kind === 'refused') return refused(projected.code, projected.detail)
  const planes = projected.planes
  const receipt = compositeReceiptOf(
    state,
    callerClass,
    chain,
    hops,
    edges,
    cryptoEdges,
    forgedControlIds,
    pivot,
    planes,
  )
  const decoyIds = new Set([
    ...settlement.edges.map(e => String(e.ablation.exchange)),
    ...forgedControlIds,
  ])
  const acceptedWrites = new Set(state.exchanges.filter(isAcceptedWrite).map(ex => ex.exchangeId))
  const custodyArms = edges.map(e => ({
    producer: String(e.intent.producer),
    decoy: String(e.ablation.exchange),
    consumer: String(e.consumer),
  }))
  // `chainForkScopeRefusalOf` proved one universe for every hop and decoy, so the first hop's fork is the chain's.
  const forkId = state.fork.scopes.find(s => s.exchangeId === hops[0]?.exchangeId)?.forkId ?? null
  const correlations = new Map<string, string[]>()
  const correlate = (id: string, cid: string) =>
    correlations.set(id, [...(correlations.get(id) ?? []), cid])
  if (pivot !== null) correlate(String(chain.hops[pivot.sourceStep]), pivot.digest)
  for (const [id, cid] of planes.correlations) correlate(id, cid)
  const hopExchange = new Map(receipt.hops.map(h => [h.hopId, String(h.exchangeIds[0])] as const))
  const entities = new Map(
    receipt.causalEdges.flatMap(e =>
      e.kind === 'state_transition_binding'
        ? [[hopExchange.get(e.fromHopId)!, e.entityId] as const]
        : [],
    ),
  )
  const scoped = compositeFactLogOf(
    runLog,
    core.runId,
    {
      controlArms: decoyIds,
      tainted: new Set([...decoyIds, ...acceptedWrites]),
      correlations,
      entities,
      sessionCustody: chainSessionCustodyForScope(runLog, custodyArms, acceptedWrites, { forkId }),
    },
    planes,
  )
  const attackers = [...attackerIds]
  const forbidden = [...core.personaMap.values()]
    .filter(p => !['anon', 'low'].includes(declaredPersonaPrivilege(p)) && !attackerIds.has(p.id))
    .map(p => p.id)
  const res = core.kernel.evaluateTerminalOracle(
    scoped,
    { kind: 'composite', receipt },
    {
      runId: core.runId,
      ...(attackers.length > 0 ? { attackerPersonas: attackers } : {}),
      ...(forbidden.length > 0 ? { forbiddenShortcutPersonas: forbidden } : {}),
    },
  )
  const verification: CompositeReceiptVerification = res.composite ?? {
    confirmed: false,
    chainId: receipt.chainId,
    terminalVulnClass: receipt.terminalVulnClass,
    replayMode: receipt.replayMode,
    modeBVerified: false,
    hopCount: receipt.hops.length,
    verifiedEdges: [],
    reason: res.reason,
  }
  const judged = { ...verification, confirmed: res.confirmed && verification.confirmed }
  const grade = compositeGradeOf(core, runLog, {
    ...{ state, chain, hops, edges, pivot },
    hopSurfaces: receipt.hops.map(h => h.surface),
    verification: judged,
  })
  const producerOfDelivery = planes.producerOfDelivery
  return {
    kind: 'settled',
    settlement: { receipt, verification: judged, grade, producerOfDelivery },
  }
}

/**
 * The round result of a kernel-confirmed composite of the caller's class: confirmed, with a receipt record citing every
 * chain hop exchange + ablation control under the kernel-verified class, bound to its `ConfirmedChainComposite`.
 */
function compositeRoundResult(
  singleHop: RoundExecutionResult,
  settlement: ChainReceiptSettlement,
): RoundExecutionResult {
  const { receipt } = settlement
  const record = Object.freeze({
    vulnClass: settlement.verification.terminalVulnClass,
    chainId: receipt.chainId,
    exchangeIds: [
      ...new Set([
        ...receipt.hops.flatMap(h => h.exchangeIds),
        ...receipt.terminalImpact.preChainControlExchangeIds,
      ]),
    ],
    oobEventIds: [],
  })
  CONFIRMED_COMPOSITE_OF_ROUND.set(record, settlement)
  return {
    // Relays the kernel's composite verdict (the caller reaches here only after `verification.confirmed === true`).
    confirmed: settlement.verification.confirmed,
    reasonCode: CHAIN_COMPOSITE_CONFIRMED,
    ...(singleHop.pathTemplate !== undefined ? { pathTemplate: singleHop.pathTemplate } : {}),
    receipt: record,
  }
}

/**
 * A value the terminal hop consumed was produced in the terminal actor's own session (persona identity of the two
 * recorded exchanges; a plane delivery's value is produced by the hop that caused it): an actor's own signed link,
 * form token or nonce is no grant, so such a composite never settles.
 */
function selfGrantedTerminal(state: RoundState, settlement: ChainReceiptSettlement): boolean {
  const { receipt, producerOfDelivery } = settlement
  const terminal = receipt.terminalImpact.terminalExchangeId
  if (terminal === undefined) return false
  const actorOf = new Map(state.exchanges.map(ex => [ex.exchangeId, ex.actorPersona] as const))
  const hopExchange = new Map(receipt.hops.map(h => [h.hopId, h.exchangeIds[0]] as const))
  const terminalHop = receipt.terminalImpact.terminalHopId
  return receipt.causalEdges.some(e => {
    if (e.kind === 'async_pivot_binding' || e.toHopId !== terminalHop) return false
    const cited = e.kind === 'value_binding' ? e.sourceExchangeId : hopExchange.get(e.fromHopId)
    const source = cited === undefined ? undefined : (producerOfDelivery.get(cited) ?? cited)
    if (source === undefined || actorOf.get(source) !== actorOf.get(terminal)) return false
    // G5: exempt ONLY an attested out-of-root secret read whose forged principal differs from the actor.
    if (
      e.kind === 'derived_crypto_binding' &&
      isAttestedOutOfRootCrossPrincipalForgery(state, source, terminal, e)
    )
      return false
    return true
  })
}

/** `r` with why its chain settled nothing; a confirmed result stands as it is. */
export const withChainHint = (r: RoundExecutionResult, line: string): RoundExecutionResult =>
  r.confirmed ? r : { ...r, hint: r.hint ? `${r.hint}\n${line}` : line }

/** One caller class's judgment of the round chain (counted; only `settled` may confirm the round). */
type ChainClassJudgment =
  | { readonly kind: 'refused'; readonly line: string }
  | { readonly kind: 'unsettled'; readonly line: string }
  | { readonly kind: 'settled'; readonly settlement: ChainReceiptSettlement }

/** Judge the round chain under one caller class through the kernel composite verifier. */
function judgeChainUnder(
  core: ProveHostCore,
  state: RoundState,
  chain: DeclaredRoundChain,
  caller: ChainCallerClass,
): ChainClassJudgment {
  const count = (name: string) => core.onCounter?.(name, 1)
  const { oracle, kernelClass } = caller
  const outcome = settleDeclaredChain(core, state, chain, kernelClass)
  if (outcome.kind === 'refused') {
    count(`${CHAIN_RECEIPT_REFUSED_COUNTER}.${outcome.code}`)
    return { kind: 'refused', line: `chain receipt refused: ${outcome.code} (${outcome.detail})` }
  }
  const { verification } = outcome.settlement
  count(CHAIN_RECEIPT_SETTLED_COUNTER)
  if (verification.confirmed !== true) {
    const stage = verification.failedStage ?? 'kernel'
    count(`${CHAIN_RECEIPT_SETTLED_COUNTER}.rejected.${stage}`)
    return { kind: 'unsettled', line: `chain receipt rejected at ${stage}: ${verification.reason}` }
  }
  count(`${CHAIN_RECEIPT_SETTLED_COUNTER}.confirmed`)
  if (verification.terminalVulnClass !== kernelClass) {
    count(`${CHAIN_RECEIPT_SETTLED_COUNTER}.class_mismatch`)
    const line =
      `chain receipt kernel-confirmed as a ${verification.terminalVulnClass} composite; it does not settle ` +
      `${oracle} (kernel class ${kernelClass}): the round verdict is the single-hop settlement of that oracle`
    return { kind: 'unsettled', line }
  }
  if (selfGrantedTerminal(state, outcome.settlement)) {
    count(`${CHAIN_RECEIPT_SETTLED_COUNTER}.self_granted`)
    const line =
      'chain receipt kernel-confirmed, but a value the terminal hop consumed was produced by the terminal actor ' +
      "itself (an actor's own token or link grants nothing): it does not settle the oracle"
    return { kind: 'unsettled', line }
  }
  count(`${CHAIN_RECEIPT_SETTLED_COUNTER}.oracle_settled`)
  return { kind: 'settled', settlement: outcome.settlement }
}

/**
 * The round result after composite chain settlement. Undeclared chain / explore round: `singleHop` itself. A
 * kernel-confirmed composite whose verified terminal class IS the caller's kernel class settles the round as a
 * confirmed composite; every other composite outcome (refusal, rejection, or a confirmation of another class) only
 * annotates a rejected round's hint and is counted, never confirming or un-confirming the caller's oracle. A universal
 * round (`kovo-run --prove`, no oracle) is judged under its settled / candidate underlying oracles' classes (never the
 * literal `universal`) and settles only when exactly ONE class confirms (reported as that oracle's witness, with every
 * single-hop confirmation of the round kept beside it under its own receipt).
 */
export function settleChainReceipt(
  core: ProveHostCore,
  state: RoundState,
  singleHop: RoundExecutionResult,
  oracle: string,
): RoundExecutionResult {
  if (state.explore || state.chain.kind === 'undeclared') return singleHop
  const chain = state.chain
  const classes = chainCallerClassesOf(oracle, singleHop)
  switch (classes.kind) {
    case 'declared': {
      const judged = judgeChainUnder(core, state, chain, classes.caller)
      return judged.kind === 'settled'
        ? compositeRoundResult(singleHop, judged.settlement)
        : withChainHint(singleHop, judged.line)
    }
    case 'universal': {
      const judged = classes.callers.map(c => ({ c, j: judgeChainUnder(core, state, chain, c) }))
      const settled = judged.filter(x => x.j.kind === 'settled')
      const only = settled.length === 1 ? settled[0]! : null
      if (only !== null && only.j.kind === 'settled') {
        const { oracle } = only.c
        const single = singleHop.witness?.kind === 'settled' ? singleHop.witness : null
        // The composite leads; every single-hop confirmation, the first one included, stands beside it.
        const alsoConfirmed =
          single === null
            ? []
            : [
                { oracle: single.oracle, settledAs: single.settledAs, result: singleHop },
                ...single.alsoConfirmed,
              ]
        const own = alsoConfirmed.find(c => c.oracle === oracle)?.result ?? singleHop
        const witness = {
          kind: 'settled',
          oracle,
          settledAs: { kind: 'chain_composite' },
          alsoConfirmed,
          markedProbeId: single?.markedProbeId ?? null,
          candidates: classes.candidates,
          unsettled: unsettledCandidatesOf(singleHop.witness),
        } as const
        return { ...compositeRoundResult(own, only.j.settlement), witness }
      }
      if (settled.length > 1)
        core.onCounter?.(`${CHAIN_RECEIPT_SETTLED_COUNTER}.universal_ambiguous`, 1)
      const lines = judged.map(
        x => `${x.c.oracle}: ${x.j.kind === 'settled' ? 'confirmed' : x.j.line}`,
      )
      return withChainHint(singleHop, lines.join('\n'))
    }
    case 'unresolved':
      core.onCounter?.(`${CHAIN_RECEIPT_REFUSED_COUNTER}.chain_universal_class_unresolved`, 1)
      return withChainHint(
        singleHop,
        `chain receipt refused: chain_universal_class_unresolved (${classes.why})`,
      )
    default:
      return assertNever(classes, 'chain caller classes')
  }
}
