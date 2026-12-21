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
 *      (2xx) non-GET round exchange is `cleanSession: false` (the kernel's self-grant / poisoned-session taint), and a
 *      re-stamped entry drops its stale host signature. The host never stamps `cleanSession: true` (no host fact
 *      attests a clean session) and no entry gains an `injectedRequestDigests` or capability stamp;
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
 * Cross-plane values and forks (P8B, `prove-fork-chain.ts`): a value bound from a sealed SMTP envelope or DOM capture
 * binds from its own `webhook` / `browser` receipt hop (the cited OOB event / browser trace carries its digest); a DB
 * snapshot value, an unobserved or privileged-observed plane, an unrecorded or out-of-order capture, hops straddling
 * `kovo.fork()` scopes and a decoy that shared the probe's fork all refuse before the kernel. The self-grant check
 * treats a plane value's observer as its producer.
 *
 * Settlement invariants: a round without a declared chain returns the single-hop result itself (same reference); a
 * composite of another class (refusal, rejection or a confirmation of a mismatched class) or whose terminal consumed a
 * value the terminal actor itself produced (self-grant) never settles the caller's oracle (it only annotates a rejected
 * round's hint), and a refusal or kernel rejection never un-confirms a confirmed single-hop result; a chain hop acted
 * by a privileged or undeclared persona refuses before the kernel (a chain proves what a non-privileged actor reaches,
 * never an admin doing admin work).
 */
import {
  sha256Hex,
  type CausalEdgeBinding,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type HopReceipt,
  type HostTranscriptEntry,
} from '../../composite-receipt.ts'
import {
  chainActorAdmissionOf,
  chainCallerClassesOf,
  chainCryptoEdgesOf,
  chainValueEdgeOf,
  compositeGradeOf,
  isAcceptedWrite,
  pivotHopOf,
  planeObserverRefusalOf,
  type ChainCallerClass,
  type DeclaredRoundChain,
} from './prove-chain-archetypes.ts'
import { chainAblationActorOf } from './prove-chain-ablation.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { hostSpanOf, type HostSpanStamp } from '../../kernel/support/host-order.ts'
import { mintExchangeId } from '../../core/ids/custody-ids.ts'
import {
  forkProvenanceOf,
  planeHopsOf,
  type ForkRefusalCode,
  type PlaneHops,
  type PlaneRefusalCode,
} from './prove-fork-chain.ts'
import type {
  AblationOutcome,
  BuildableChainEdge,
  ChainActorAdmission,
  ChainEdge,
  ChainEdgeIntent,
  ChainSettlementOutcome,
  ForkScopedChainProvenance,
  NotSentAblation,
  ObservedChainEdge,
  ResolvedBrowserPivot,
} from './prove-chain-types.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { declaredPersonaPrivilege } from './prove-persona-privilege.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import {
  chainBrowserPivotOf,
  hopRequestCarries,
  type ChainBrowserPivot,
} from './prove-chain-ledger.ts'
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
  | PlaneRefusalCode
  | ForkRefusalCode

/** Kernel-judged composite of one round: the receipt, the kernel verdict and the host grade facts of the chain. */
interface ChainReceiptSettlement {
  readonly receipt: CompositeProofReceipt
  readonly verification: CompositeReceiptVerification
  readonly grade: CompositeGradeInput
  /** Receipt hop id -> the persona that acted (exchange hop) or observed (cross-plane hop) it. */
  readonly hopActors: ReadonlyMap<string, string>
  readonly fork: ForkScopedChainProvenance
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
  const back = (text: string): string =>
    [...swap].reduce((acc, [from, to]) => acc.replaceAll(from, to), text)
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

const hopIdOf = (step: number): string => `hop${step}`

/** A recorded exchange's host clock span in the run fact log (`unstamped` without a windowed timing). */
const runLogSpanOf =
  (runLog: HostFactLog) =>
  (id: string): HostSpanStamp => {
    const t = runLog.getExchangeTiming(id)
    return t?.kind === 'windowed' ? hostSpanOf(t.startedAtMs, t.endedAtMs) : 'unstamped'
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
  const pivot = chainBrowserPivotOf(state, { spanOf: runLogSpanOf(runLog) })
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
 * browser pivot appends its browser hop as the terminal; cross-plane hops (`planes`) follow every other hop.
 */
function compositeReceiptOf(
  state: RoundState,
  callerClass: string,
  chain: DeclaredRoundChain,
  hopExchanges: readonly RecordedProveExchange[],
  edges: readonly BuildableChainEdge[],
  cryptoEdges: readonly CausalEdgeBinding[],
  pivot: ResolvedBrowserPivot | null,
  planes: PlaneHops,
): CompositeProofReceipt {
  const hops: HopReceipt[] = hopExchanges.map((ex, step) => ({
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
  const causalEdges: CausalEdgeBinding[] = [
    ...edges.map(edge => chainValueEdgeOf(state, chain, hopExchanges, edge, planes.hopIdOfValue)),
    ...cryptoEdges,
    ...planes.edges,
  ]
  const terminal = hopExchanges.at(-1)!
  const controls = [...new Set(edges.map(e => String(e.ablation.exchange)))]
  if (pivot !== null) {
    const { hop, edge } = pivotHopOf(pivot, hops.length)
    const browserClass = resolveTerminalContract(callerClass) === 'browser'
    return {
      chainId: `chain:${state.session}`,
      terminalVulnClass: browserClass ? callerClass : PIVOT_TERMINAL_VULN_CLASS,
      hops: [...hops, hop, ...planes.hops],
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
    hops: [...hops, ...planes.hops],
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
 * The composite-scoped copy of the run fact log. Taint only: the decoys become `arm: 'control'`, and every `tainted`
 * entry (decoys + accepted round writes) `cleanSession: false`; a pivot's planting hop gains its planted nonce's digest
 * (`correlations`: the host substituted that nonce into the hop's request), and a state-transition producer the entity
 * its custodied created `Location` named (`entities`, never over an existing stamp). A re-stamped entry drops its stale
 * signature; every other entry is passed through untouched (a host stamp never attests `cleanSession: true`).
 */
function compositeFactLogOf(
  runLog: HostFactLog,
  runId: string,
  taintedIds: ReadonlySet<string>,
  decoyIds: ReadonlySet<string>,
  correlations: ReadonlyMap<string, string>,
  entities: ReadonlyMap<string, string>,
): HostFactLog {
  const transcript = runLog.toHostSignedTranscript({
    armOverrides: new Map([...decoyIds].map(id => [id, 'control' as const])),
  })
  const entries = (transcript.entries ?? []).map((entry): HostTranscriptEntry => {
    const tainted = taintedIds.has(entry.exchangeId)
    const digest = correlations.get(entry.exchangeId)
    const entity = entry.entityId === undefined ? entities.get(entry.exchangeId) : undefined
    if (!tainted && digest === undefined && entity === undefined) return entry
    const { hostSignature: _stale, ...unsigned } = entry
    return {
      ...unsigned,
      ...(tainted ? { cleanSession: false } : {}),
      ...(entity === undefined ? {} : { entityId: entity }),
      ...(digest === undefined
        ? {}
        : { correlationIds: [...new Set([...(entry.correlationIds ?? []), digest])] }),
    }
  })
  return HostFactLog.fromTranscript({ ...transcript, entries }, { runId })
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
  const hops = hopExchanges as RecordedProveExchange[]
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
    const where =
      settlement.code === 'chain_ablation_unsent'
        ? `the ablation control of hop ${settlement.edge.intent.consumerStep} was not sent`
        : 'no chain declared'
    return refused(settlement.code, where)
  }
  const edges = settlement.edges
  const decoyIds = new Set(settlement.edges.map(e => String(e.ablation.exchange)))
  const fork = forkProvenanceOf(state.fork.scopes, chain.hops.map(String), [...decoyIds])
  if (fork.kind === 'refused') return refused(fork.code, fork.detail)
  const planes = planeHopsOf({
    runLog,
    values: chain.values.filter(v => edges.some(e => e.intent.value === v.handle)),
    firstStep: hops.length + (pivot === null ? 0 : 1),
    targetOrigin: core.targetOrigin,
    hopIdOf,
    chainHopIdOf: id => {
      const step = chain.hops.findIndex(h => String(h) === id)
      return step < 0 ? null : hopIdOf(step)
    },
    requestCarries: (id, correlationId) => {
      const ex = byId.get(id)
      return ex !== undefined && hopRequestCarries(ex, correlationId)
    },
    spanOf: runLogSpanOf(runLog),
    observerRefusal: persona =>
      planeObserverRefusalOf(
        core,
        persona,
        hops.map(ex => ex.actorPersona),
      ),
  })
  if (planes.kind === 'refused') return refused(planes.code, planes.detail)
  const receipt = compositeReceiptOf(
    state,
    callerClass,
    chain,
    hops,
    edges,
    cryptoEdges,
    pivot,
    planes.planes,
  )
  const hopActors = new Map([
    ...hops.map((ex, step) => [hopIdOf(step), ex.actorPersona] as const),
    ...planes.planes.observerOfHop,
  ])
  const taintedIds = new Set([
    ...decoyIds,
    ...state.exchanges.filter(isAcceptedWrite).map(ex => ex.exchangeId),
  ])
  const correlations = new Map(
    pivot === null ? [] : [[String(chain.hops[pivot.sourceStep]), pivot.digest] as const],
  )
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
    taintedIds,
    decoyIds,
    correlations,
    entities,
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
  const settled = { receipt, verification: judged, grade, hopActors, fork: fork.provenance }
  return { kind: 'settled', settlement: settled }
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
    oobEventIds: [...new Set(receipt.hops.flatMap(h => h.oobEventIds))],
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
 * recorded exchanges, or of the persona that observed a cross-plane value: its own mailbox or browser): an actor's own
 * signed link, form token or nonce is no grant, so such a composite never settles.
 */
function selfGrantedTerminal(state: RoundState, settlement: ChainReceiptSettlement): boolean {
  const { receipt, hopActors } = settlement
  const terminal = receipt.terminalImpact.terminalExchangeId
  if (terminal === undefined) return false
  const actorOf = new Map(state.exchanges.map(ex => [ex.exchangeId, ex.actorPersona] as const))
  const terminalActor = actorOf.get(terminal)
  const terminalHop = receipt.terminalImpact.terminalHopId
  return receipt.causalEdges.some(e => {
    if (e.kind === 'async_pivot_binding' || e.toHopId !== terminalHop) return false
    const source =
      e.kind === 'value_binding' && e.sourceExchangeId !== undefined
        ? actorOf.get(e.sourceExchangeId)
        : hopActors.get(e.fromHopId)
    return source !== undefined && source === terminalActor
  })
}

const withChainHint = (r: RoundExecutionResult, line: string): RoundExecutionResult =>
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
  if (outcome.settlement.fork.kind === 'forked') count(`${CHAIN_RECEIPT_SETTLED_COUNTER}.forked`)
  return { kind: 'settled', settlement: outcome.settlement }
}

/**
 * The round result after composite chain settlement. Undeclared chain / explore round: `singleHop` itself. A
 * kernel-confirmed composite whose verified terminal class IS the caller's kernel class settles the round as a
 * confirmed composite; every other composite outcome (refusal, rejection, or a confirmation of another class) only
 * annotates a rejected round's hint and is counted, never confirming or un-confirming the caller's oracle. A universal
 * round (`kovo-run --prove`, no oracle) is judged under its settled / candidate underlying oracles' classes (never the
 * literal `universal`) and settles only when exactly ONE class confirms (reported as that oracle's witness).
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
        const witness = {
          kind: 'settled',
          oracle: only.c.oracle,
          candidates: classes.candidates,
        } as const
        return { ...compositeRoundResult(singleHop, only.j.settlement), witness }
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
