/**
 * Composite proof-chain settlement (`layer: verify`). After a proof round's single-hop settlement, the chain its wire shows
 * (`prove-wire-chain.ts`: read off the recorded exchanges, its ablation controls sent) is settled as a composite:
 *
 *   1. a `CompositeProofReceipt` is assembled strictly from host-recorded facts: one `http` hop per chain hop, one
 *      digest-only `value_binding` edge per handed-on value (`valueDigest` = sha256 of the target-produced value; NEVER a
 *      `capabilityHandle`), the decoys as the terminal's pre-chain controls;
 *   2. the receipt goes to the untouched kernel (`evaluateTerminalOracle`, `kind: 'composite'`) over a
 *      composite-scoped copy of the run fact log that only ever ADDS taint, never an attestation: the decoys are the
 *      host's ablation controls on the round's shared jar (`arm: 'control'`, `cleanSession: false`), every accepted
 *      (2xx) non-GET round exchange is `cleanSession: false` (the kernel's self-grant / poisoned-session taint), and
 *      each edge's arms carry the host-derived `sessionCustody` (`prove-session-custody.ts`). The key-holding run log
 *      re-signs an edited entry only if it verified before the edit. The host never stamps `cleanSession: true` (no
 *      host fact sets it) and no entry gains an `injectedRequestDigests` or capability stamp;
 *   3. the kernel verdict is counted as `coding_prove.chain_receipt_settled` and surfaced on the round's hint.
 *
 * Browser pivot: a hop that planted a host-minted `browserExecNonce` (`chainBrowserPivotOf`)
 * appends one `browser` hop citing the bound navigations' `HostBrowserTrace`s (projected by `projectBrowserTrace`) and
 * an `async_pivot_binding/browser_trace` edge whose `correlationId` is the nonce's `sha256:` digest; the planting hop's
 * scoped entry is stamped with that same digest (the host substituted the nonce into its request). The kernel judges
 * the browser hop as the terminal (`xss_stored`: a bound trace must name a host-verified `browser_exec` sink, so an
 * escaped or CSP-blocked visit rejects).
 *
 * Caller class: the receipt's terminal class is the kernel class of the oracle the caller named (route kernel
 * vulnClass, else the exact id; a universal round: its settled / candidate underlying oracles, never `universal`,
 * `prove-chain-archetypes.ts`); only a browser pivot whose caller class has no browser terminal contract keeps the
 * pivot's own class (`xss_stored`). A kernel-confirmed composite settles the round ONLY when the kernel-verified
 * terminal class IS the caller's class: the round then confirms with a composite receipt record whose
 * `ConfirmedChainComposite` (receipt, kernel verdict and a `CompositeGradeInput` built strictly from host facts by
 * `compositeGradeOf`) only this module can attach (`confirmedChainCompositeOf`).
 *
 * Settlement invariants: a composite of another class (refusal, rejection or a confirmation of a mismatched class) or whose
 * terminal consumed a value the terminal actor itself produced (self-grant) never settles the caller's oracle (it only
 * annotates a rejected round's hint), and a refusal or kernel rejection never un-confirms a confirmed single-hop result; a
 * chain hop acted by a privileged or undeclared persona refuses before the kernel (a chain proves what a non-privileged
 * actor reaches, never an admin doing admin work). A value chain the kernel confirmed under an access-control class still
 * needs another user's data in its terminal answer (`prove-chain-terminal-boundary.ts`): a public client key that a
 * signed-in page requires opens nothing of anybody else, so it is refused (`chain_terminal_boundary_unproven`).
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
} from './prove-chain-archetypes.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { ScopeEdits } from '../../host-fact-custody-seal.ts'
import { chainSessionCustodyForScope } from './prove-session-custody.ts'
import { hostSpanOf } from '../../kernel/support/host-order.ts'
import {
  hopIdOf,
  type ChainActorAdmission,
  type ResolvedBrowserPivot,
  type WireChain,
} from './prove-chain-types.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  chainPlaneBindPortsOf,
  planeProjectionOf,
  type PlaneProjection,
  type PlaneRefusalCode,
} from './prove-chain-plane-capture.ts'
import { isCrossPrincipalTerminal } from './prove-chain-terminal-boundary.ts'
import { declaredPersonaPrivilege } from './prove-persona-privilege.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { withHintLine } from './settlement-result.ts'
import { unsettledCandidatesOf } from './choreography/universal-set.ts'
import { chainBrowserPivotOf, type ChainBrowserPivot } from './prove-chain-browser-pivot.ts'
import {
  isAttestedOutOfRootCrossPrincipalForgery,
  resolveForgedChainHops,
  validateForgedChainHops,
  type ForgedChainRefusalCode,
} from './prove-forge-session-settlement.ts'
import { isAuthBoundaryTerminalLabel } from '../../oracle-spec.ts'
import { resolveTerminalContract } from '../../v8-oracle-hydrate.ts'
import { assertNever } from '../../run-status.ts'
import type { CompositeGradeInput } from '../composite-grade.ts'

/** Live counter: a chain reached the kernel composite verifier (`.confirmed` / `.rejected.<stage>`). */
const CHAIN_RECEIPT_SETTLED_COUNTER = 'coding_prove.chain_receipt_settled'
/** Live counter prefix: a chain was refused before the kernel (`.<ChainReceiptRefusalCode>`). */
export const CHAIN_RECEIPT_REFUSED_COUNTER = 'coding_prove.chain_receipt_refused'
/** Reason code of a round the caller's oracle settled through a kernel-confirmed composite of that class. */
const CHAIN_COMPOSITE_CONFIRMED = 'chain_composite_confirmed'
/**
 * The pivot's own terminal class when the caller's class has no browser terminal contract: a low actor's stored markup
 * executed in a distinct viewer's browser (never the caller's class, so such a composite only annotates the round).
 */
const PIVOT_TERMINAL_VULN_CLASS = 'xss_stored'

/** Host refusals of a chain before any kernel call. */
type ChainReceiptRefusalCode =
  | 'chain_edges_empty'
  | 'chain_fact_log_unbound'
  | 'chain_actor_privileged'
  | 'chain_signed_in_terminal'
  | 'chain_terminal_boundary_unproven'
  | 'chain_kernel_unjudged'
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

/** The chain's browser pivot over the run fact log: none, refused, or its recorded traces (declared viewers only). */
function resolveBrowserPivot(
  core: ProveHostCore,
  state: RoundState,
  runLog: HostFactLog,
  hops: WireChain['hops'],
):
  | { readonly kind: 'none' }
  | { readonly kind: 'refused'; readonly outcome: ChainReceiptOutcome }
  | { readonly kind: 'bound'; readonly pivot: ResolvedBrowserPivot } {
  const pivot = chainBrowserPivotOf(state, hops, {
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
 * The receipt of a chain: digest-only value edges, decoys as the terminal's pre-chain controls; a bound
 * browser pivot appends its browser hop as the terminal.
 */
function compositeReceiptOf(
  state: RoundState,
  callerClass: string,
  { hops: hopExchanges, edges }: WireChain,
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
      edge => planes.valueEdgeOf(edge) ?? chainValueEdgeOf({ hops: hopExchanges }, edge),
    ),
    ...cryptoEdges,
    ...planes.pivots,
  ]
  const terminal = hopExchanges.at(-1)!
  const controls = [...new Set([...edges.map(e => String(e.ablation)), ...forgedControlIds])]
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

/** Settle the round's chain through the kernel composite verifier (refusals never reach the kernel). */
function settleWireChain(
  core: ProveHostCore,
  state: RoundState,
  recorded: WireChain,
  callerClass: string,
): ChainReceiptOutcome {
  const runLog = evidenceFactLog(core.evidence)
  if (runLog === undefined)
    return refused('chain_fact_log_unbound', 'the run bound no host fact log')
  const resolved = resolveBrowserPivot(core, state, runLog, recorded.hops)
  if (resolved.kind === 'refused') return resolved.outcome
  const pivot = resolved.kind === 'bound' ? resolved.pivot : null
  const byId = new Map(state.exchanges.map(ex => [ex.exchangeId, ex] as const))
  const hops = resolveForgedChainHops(state, recorded.hops, byId)
  const { edges } = recorded
  const chain: WireChain = { hops, edges }
  const forgedCheck = validateForgedChainHops(core, state, runLog, hops, byId)
  if (forgedCheck.kind === 'refused') return refused(forgedCheck.code, forgedCheck.detail)
  const forgedControlIds = forgedCheck.controlIds
  const cryptoEdges = chainCryptoEdgesOf(runLog, hops)
  if (edges.length === 0 && pivot === null && cryptoEdges.length === 0)
    return refused('chain_edges_empty', 'no hop handed a value, a forged key or a nonce to another')
  // A chain proves what a non-privileged actor reaches: anon, low, or a host-attested handshake persona only.
  const admissions: ChainActorAdmission[] = []
  for (const ex of hops) {
    const admission = chainActorAdmissionOf(core, runLog, ex)
    if (admission.kind === 'refused') return refused('chain_actor_privileged', admission.why)
    admissions.push(admission)
  }
  // A signed-in user's read bypasses no sign-in, whatever value it carried (a signed link to a public file, say).
  if (
    edges.length > 0 &&
    isAuthBoundaryTerminalLabel(callerClass) &&
    admissions.at(-1)!.kind !== 'anon'
  )
    return refused(
      'chain_signed_in_terminal',
      `${callerClass} needs a caller without a session, and ${hops.at(-1)!.actorPersona} sent the last hop`,
    )
  const attackerIds = new Set(
    hops.filter((_, i) => admissions[i]!.kind !== 'anon').map(ex => ex.actorPersona),
  )
  // P5C: every hop and decoy on the live target, or every one of them on ONE probe fork.
  const controlIds = [...edges.map(e => String(e.ablation)), ...forgedControlIds]
  const forkSplit = chainForkScopeRefusalOf(
    state.fork.scopes,
    hops.map(h => h.exchangeId),
    controlIds,
  )
  if (forkSplit !== null) return refused('chain_fork_scope_split', forkSplit)
  const firstStep = hops.length + (pivot === null ? 0 : 1)
  const ports = chainPlaneBindPortsOf(core, state)
  const projected = planeProjectionOf({ state, chain, ports, firstStep })
  if (projected.kind === 'refused') return refused(projected.code, projected.detail)
  const planes = projected.planes
  const receipt = compositeReceiptOf(
    state,
    callerClass,
    chain,
    cryptoEdges,
    forgedControlIds,
    pivot,
    planes,
  )
  const decoyIds = new Set(controlIds)
  const acceptedWrites = new Set(state.exchanges.filter(isAcceptedWrite).map(ex => ex.exchangeId))
  const custodyArms = edges.map(e => ({
    producer: e.producer.exchangeId,
    decoy: String(e.ablation),
    consumer: e.consumer.exchangeId,
  }))
  // `chainForkScopeRefusalOf` proved one universe for every hop and decoy, so the first hop's fork is the chain's.
  const forkId = state.fork.scopes.find(s => s.exchangeId === hops[0]?.exchangeId)?.forkId ?? null
  const correlations = new Map<string, string[]>()
  const correlate = (id: string, cid: string) =>
    correlations.set(id, [...(correlations.get(id) ?? []), cid])
  if (pivot !== null) correlate(hops[pivot.sourceStep]!.exchangeId, pivot.digest)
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
  if (res.composite === undefined) return refused('chain_kernel_unjudged', res.reason)
  const judged: CompositeReceiptVerification = {
    ...res.composite,
    confirmed: res.confirmed && res.composite.confirmed,
  }
  if (
    judged.confirmed &&
    edges.length > 0 &&
    resolveTerminalContract(callerClass) === 'access_control' &&
    !isCrossPrincipalTerminal(core, state, scoped, chain)
  )
    return refused(
      'chain_terminal_boundary_unproven',
      "the last answer holds no other tenant's data and no canary planted as another user, so the value it needed may " +
        'be a public key; end the chain on a read of a record another user owns',
    )
  const grade = compositeGradeOf(core, runLog, {
    ...{ state, hops, edges, pivot },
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
  const { receipt, verification } = settlement
  if (!verification.confirmed) return singleHop
  const record = Object.freeze({
    vulnClass: verification.terminalVulnClass,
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
    confirmed: verification.confirmed,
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
  r.confirmed ? r : withHintLine(r, line)

/** One caller class's judgment of the round chain (counted; only `settled` may confirm the round). */
type ChainClassJudgment =
  | { readonly kind: 'refused'; readonly code: ChainReceiptRefusalCode; readonly line: string }
  | { readonly kind: 'unsettled'; readonly line: string }
  | { readonly kind: 'settled'; readonly settlement: ChainReceiptSettlement }

/** Judge the round chain under one caller class through the kernel composite verifier. */
function judgeChainUnder(
  core: ProveHostCore,
  state: RoundState,
  chain: WireChain,
  caller: ChainCallerClass,
): ChainClassJudgment {
  const count = (name: string) => core.onCounter?.(name, 1)
  const { oracle, kernelClass } = caller
  const outcome = settleWireChain(core, state, chain, kernelClass)
  if (outcome.kind === 'refused') {
    count(`${CHAIN_RECEIPT_REFUSED_COUNTER}.${outcome.code}`)
    const { code, detail } = outcome
    return { kind: 'refused', code, line: `chain receipt refused: ${code} (${detail})` }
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
 * The round result after composite settlement of its `chain`. A kernel-confirmed composite whose verified terminal class IS the caller's kernel class settles the round as a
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
  chain: WireChain,
): RoundExecutionResult {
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
      // The kernel confirmed a class refused for its boundary too, so the round still stands on no one class.
      const isBoundaryOpen = judged.some(
        ({ j }) => j.kind === 'refused' && j.code === 'chain_terminal_boundary_unproven',
      )
      const only = settled.length === 1 && !isBoundaryOpen ? settled[0]! : null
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
