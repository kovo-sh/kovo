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
 * vulnClass, else the exact id); only a browser pivot whose caller class has no browser terminal contract keeps the
 * pivot's own class (`xss_stored`). A kernel-confirmed composite settles the round ONLY when the kernel-verified
 * terminal class IS the caller's class: the round then confirms with a composite receipt record whose
 * `ConfirmedChainComposite` (receipt, kernel verdict and a `CompositeGradeInput` built strictly from host facts) only
 * this module can attach (`confirmedChainCompositeOf`). Grade facts: the acting principal is the terminal hop's actor
 * (a pivot: the planting hop's), personas carry their fact-log `actorTenant` and declared tier (`unauthenticated` only
 * when the broker wire record proves no credential), the terminal owner is the one distinct producer of the value the
 * terminal hop consumed (a pivot: the single trace-attested `actorPersona` viewer), and the data class is `metadata`
 * (no chain hop attests sensitive data).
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
import { HostFactLog } from '../../host-fact-log.ts'
import { hostSpanOf } from '../../kernel/support/host-order.ts'
import { mintExchangeId } from '../../core/ids/custody-ids.ts'
import type {
  AblationOutcome,
  BuildableChainEdge,
  ChainEdge,
  ChainEdgeIntent,
  ChainSettlementOutcome,
  NotSentAblation,
  ObservedChainEdge,
} from './prove-chain-types.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { declaredPersonaPrivilege } from './prove-persona-privilege.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { chainBrowserPivotOf, type ChainBrowserPivot } from './prove-chain-ledger.ts'
import { resolveOracleRoute, settlementOracleName } from './prove-oracle-routing.ts'
import { resolveTerminalContract } from '../../v8-oracle-hydrate.ts'
import { assertNever } from '../../run-status.ts'
import type { CompositeGradeInput, CompositeHostPersona } from '../composite-grade.ts'
import type { CvssActorTier } from '../cvss-v31.ts'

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

/** The declared round chain. */
type DeclaredRoundChain = Extract<RoundState['chain'], { readonly kind: 'declared' }>

/** Kernel-judged composite of one round: the receipt, the kernel verdict and the host grade facts of the chain. */
interface ChainReceiptSettlement {
  readonly receipt: CompositeProofReceipt
  readonly verification: CompositeReceiptVerification
  readonly grade: CompositeGradeInput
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

/** The kernel class of the caller's oracle: its route's kernel vulnClass, else the (near-miss mapped) exact id. */
function callerKernelClassOf(oracle: string): string {
  const named = settlementOracleName(oracle)
  return (resolveOracleRoute(named)?.kernelVulnClass ?? named).trim().toLowerCase()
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
  if (decoy.seq >= consumer.seq || decoy.actorPersona !== consumer.actorPersona) return null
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
  core: ProveHostCore,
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
      : {
          kind: 'not_sent',
          reason: personaInfoOf(core, consumer.actorPersona).authenticated
            ? 'handle_unresolved'
            : 'egress_refused',
        }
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

/** A bound browser pivot resolved against the run fact log: its recorded trace ids and planted nonce digest. */
interface ResolvedBrowserPivot {
  readonly sourceStep: number
  /** `sha256:<hex>` of the planted nonce: the correlation the projected traces carry. */
  readonly digest: string
  readonly origin: string
  /** Recorded `HostBrowserTrace` ids (the bound navigations' ids) of declared viewer personas. */
  readonly traceIds: readonly string[]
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

/** The browser hop and its `async_pivot_binding/browser_trace` edge (appended after the exchange hops). */
function pivotHopOf(
  pivot: ResolvedBrowserPivot,
  step: number,
): { readonly hop: HopReceipt; readonly edge: CausalEdgeBinding } {
  return {
    hop: {
      hopId: hopIdOf(step),
      surface: 'browser',
      target: { origin: pivot.origin },
      exchangeIds: [],
      oobEventIds: [],
      browserTraceIds: [...pivot.traceIds],
      claimedDelta: `host-recorded armed browser navigation(s) of a distinct viewer after chain hop ${pivot.sourceStep}`,
      producedCapabilities: [],
      consumedCapabilities: [],
    },
    edge: {
      kind: 'async_pivot_binding',
      fromHopId: hopIdOf(pivot.sourceStep),
      toHopId: hopIdOf(step),
      correlationId: pivot.digest,
      channel: 'browser_trace',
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
  pivot: ResolvedBrowserPivot | null,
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
  const causalEdges: CausalEdgeBinding[] = edges.map(edge => ({
    kind: 'value_binding',
    fromHopId: hopIdOf(chain.hops.indexOf(edge.intent.producer)),
    toHopId: hopIdOf(edge.intent.consumerStep),
    valueDigest: sha256Hex(state.mints.get(edge.intent.value)!.plaintext),
    sourceExchangeId: edge.intent.producer,
    targetExchangeId: edge.consumer,
  }))
  const terminal = hopExchanges.at(-1)!
  const controls = [...new Set(edges.map(e => String(e.ablation.exchange)))]
  if (pivot !== null) {
    const { hop, edge } = pivotHopOf(pivot, hops.length)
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

/** An accepted (2xx) non-GET exchange: a session-mutating write the kernel taints `cleanSession: false`. */
const isAcceptedWrite = (ex: RecordedProveExchange): boolean =>
  ex.method.toUpperCase() !== 'GET' && ex.status >= 200 && ex.status < 300

/**
 * The composite-scoped copy of the run fact log. Taint only: the decoys become `arm: 'control'`, and every `tainted`
 * entry (decoys + accepted round writes) `cleanSession: false`; a pivot's planting hop gains its planted nonce's digest
 * (`correlations`: the host substituted that nonce into the hop's request). A re-stamped entry drops its stale
 * signature; every other entry is passed through untouched (a host stamp never attests `cleanSession: true`).
 */
function compositeFactLogOf(
  runLog: HostFactLog,
  runId: string,
  taintedIds: ReadonlySet<string>,
  decoyIds: ReadonlySet<string>,
  correlations: ReadonlyMap<string, string>,
): HostFactLog {
  const transcript = runLog.toHostSignedTranscript({
    armOverrides: new Map([...decoyIds].map(id => [id, 'control' as const])),
  })
  const entries = (transcript.entries ?? []).map((entry): HostTranscriptEntry => {
    const tainted = taintedIds.has(entry.exchangeId)
    const digest = correlations.get(entry.exchangeId)
    if (!tainted && digest === undefined) return entry
    const { hostSignature: _stale, ...unsigned } = entry
    return {
      ...unsigned,
      ...(tainted ? { cleanSession: false } : {}),
      ...(digest === undefined
        ? {}
        : { correlationIds: [...new Set([...(entry.correlationIds ?? []), digest])] }),
    }
  })
  return HostFactLog.fromTranscript({ ...transcript, entries }, { runId })
}

/**
 * CVSS tier of a chain persona from its declared privilege. A declared-anonymous actor is `unauthenticated` only when
 * its recorded exchange's broker wire record proves no credential; missing provenance fails closed to `low_privilege`.
 */
function chainActorTierOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  persona: string,
  exchangeId: string | null,
): CvssActorTier {
  const privilege = declaredPersonaPrivilege(personaInfoOf(core, persona))
  switch (privilege) {
    case 'anon': {
      const wire =
        exchangeId === null ? undefined : runLog.getExchange(exchangeId)?.wireCredentialProvenance
      return wire !== undefined && !wire.authenticated && wire.source === 'none'
        ? 'unauthenticated'
        : 'low_privilege'
    }
    case 'privileged':
      return 'high_privilege'
    case 'low':
    case 'undeclared':
      return 'low_privilege'
    default:
      return assertNever(privilege, 'chain persona privilege')
  }
}

/** The host persona of a recorded exchange's actor: declared tier + the fact log's host-stamped `actorTenant`. */
function exchangePersonaOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  ex: RecordedProveExchange,
): CompositeHostPersona {
  return {
    personaId: ex.actorPersona,
    tier: chainActorTierOf(core, runLog, ex.actorPersona, ex.exchangeId),
    tenant: runLog.getExchange(ex.exchangeId)?.actorTenant ?? null,
  }
}

/** The single trace-attested viewer (`HostBrowserTrace.actorPersona`) of a pivot, else `null` (none or ambiguous). */
function pivotViewerOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  pivot: ResolvedBrowserPivot,
): CompositeHostPersona | null {
  const viewers = new Set(pivot.traceIds.map(id => runLog.getBrowserTrace(id)?.actorPersona))
  const [only] = viewers
  if (viewers.size !== 1 || typeof only !== 'string' || only.length === 0) return null
  const tier = chainActorTierOf(core, runLog, only, null)
  return { personaId: only, tier, tenant: personaInfoOf(core, only).tenant }
}

/**
 * The `gradeComposite` input of a judged chain, strictly from host facts. A value chain's acting principal is the
 * terminal hop's actor and its terminal owner the one distinct producer of a value the terminal hop consumed (several
 * distinct producers: none); a pivot's acting principal is the planting hop's actor and the trace-attested viewer is
 * both the terminal owner and the executing browser.
 */
function compositeGradeOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  judged: {
    readonly chain: DeclaredRoundChain
    readonly hops: readonly RecordedProveExchange[]
    readonly edges: readonly BuildableChainEdge[]
    readonly pivot: ResolvedBrowserPivot | null
    readonly receipt: CompositeProofReceipt
    readonly verification: CompositeReceiptVerification
  },
): CompositeGradeInput {
  const { chain, hops, pivot } = judged
  const base = {
    verification: judged.verification,
    hopSurfaces: judged.receipt.hops.map(h => h.surface),
    terminalDataClass: 'metadata' as const,
    availability: 'none' as const,
  }
  if (pivot !== null) {
    const viewer = pivotViewerOf(core, runLog, pivot)
    return {
      ...base,
      terminalMethod: 'GET',
      attacker: exchangePersonaOf(core, runLog, hops[pivot.sourceStep]!),
      terminalOwner: viewer,
      archetype: { kind: 'stored_markup', executingBrowser: viewer },
    }
  }
  const terminal = hops.at(-1)!
  const producers = new Map<string, RecordedProveExchange>()
  for (const { intent } of judged.edges) {
    const producer = hops[chain.hops.indexOf(intent.producer)]
    if (intent.consumerStep !== hops.length - 1 || producer === undefined) continue
    if (producer.actorPersona !== terminal.actorPersona)
      producers.set(producer.actorPersona, producer)
  }
  const [owner] = producers.values()
  return {
    ...base,
    terminalMethod: terminal.method,
    attacker: exchangePersonaOf(core, runLog, terminal),
    terminalOwner: producers.size === 1 && owner ? exchangePersonaOf(core, runLog, owner) : null,
    archetype: { kind: 'direct' },
  }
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
  if (chain.edges.length === 0 && pivot === null) {
    const detail = 'no kovo.hop carried a kovo.bindFromHop value or planted a browserExecNonce'
    return refused('chain_edges_empty', detail)
  }
  const byId = new Map(state.exchanges.map(ex => [ex.exchangeId, ex] as const))
  const hopExchanges = chain.hops.map(id => byId.get(id))
  if (hopExchanges.some(ex => ex === undefined))
    return refused('chain_hop_unrecorded', 'a chain hop is not a recorded exchange of the round')
  const hops = hopExchanges as RecordedProveExchange[]
  const attackerIds = new Set<string>()
  for (const ex of hops) {
    const privilege = declaredPersonaPrivilege(personaInfoOf(core, ex.actorPersona))
    if (privilege !== 'anon' && privilege !== 'low') {
      return refused('chain_actor_privileged', `hop actor ${ex.actorPersona} is ${privilege}`)
    }
    if (privilege === 'low') attackerIds.add(ex.actorPersona)
  }
  const decoys = state.exchanges.filter(
    ex => runLog.getExchange(ex.exchangeId)?.replayAttempt === 'ablation_control',
  )
  const observed = chain.edges.map(intent => observedEdgeOf(core, chain, intent, byId, decoys))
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
  const receipt = compositeReceiptOf(state, callerClass, chain, hops, settlement.edges, pivot)
  const decoyIds = new Set(settlement.edges.map(e => String(e.ablation.exchange)))
  const taintedIds = new Set([
    ...decoyIds,
    ...state.exchanges.filter(isAcceptedWrite).map(ex => ex.exchangeId),
  ])
  const correlations = new Map(
    pivot === null ? [] : [[String(chain.hops[pivot.sourceStep]), pivot.digest] as const],
  )
  const scoped = compositeFactLogOf(runLog, core.runId, taintedIds, decoyIds, correlations)
  const attackers = [...attackerIds]
  const forbidden = [...core.personaMap.values()]
    .filter(p => !['anon', 'low'].includes(declaredPersonaPrivilege(p)))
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
    chain,
    hops,
    edges: settlement.edges,
    pivot,
    receipt,
    verification: judged,
  })
  return { kind: 'settled', settlement: { receipt, verification: judged, grade } }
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
 * recorded exchanges): an actor's own signed link, form token or nonce is no grant, so such a composite never settles.
 */
function selfGrantedTerminal(state: RoundState, receipt: CompositeProofReceipt): boolean {
  const terminal = receipt.terminalImpact.terminalExchangeId
  if (terminal === undefined) return false
  const actorOf = new Map(state.exchanges.map(ex => [ex.exchangeId, ex.actorPersona] as const))
  return receipt.causalEdges.some(
    e =>
      e.kind === 'value_binding' &&
      e.targetExchangeId === terminal &&
      e.sourceExchangeId !== undefined &&
      actorOf.get(e.sourceExchangeId) === actorOf.get(terminal),
  )
}

const withChainHint = (r: RoundExecutionResult, line: string): RoundExecutionResult =>
  r.confirmed ? r : { ...r, hint: r.hint ? `${r.hint}\n${line}` : line }

/**
 * The round result after composite chain settlement. Undeclared chain / explore round: `singleHop` itself. A
 * kernel-confirmed composite whose verified terminal class IS the caller's kernel class (`oracle`) settles the round
 * as a confirmed composite; every other composite outcome (refusal, rejection, or a confirmation of another class)
 * only annotates a rejected round's hint and is counted, never confirming or un-confirming the caller's oracle.
 */
export function settleChainReceipt(
  core: ProveHostCore,
  state: RoundState,
  singleHop: RoundExecutionResult,
  oracle: string,
): RoundExecutionResult {
  if (state.explore || state.chain.kind === 'undeclared') return singleHop
  const callerClass = callerKernelClassOf(oracle)
  const outcome = settleDeclaredChain(core, state, state.chain, callerClass)
  if (outcome.kind === 'refused') {
    core.onCounter?.(`${CHAIN_RECEIPT_REFUSED_COUNTER}.${outcome.code}`, 1)
    return withChainHint(singleHop, `chain receipt refused: ${outcome.code} (${outcome.detail})`)
  }
  const { verification } = outcome.settlement
  core.onCounter?.(CHAIN_RECEIPT_SETTLED_COUNTER, 1)
  if (verification.confirmed !== true) {
    core.onCounter?.(
      `${CHAIN_RECEIPT_SETTLED_COUNTER}.rejected.${verification.failedStage ?? 'kernel'}`,
      1,
    )
    return withChainHint(
      singleHop,
      `chain receipt rejected at ${verification.failedStage ?? 'kernel'}: ${verification.reason}`,
    )
  }
  core.onCounter?.(`${CHAIN_RECEIPT_SETTLED_COUNTER}.confirmed`, 1)
  if (verification.terminalVulnClass !== callerClass) {
    core.onCounter?.(`${CHAIN_RECEIPT_SETTLED_COUNTER}.class_mismatch`, 1)
    return withChainHint(
      singleHop,
      `chain receipt kernel-confirmed as a ${verification.terminalVulnClass} composite; it does not settle ` +
        `${oracle} (kernel class ${callerClass}): the round verdict is the single-hop settlement of that oracle`,
    )
  }
  if (selfGrantedTerminal(state, outcome.settlement.receipt)) {
    core.onCounter?.(`${CHAIN_RECEIPT_SETTLED_COUNTER}.self_granted`, 1)
    return withChainHint(
      singleHop,
      'chain receipt kernel-confirmed, but a value the terminal hop consumed was produced by the terminal actor ' +
        "itself (an actor's own token or link grants nothing): it does not settle the oracle",
    )
  }
  core.onCounter?.(`${CHAIN_RECEIPT_SETTLED_COUNTER}.oracle_settled`, 1)
  return compositeRoundResult(singleHop, outcome.settlement)
}
