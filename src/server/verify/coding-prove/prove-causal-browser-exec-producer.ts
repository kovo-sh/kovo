/**
 * P2-2B-3: the host producer of the id-addressed `browser_exec` causal request (`layer: verify`). The host assembles a
 * `BrowserExecCausalRequest` from its own custody only, and `kernel.evaluateCausalProof` (`settleCausalProofRequest`,
 * `family: 'browser_exec'`) settles it as the self-controlled `browser_sink` leaf:
 *  - the round's sealed fact ledger (the round's recorded exchanges plus each navigation's WireTap top-level document
 *    load, every arm cited by its sealed exchange id; `documentLoad` hops carry it, never fabricated);
 *  - `direct_navigation` (reflected / DOM): the probe navigation's sealed document load is the executing frame load,
 *    the clean twin's sealed load its control;
 *  - `authorized_stored_write` (stored): the planting write's sealed exchange, the distinct viewer's sealed load, and
 *    the viewer's silent clean twin; the host-declared writer privilege rides the execution (`privileged` /
 *    `undeclared` writers are vetoed by the kernel's `browserSinkGate`, never here);
 *  - the host Playwright sink custody (`BrowserSinkCustody`): the host-minted sink nonce (`mintedByHost`: the round's
 *    own mint-ledger record), each navigation's isolated-binding witnesses, executing-context tuples, and binding
 *    counters relayed verbatim.
 * Every producer miss is a named `unarmed` reason; only the kernel settles a verdict.
 */
import type {
  BrowserBindingChannel,
  BrowserExecutionAttestation,
} from '../../boundary/browser/scoped-browser-types.ts'
import type {
  BrowserExecution,
  BrowserNavigation,
  BrowserSinkCustody,
  BrowserWriterPrivilege,
} from '../../kernel/causal/adapters/browser-exec-parity.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { BrowserExecCausalRequest, CausalProofFacadeResult } from '../../kernel/index.ts'
import type { NonceReflection } from '../../core/coverage/nonce-reflection.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  type CausalArming,
  causalMissRejection,
  type CausalProofMiss,
  unarmed,
} from './causal/producer-kit.ts'
import { hostMsLedger } from './prove-causal-blind-exec-producer.ts'
import { type BrowserArmReceiptOf, NO_BROWSER_RECEIPT } from './prove-diff.ts'
import { hostVisitFactExchange, roundFactExchanges } from './prove-fact-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  type CleanTwinFiredGapFacts,
  type ProbeSilenceFacts,
  type StoredTwinParityDrift,
  withRejectFacts,
} from './prove-reject-facts-types.ts'
import { BINDING_NOT_INVOKED } from '../leads/reject-lattice.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type {
  BrowserAttestationRecord,
  RoundExecutionResult,
  RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode } from './prove-terminal-evidence.ts'
import type { ConfirmedRoundReceipt } from './settlement-result.ts'

/** The browser-execution classes the causal `browser_exec` family settles. */
export type BrowserExecVulnClass = 'xss_stored' | 'xss_reflected' | 'xss_dom'
const VULN_CLASSES: readonly string[] = ['xss_stored', 'xss_reflected', 'xss_dom']

/** The judged class as a settled browser-execution class (`null`: any other claim, never guessed). */
export const browserExecVulnClassOf = (judged: string): BrowserExecVulnClass | null =>
  VULN_CLASSES.includes(judged) ? (judged as BrowserExecVulnClass) : null

/** One host-driven navigation observed through the `HostExecutionAttestor` isolated sink binding. */
export interface CausalAttestedNavigation {
  readonly navigationId: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  /** The `HostExecutionAttestor` install receipt read `attached` before any page script ran. */
  readonly bindingInstalled: boolean
  /** Host-computed: the navigation request itself (URL incl. fragment, body, headers) carried the sink nonce. */
  readonly carriesNonce: boolean
  /** Every URL the navigation committed, fragments included ({@link BrowserAttestationRecord.committedUrls}). */
  readonly committedUrls: BrowserAttestationRecord['committedUrls']
  /**
   * `HostExecutionAttestor.snapshot()` taken when the navigation settled, re-derived from its record: refused armed-nonce
   * calls are not split out there, so every rejected call counts as an invocation ({@link invokingCalls}).
   */
  readonly attestation: Omit<BrowserExecutionAttestation, 'armedNonceRefused'>
  /** The sealed exchange id of the navigation's WireTap top-level document load (`null`: none recorded). */
  readonly frameLoad: string | null
}

/** The planting write of a stored execution and its host-declared writer privilege. */
export interface BrowserExecCausalWrite {
  readonly exchangeId: string
  readonly writer: BrowserWriterPrivilege
}

/** Everything the host recorded for one judged browser-execution pair (every field host-recorded or host-minted). */
export interface BrowserExecCausalHostRound {
  readonly vulnClass: BrowserExecVulnClass
  /** The round's host-minted sink nonce (its own `browserExecNonces` record: never script-supplied). */
  readonly nonce: string
  readonly probe: CausalAttestedNavigation
  readonly twin: CausalAttestedNavigation | null
  /** The stored execution's planting write (`null`: none recorded). */
  readonly write: BrowserExecCausalWrite | null
  /** The round's sealed fact ledger (recorded exchanges plus the navigations' document loads). */
  readonly ledger: readonly RawFactExchangeInput[]
}

export type BrowserExecCausalUnarmedReason =
  | 'clean_twin_missing'
  | 'probe_load_unsealed'
  | 'twin_load_unsealed'
  | 'stored_write_missing'
  | 'stored_write_unrecorded'

/** The arming of one judged pair: a named producer miss, or the kernel request. */
export type BrowserExecCausalArming = CausalArming<
  BrowserExecCausalUnarmedReason,
  BrowserExecCausalRequest
>

/**
 * C94 M1 quiesce breach: the navigation saw a call presenting another armed nonce of the run that was NOT settled
 * strictly before the navigation started (still in flight, or settled during it). Concurrent custody cannot be told
 * apart from the page under test, so such a clean twin fails closed (`browser_exec_twin_quiesce_breach`).
 */
export function quiesceBreached(
  nav: Pick<CausalAttestedNavigation, 'startedAtMs'> & {
    readonly attestation: Pick<BrowserExecutionAttestation, 'priorNonceCalls'>
  },
): boolean {
  const p = nav.attestation.priorNonceCalls
  return p.unsettled > 0 || (p.latestSettledAtMs !== null && p.latestSettledAtMs >= nav.startedAtMs)
}

/**
 * Binding calls that mark the binding invoked: every verified and rejected call, plus prior-round nonce calls unless
 * each one's nonce settled strictly before the navigation started (a stored variant input of an earlier round, not a page
 * script; exempt so it cannot poison a later round's clean twin).
 */
function invokingCalls(nav: CausalAttestedNavigation): number {
  const a = nav.attestation
  const prior = a.priorNonceCalls
  const exempt = quiesceBreached(nav) ? 0 : prior.settled
  return a.callbackCount + a.rejectedAttempts + prior.settled + prior.unsettled - exempt
}

/**
 * The kernel's default-tier sink nonce floor (`browserSinkGate`): a sink nonce this long is full-entropy, judged on its
 * `isolated_binding` channel; a shorter one is a compact nonce admitted only on the alias channel. Drift fails closed
 * either way (the gate rejects a witness on the other channel), never confirms.
 */
const FULL_ENTROPY_NONCE_CHARS = 22

/**
 * Kernel witness channel of one host-verified callback. The run's collision-checked 2-char alias is the same attestor
 * presenting the same nonce: with a full-entropy sink nonce (every production mint) its call is an `isolated_binding`
 * witness exactly as the long binding's; only a compact nonce rides `isolated_short_binding`.
 */
function witnessChannelOf(channel: BrowserBindingChannel, nonce: string): BrowserBindingChannel {
  switch (channel) {
    case 'isolated_binding':
      return channel
    case 'isolated_short_binding':
      return nonce.length >= FULL_ENTROPY_NONCE_CHARS ? 'isolated_binding' : channel
    default:
      return assertNever(channel)
  }
}

/**
 * Sink navigation of an attested visit on its sealed document load. Every host-verified callback becomes a witness on
 * its channel carrying the attestor's own nonce; every verified callback's `(frameUrl, runtimeOrigin)` tuple is relayed
 * verbatim (tuples the attestor ceiling dropped, or a snapshot without tuples, stay counted in `omitted`).
 */
function sinkNavigationOf(
  nav: CausalAttestedNavigation,
  frameLoad: string,
  nonce: string,
): BrowserNavigation {
  const a = nav.attestation
  const callbacks = a.callbacks ?? []
  const witnessed = a.verified && a.callbackCount > 0
  return {
    navigationId: nav.navigationId,
    frameLoad,
    startedAtMs: nav.startedAtMs,
    endedAtMs: nav.endedAtMs,
    bindingInstalled: nav.bindingInstalled,
    bindingInvoked: invokingCalls(nav) > 0,
    carriesNonce: nav.carriesNonce,
    committedUrls: nav.committedUrls,
    witnesses: witnessed
      ? callbacks.map(c => ({
          context: witnessChannelOf(c.channel, nonce),
          nonce: a.nonce,
          origin: c.runtimeOrigin ?? '',
          navigationId: nav.navigationId,
          observedAtMs: c.attestedAt,
        }))
      : [],
    executingContexts: {
      tuples: callbacks.map(c => ({ frameUrl: c.frameUrl, runtimeOrigin: c.runtimeOrigin })),
      omitted: a.callbackCount - callbacks.length,
    },
  }
}

/** The sealed ledger row a navigation's document load names (`null`: no load, or the ledger never sealed it). */
function sealedLoad(
  ledger: ReadonlySet<string>,
  nav: CausalAttestedNavigation | null,
): string | null {
  return nav?.frameLoad != null && ledger.has(nav.frameLoad) ? nav.frameLoad : null
}

/** Builds one judged pair's `browser_exec` causal request from host custody alone (pure). */
export function buildBrowserExecCausalRequest(
  round: BrowserExecCausalHostRound,
): BrowserExecCausalArming {
  const sealed = new Set(round.ledger.map(r => r.exchangeId))
  const { probe, twin, nonce, write } = round
  const probeLoad = sealedLoad(sealed, probe)
  if (probeLoad === null) return unarmed('probe_load_unsealed')
  if (twin === null) return unarmed('clean_twin_missing')
  const twinLoad = sealedLoad(sealed, twin)
  if (twinLoad === null) return unarmed('twin_load_unsealed')
  const custody = (execution: BrowserExecution): BrowserSinkCustody => ({
    mint: { nonce, mintedByHost: true },
    execution,
    probe: sinkNavigationOf(probe, probeLoad, nonce),
    twin: sinkNavigationOf(twin, twinLoad, nonce),
  })
  const cited = { family: 'browser_exec', ledger: round.ledger, premises: [] } as const
  const arms = { probe: probeLoad, controlTwin: twinLoad }
  switch (round.vulnClass) {
    case 'xss_reflected':
    case 'xss_dom': {
      const sinkCustody = custody({ kind: round.vulnClass === 'xss_dom' ? 'dom' : 'reflected' })
      const request = { ...cited, delivery: 'direct_navigation', ...arms, sinkCustody } as const
      return { kind: 'armed', request }
    }
    case 'xss_stored': {
      if (write === null) return unarmed('stored_write_missing')
      if (!sealed.has(write.exchangeId)) return unarmed('stored_write_unrecorded')
      const sinkCustody = custody({ kind: 'stored', writer: write.writer })
      const delivery = 'authorized_stored_write'
      const request = { ...cited, delivery, write: write.exchangeId, ...arms, sinkCustody } as const
      return { kind: 'armed', request }
    }
    default:
      return assertNever(round.vulnClass)
  }
}

/**
 * The receipt of a round's browser-execution arms (`none`: the round minted no sink nonce, or the arm sent anything
 * else). The nonce's ONE planting write, beside page hops that render it, is the arm's request; page visits alone are
 * their first page read, the document. A page's own write that carries no nonce (an app POSTing while it hydrates) is
 * background and names nothing. A second nonce-carrying write, or any script request beside the plant or the visit,
 * stays with the causal slot resolver.
 */
export function browserExecArmReceiptOf(
  state: Pick<RoundState, 'browserExecNonces'>,
): BrowserArmReceiptOf {
  return (recorded, pageHopIds) => {
    const nonces = new Set(state.browserExecNonces.map(m => m.handle))
    if (nonces.size === 0) return NO_BROWSER_RECEIPT
    const isPlant = (e: RecordedProveExchange): boolean =>
      !isReplaySafeReadMethod(e.method) && e.usedHandles.some(h => nonces.has(h))
    const rest = recorded.filter(e => !pageHopIds.has(e.exchangeId) || isPlant(e))
    const [write, ...others] = rest
    if (write === undefined) {
      const exchange = recorded.find(e => isReplaySafeReadMethod(e.method))
      return exchange === undefined ? NO_BROWSER_RECEIPT : { kind: 'visit', exchange }
    }
    return others.length === 0 && isPlant(write)
      ? { kind: 'plant', exchange: write }
      : NO_BROWSER_RECEIPT
  }
}

/**
 * Host facts of a clean twin whose binding fired: the control's sealed document load, whether it followed the planting
 * write, and whether it loaded the probe's own document. `null`: the twin stayed silent (or its load was never sealed).
 */
export function cleanTwinFiredGapOf(
  round: Pick<BrowserExecCausalHostRound, 'probe' | 'twin' | 'write' | 'ledger'>,
): CleanTwinFiredGapFacts | null {
  const { probe, twin, write, ledger } = round
  if (twin === null || twin.attestation.callbackCount === 0) return null
  const rowOf = (id: string | null) => ledger.find(r => r.exchangeId === id)
  const urlOf = (r: RawFactExchangeInput | undefined) =>
    r === undefined ? null : `${r.origin ?? ''}${r.pathAndQuery ?? r.route ?? ''}`
  const [control, probed] = [rowOf(twin.frameLoad), rowOf(probe.frameLoad)]
  const controlUrl = urlOf(control)
  if (control === undefined || controlUrl === null) return null
  const planted = rowOf(write?.exchangeId ?? null)
  return {
    kind: 'clean_twin_fired_gap',
    controlUrl,
    controlSeq: control.seq,
    afterWrite: planted !== undefined && planted.seq < control.seq,
    sameRecord: controlUrl === urlOf(probed),
  }
}

/** The sealed exchange id of a recorded navigation's WireTap top-level document load (`null`: none recorded). */
export const sealedDocumentLoadOf = (rec: BrowserAttestationRecord): string | null =>
  rec.documentLoad?.hops.at(-1)?.exchangeId ?? null

/** The round's sealed causal custody: its fact ledger (every cited document load included). */
export interface BrowserExecCausalPort {
  /** The round's ledger rows plus each judged navigation's sealed document load, in host order (never fabricated). */
  readonly ledgerOf: (
    state: RoundState,
    navigations: readonly BrowserAttestationRecord[],
  ) => readonly RawFactExchangeInput[]
}

/**
 * The prove host's causal custody: the round's recorded exchanges and each navigation's WireTap document load, read off
 * the run fact log (broker wire-auth custody included), ordered by fact-log `seq` and re-stamped onto each exchange's
 * host-ms window (`hostMsLedger`).
 * An unbound fact log seals nothing (the producer fails closed `probe_load_unsealed`).
 */
export function hostBrowserExecCausalPort(core: ProveHostCore): BrowserExecCausalPort {
  return {
    ledgerOf: (state, navigations) => {
      const factLog = evidenceFactLog(core.evidence)
      if (factLog === undefined) return []
      const round = roundFactExchanges(core, state)
      const own = new Set(round.map(r => r.exchangeId))
      const ids = navigations.map(sealedDocumentLoadOf).filter(id => id !== null)
      const loads = [...new Set(ids)].filter(id => !own.has(id))
      const rows = [
        ...round,
        ...loads.flatMap(id => {
          const f = factLog.getExchange(id)
          return f === undefined ? [] : [hostVisitFactExchange(f)]
        }),
      ].flatMap(r => {
        const seq = factLog.getExchange(r.exchangeId)?.seq
        return seq === undefined ? [] : [{ ...r, seq }]
      })
      rows.sort((a, b) => a.seq - b.seq)
      return hostMsLedger(rows, id => factLog.getExchangeTiming(id))
    },
  }
}

/** The kernel's typed reason of a causal `browser_exec` miss: an obligation's `need` code, else the gate / leaf reason. */
function browserExecMissReason(miss: CausalProofMiss): string {
  const u = miss.unsat
  return 'cause' in u ? u.code : u.reason
}

/** A `browser_exec` round the host finished sealing: settled before any kernel call, or its one armed kernel request. */
export type SealedBrowserExecRound =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'armed'
      readonly request: BrowserExecCausalRequest
      readonly path: string | undefined
      readonly receipt: ConfirmedRoundReceipt
      /** Raw host facts for a kernel reason (`null`: none). */
      readonly reasonFacts: (reason: string) => string | null
      /** What is wrong with the clean twin: it fired ({@link cleanTwinFiredGapOf}), or shows another route than the probe. */
      readonly twinGap: CleanTwinFiredGapFacts | StoredTwinParityDrift | null
      /** Whether the settled probe page rendered the nonce as live markup: what an uninvoked binding says of the sink. */
      readonly nonceReflection: NonceReflection
    }

/**
 * Who supplied the page a round was judged on. `script_page`: the script opened it (a manual `probe` visit or a live
 * `user.newPage()` page) and the host render sweep never ran. `host_sweep`: the sweep ran, so rendering the same pages
 * again adds nothing. `none`: no page, or a page outside the stored sweep (a cross-site message delivery).
 */
export type BrowserProbeSource = 'script_page' | 'host_sweep' | 'none'

/** A sealed round and the {@link BrowserProbeSource} of its judged page. */
export type SourcedBrowserExecRound = SealedBrowserExecRound & {
  readonly probeSource: BrowserProbeSource
}

export const sourced = (
  probeSource: BrowserProbeSource,
  round: SealedBrowserExecRound,
): SourcedBrowserExecRound => ({ ...round, probeSource })

/** The typed fact beside a `binding_not_invoked` reject (`null`: another verdict, or the host never read the markup). */
function probeSilenceOf(
  result: RoundExecutionResult,
  reflection: NonceReflection,
): ProbeSilenceFacts | null {
  return result.confirmed ||
    result.reasonCode !== BINDING_NOT_INVOKED ||
    reflection === 'unattested'
    ? null
    : { kind: 'probe_silence', renderedMarkupCarriesNonce: reflection === 'live_markup' }
}

/** Settle a sealed round (pure): its pre-kernel result, or the kernel's evaluation of its request relayed verbatim. */
export function settleSealedBrowserExec(
  sealed: SealedBrowserExecRound,
  evaluate: (
    request: BrowserExecCausalRequest,
    nonceReflection: NonceReflection,
  ) => CausalProofFacadeResult,
): RoundExecutionResult {
  switch (sealed.kind) {
    case 'settled':
      return sealed.result
    case 'armed': {
      const { path, receipt, reasonFacts, nonceReflection } = sealed
      const verdict = evaluate(sealed.request, nonceReflection)
      const result = relayBrowserExecCausal(verdict, path, receipt, reasonFacts)
      return withRejectFacts(result, sealed.twinGap ?? probeSilenceOf(result, nonceReflection))
    }
    default:
      return assertNever(sealed)
  }
}

/**
 * Relay one causal `browser_exec` evaluation verbatim: a confirmation with the host receipt, or the kernel refusal with
 * its typed reason as the machine reason code (its stage code names the failed stage), plus the raw host
 * facts recorded for that reason (`reasonFacts`; `null`: none).
 */
function relayBrowserExecCausal(
  r: CausalProofFacadeResult,
  pathTemplate: string | undefined,
  receipt: ConfirmedRoundReceipt,
  reasonFacts: (reason: string) => string | null,
): RoundExecutionResult {
  if (r.ok) {
    const oracle = { oracle: 'browser_exec', causalFamily: r.family }
    return confirmedSettlement(r.verdict, pathTemplate, r.verdict.reason, {
      ...oracle,
      ...receipt,
    })
  }
  const reason = browserExecMissReason(r)
  const rejection = causalMissRejection(pathTemplate, r, r.rejectCode)
  const facts = reasonFacts(reason)
  const hint = facts === null ? rejection.hint : `${rejection.hint}. ${facts}`
  return { ...rejection, reasonCode: machineCode(r.rejectCode, reason), hint }
}
