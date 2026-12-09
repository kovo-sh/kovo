/**
 * The seam bridge's `kernel` port (extracted from `seam-runtime-bridge.ts`, C38 W3 S8c). Every `CodingProveHost` /
 * kernel confirmation settles ONCE and persists directly through the run's `FindingSink`
 * (`swarmRuntime.persistHostConfirmedReceipt`); nothing re-settles through `verifyFinding`:
 *
 *   - `prove`          -> the shared single-hop primitive (`settleSingleHopProve`, hosted runtime parity) over the seam
 *                         fact log and the port's bound confirmation kernel; a kernel confirmation persists as a
 *                         `single_hop` host receipt. No fact log => `seam_fact_log_absent`; an unbound sink or a
 *                         receipt the sink refuses downgrades the verdict (fail closed, never a silent confirm).
 *   - `runProofScript` -> `CodingProveHost` over the seam's single-hop broker send. Host-minted boolean pairs and
 *                         expression challenges carry per-exchange custody stamps into the run fact log (the transport
 *                         binds them to the recorded exchange id); a 2-round confirmation persists as a `two_round`
 *                         host receipt under the canonical route oracle and the EXACT host-settled class (`sqli_error`,
 *                         `nosqli`, `cmdi`, ...), else the route's kernel vulnClass; an exact-id kernel class outside
 *                         the route table persists under its own id. A sink refusal downgrades the outcome. An oracle
 *                         the host cannot route stays the host's rejection (`kernel.script_unroutable` event, never
 *                         upgraded).
 *   - RBAC premises    -> the run's live role-denial ledger (`getRoleDenialWitnesses`), as the hosted adapter does.
 *   - Rejected rounds  -> the run's lead tap (structured codes + host exchange ids only), never only a counter.
 *   - Verdict events   -> every final `prove` / `runProofScript` verdict emits ONE `v9.option7.verify_result` event
 *                         (a premise-gap re-settlement reports through `verifyFinding` instead).
 *   - Premise gaps     -> the shared `prove-premise-gap.ts` bridge (hosted runtime parity): an AuthZ witness round the
 *                         host rejected ONLY for a missing role premise (`premise_gap` class: the host sees just the
 *                         live denial ledger) re-settles through `verifyFinding` (Mode A,
 *                         the round's host exchanges, probe terminal): the run's host role premises (white-box guards)
 *                         adjudicate it and its Kernel-Input Snapshot is persisted for the lead tap. A substantive
 *                         host rejection stays final and never reaches `verifyFinding` (clean twin: 0 FP).
 *   - `kovo.ws`        -> the seam's brokered WebSocket transport (`seam.v9WebSocketTransport`); a seam without one
 *                         leaves `kovo.ws` failing closed (`coding_prove.ws.unavailable`).
 *   - Prove artifacts -> a host-confirmed script that the FindingSink persisted is stored as the finding's versioned
 *                         `PersistedProveArtifact` (no minted values) via `swarmRuntime.persistProveArtifact`.
 *   - `runExploreScript` -> one zero-custody `kovo.round === 0` round on the same prove host: it never settles and never
 *                         reaches `verifyFinding` / the `FindingSink`.
 */
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
  KovoScanRuntime,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeProveInput,
  RuntimeProveResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  createCodingProveHost,
  resolveOracleRoute,
  type CodingProvePersonaInfo,
} from '../../verify/coding-prove/index.ts'
import type {
  CodingProveHostOptions,
  CodingProveRejection,
} from '../../verify/coding-prove/prove-host.ts'
import { camGuardAnchorPortOf } from '../../discovery/audit/cam-guard-anchor-verifier.ts'
import { buildPersistedProveArtifact } from '../../verify/coding-prove/prove-artifact.ts'
import { settleSingleHopProve } from '../../verify/coding-prove/prove-single-hop.ts'
import {
  bindRecordedEvidence,
  createProveHostKernel,
  NO_SESSION_JARS,
  type ProveEvidenceBinding,
} from '../../verify/coding-prove/prove-host-ports.ts'
import type { ProveExchangeStamper } from '../../verify/coding-prove/prove-exchange-custody.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { VerifyFindingArgs, VerifyFindingOutcome } from '../tools/verify-finding.ts'
import { createPremiseGapBridge, rejectionFamilyOf } from './prove-premise-gap.ts'
import type { HostConfirmedProofReceipt } from './seam-host-receipt.ts'

/** Prove-host send: single-hop + the round's abort signal + the exchange's host custody stamper. */
export type SeamProveSend = (
  persona: string,
  req: RuntimeHttpRequest,
  signal: AbortSignal,
  custody?: ProveExchangeStamper,
) => Promise<RuntimeHttpResponse>

export type SeamKernelPort = KovoScanRuntime['kernel'] & {
  listOracles(): readonly string[]
  runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
  runExploreScript(input: ExploreScriptInput): Promise<ExploreScriptOutcome>
}

/** The bridge state the kernel port reads (run id, seam, counter sink). */
export interface SeamKernelState {
  readonly runId: string
  readonly seam: V9Option7ExecutionSeam
  bump(name: string, delta?: number): void
}

type SeamVerifyFinding = (args: VerifyFindingArgs) => Promise<VerifyFindingOutcome>

/** The confirming round (round 2, else round 1) of a 2-round proof receipt. */
function confirmingRound(outcome: ProofScriptOutcome): Record<string, unknown> | null {
  for (const round of [outcome.receipt?.['round2'], outcome.receipt?.['round1']]) {
    if (round && typeof round === 'object') return round as Record<string, unknown>
  }
  return null
}

/** Exchange ids both confirming rounds cited (round 1 first, de-duplicated). */
function allRoundExchangeIds(outcome: ProofScriptOutcome): string[] {
  const ids = [outcome.receipt?.['round1'], outcome.receipt?.['round2']].flatMap(round => {
    const cited =
      round && typeof round === 'object' ? (round as Record<string, unknown>)['exchangeIds'] : null
    return Array.isArray(cited) ? cited.filter((x): x is string => typeof x === 'string') : []
  })
  return [...new Set(ids)]
}

/** A rejected proof round -> the run's lead tap (codes + host exchange ids; the tap never alters the verdict). */
function tapRoundRejection(st: SeamKernelState, r: CodingProveRejection): void {
  const tap = st.seam.swarmRuntime?.leadTap
  if (!tap || !r.probe) {
    st.bump(tap ? 'kernel.script_rejection_untargeted' : 'kernel.script_rejection_tap_unbound')
    return
  }
  const family = rejectionFamilyOf(r)
  tap.observe({
    family,
    oracle: family,
    reasonCode: r.reasonCode,
    origin: r.probe.origin,
    method: r.probe.method,
    path: r.probe.path,
    probeExchangeId: r.probe.exchangeId,
    exchangeIds: r.exchangeIds,
  })
  st.bump('kernel.script_rejection_tapped')
}

/**
 * One final seam verdict -> the run's structured verdict event (`v9.option7.verify_result`, the same secret-free
 * stream `verifyFinding` feeds), so run forensics / recall / coverage readers see every prove-host and single-hop
 * settlement. Codes and ids only (never request / response material); the event never alters the verdict.
 */
function reportSeamVerdict(
  st: SeamKernelState,
  mode: HostConfirmedProofReceipt['settlement'],
  v: {
    readonly confirmed: boolean
    readonly oracle: string
    readonly reasonCode: string | null
    readonly failedStage: string
    readonly findingId: string | null
  },
): void {
  st.seam.onEvent?.(
    'v9.option7.verify_result',
    `${v.oracle} ${v.confirmed ? 'confirmed' : 'rejected'}`,
    v.confirmed
      ? { verified: true, outcome: 'confirmed', mode, oracleId: v.oracle, findingId: v.findingId }
      : {
          verified: false,
          outcome: 'rejected',
          mode,
          oracleId: v.oracle,
          failedStage: v.failedStage,
          rejectedBy: v.reasonCode ?? 'kernel_rejected',
          reason: v.reasonCode ?? 'kernel_rejected',
        },
  )
}

/** The run FindingSink's answer to one host-confirmed receipt: its finding id, or the structured refusal code. */
type HostReceiptPersistence =
  | { readonly kind: 'persisted'; readonly findingId: string }
  | {
      readonly kind: 'refused'
      readonly reasonCode: 'host_receipt_sink_unbound' | 'host_receipt_target_unrecorded'
      readonly hint: string
    }

export function createSeamKernelPort(
  st: SeamKernelState,
  proveSend: SeamProveSend,
  allowedOrigins: readonly string[],
  personas: readonly CodingProvePersonaInfo[],
  /** C39-E4: each proof-script verdict + its decisive probe exchange (the run's coverage ledger settles on it). */
  onOutcome?: CodingProveHostOptions['onOutcome'],
): SeamKernelPort {
  // Only the white-box premise-gap bridge re-checks through `verifyFinding`; every confirmation persists directly.
  const verifyFinding: SeamVerifyFinding = st.seam.swarmRuntime!.verifyFinding!
  const ledger = st.seam.swarmRuntime?.liveRoleDenialLedger ?? null
  const wsTransport = st.seam.v9WebSocketTransport ?? null
  // The shared white-box premise-gap bridge (hosted runtime parity): AuthZ premise gaps re-settle via `verifyFinding`.
  const premiseGaps = createPremiseGapBridge({
    runId: st.runId,
    recheck: verifyFinding,
    bump: (n, d) => st.bump(n, d),
  })
  const onRejected = (r: CodingProveRejection): void => {
    tapRoundRejection(st, r)
    premiseGaps.observe(r)
  }
  // The run fact log the broker transport records every prove hop into; only ids it holds become terminal evidence.
  const factLog = st.seam.swarmRuntime?.factLog ?? null
  const recording: { send: CodingProveHostOptions['send']; evidence: ProveEvidenceBinding } =
    factLog
      ? bindRecordedEvidence(factLog, proveSend)
      : { send: proveSend, evidence: { kind: 'unbound', reason: 'seam_fact_log_absent' } }
  // The port's one bound confirmation kernel (prove-host rounds and single-hop `prove` settle on it).
  const kernel = createProveHostKernel()
  const proveHost = createCodingProveHost({
    runId: st.runId,
    targetOrigin: allowedOrigins[0]!,
    allowedOrigins,
    send: recording.send,
    personas,
    evidence: recording.evidence,
    // Round session jars live in (and are released by) the run broker.
    kernel,
    endSession: NO_SESSION_JARS,
    getRoleDenialWitnesses: ledger
      ? { kind: 'bound', witnesses: filter => ledger.witnesses(filter) }
      : { kind: 'unavailable', reason: 'seam_live_role_denial_ledger_absent' },
    guardAnchors: camGuardAnchorPortOf(st.seam.v9RepoDir ?? null, c => st.bump(c)),
    onCounter: (name, delta) => st.bump(name, delta),
    onRejected,
    sendWebsocket: wsTransport
      ? { kind: 'bound', send: wsTransport }
      : { kind: 'unavailable', reason: 'seam_websocket_transport_absent' },
    // `kovo.browser`: the run's ONE broker-proxied `ScopedBrowser` (absent => every call fails closed).
    browserPort: st.seam.browser
      ? { kind: 'bound', port: st.seam.browser }
      : { kind: 'unavailable', reason: 'seam_browser_absent' },
    // The run's canary broker: real `kovo.mint('oobCanary')` callbacks + fact-log OOB events on the receipt.
    oobCustody: st.seam.swarmRuntime?.oobCustody ?? {
      kind: 'unavailable',
      reason: 'seam_oob_broker_absent',
    },
    // No host-side `onOutcome`: the coverage tap fires on the FINAL verdict, after `FindingSink` persistence.
  })
  return {
    listOracles: () => proveHost.listOracles(),
    // Zero custody, never settled: the outcome is returned as-is (no `verifyFinding`, no `FindingSink`).
    runExploreScript: input => proveHost.runExploreScript(input),
    async prove(input: RuntimeProveInput): Promise<RuntimeProveResult> {
      st.bump('kernel.prove_calls')
      const result = settleProve(input)
      st.bump(result.confirmed ? 'kernel.confirmed' : `kernel.rejected.${result.reasonCode}`)
      reportSeamVerdict(st, 'single_hop', {
        confirmed: result.confirmed,
        oracle: result.oracle,
        reasonCode: result.reasonCode ?? null,
        failedStage: 'kernel_prove',
        findingId: result.receiptId ?? null,
      })
      return result
    },
    async runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome> {
      st.bump('kernel.prove_calls')
      const { outcome, probeExchangeId } = await proveHost.runProofScriptDecisive(input)
      // A premise-gap re-settlement reports its own verdict through `verifyFinding`; every other verdict reports here.
      const gap = premiseGaps.settle(input, outcome, probeExchangeId ?? null)
      const settled = gap
        ? await gap
        : outcome.reasonCode === 'oracle_not_routable' && !proveHost.routesOracle(input.oracle)
          ? settleUnroutableOracle(input, outcome)
          : settleProofScriptOutcome(input, outcome, probeExchangeId ?? null)
      if (!gap) {
        reportSeamVerdict(st, 'two_round', {
          confirmed: settled.confirmed,
          oracle: input.oracle,
          reasonCode: settled.reasonCode ?? null,
          failedStage: settled.failedStage ?? 'kernel_prove',
          findingId: settled.receiptId ?? null,
        })
      }
      // The host settles directly (bypassing `prove`), so only the final script verdict is counted here.
      st.bump(
        settled.confirmed
          ? 'kernel.confirmed'
          : `kernel.rejected.${settled.reasonCode ?? 'kernel_rejected'}`,
      )
      onOutcome?.(settled, probeExchangeId)
      return settled
    },
  }

  /**
   * Single-hop `kernel.prove`: the shared primitive relays the kernel's verdict over the seam fact log; a confirmation
   * persists as a `single_hop` host receipt through the run FindingSink (its finding id is the receipt id). No fact
   * log, an unbound sink or a refused receipt fails closed (downgrade), never a bridge-minted confirmation.
   */
  function settleProve(input: RuntimeProveInput): RuntimeProveResult {
    if (!factLog) {
      return { confirmed: false, oracle: String(input?.oracle), reasonCode: 'seam_fact_log_absent' }
    }
    const settled = settleSingleHopProve(
      {
        runId: st.runId,
        origin: allowedOrigins[0]!,
        factLog,
        kernel,
        isRecorded: id => factLog.getExchange(id) != null,
      },
      input,
    )
    if (settled.kind === 'rejected') return settled.result
    const { result } = settled
    const persisted = persistReceipt({
      oracle: result.oracle,
      vulnClass: settled.vulnClass,
      confirmed: result.confirmed,
      reasonCode: result.reasonCode,
      exchangeIds: settled.exchangeIds,
      probeExchangeId: null,
      ...(input.hypothesis ? { hypothesis: input.hypothesis } : {}),
      settlement: 'single_hop',
    })
    if (persisted.kind === 'refused') {
      st.bump(`kernel.prove_sink_rejected.${persisted.reasonCode}`)
      return { confirmed: false, oracle: result.oracle, reasonCode: persisted.reasonCode }
    }
    st.bump('kernel.prove_host_receipt_persisted')
    return { ...result, receiptId: persisted.findingId }
  }

  /** Hand one kernel-confirmed receipt to the run's FindingSink (the one persistence authority). */
  function persistReceipt(receipt: HostConfirmedProofReceipt): HostReceiptPersistence {
    const persist = st.seam.swarmRuntime?.persistHostConfirmedReceipt ?? null
    if (!persist) {
      const hint = `No run FindingSink can persist ${receipt.oracle}.`
      return { kind: 'refused', reasonCode: 'host_receipt_sink_unbound', hint }
    }
    const ref = persist(receipt)
    if (ref) return { kind: 'persisted', findingId: ref.findingId }
    return {
      kind: 'refused',
      reasonCode: 'host_receipt_target_unrecorded',
      hint: 'The confirmation cited no exchange recorded in the run fact log.',
    }
  }

  /**
   * The host refused to route `input.oracle`: the refusal is recorded as a structured run event (never silent) and
   * the host rejection (with its routable-oracle hint) is returned unchanged: this path never confirms.
   */
  function settleUnroutableOracle(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
  ): ProofScriptOutcome {
    st.bump('kernel.script_unroutable')
    st.seam.storage.event(
      st.runId,
      'kernel.script_unroutable',
      `Proof-script oracle ${input.oracle} is not routable`,
      { oracle: input.oracle },
    )
    return outcome
  }

  /**
   * Persist the host-confirmed script as the finding's `PersistedProveArtifact` (Gate-6 `retestProveScript` input).
   * Auxiliary to the verdict: a missing persistence port / write failure is counted, never a downgrade.
   */
  function persistProveArtifact(input: ProofScriptInput, findingId: string): void {
    const persist = st.seam.swarmRuntime?.persistProveArtifact
    if (!persist) {
      st.bump('prove_artifact.unbound')
      return
    }
    try {
      const artifact = buildPersistedProveArtifact({
        proof: input,
        targetOrigin: allowedOrigins[0]!,
        personas,
        createdAt: Date.now(),
      })
      persist(findingId, artifact)
      st.bump('prove_artifact.persisted')
    } catch (err) {
      st.bump('prove_artifact.persist_failed')
      st.seam.storage.event(
        st.runId,
        'prove_artifact.persist_failed',
        'Proof-script artifact not persisted',
        {
          findingId,
          error: err instanceof Error ? err.message : String(err),
        },
      )
    }
  }

  /**
   * The persisted identity of a host-confirmed receipt: the canonical route under the confirming round's host-settled
   * class (`sqli_error`, `nosqli`, `cmdi`, ...) else the route's kernel vulnClass; for an oracle the host itself
   * settled outside the route table (a registered v8 family or a kernel single-hop vulnClass, both matched by exact id
   * in `routesOracle`) the oracle id, which IS the kernel class. `null` only when the host cannot route the oracle.
   */
  function hostReceiptIdentity(
    oracle: string,
    outcome: ProofScriptOutcome,
  ): { oracle: string; vulnClass: string } | null {
    const route = resolveOracleRoute(oracle)
    if (route) {
      const settled = confirmingRound(outcome)?.['vulnClass']
      const vulnClass = typeof settled === 'string' && settled ? settled : route.kernelVulnClass
      return { oracle: route.canonical, vulnClass }
    }
    return proveHost.routesOracle(oracle) ? { oracle, vulnClass: oracle } : null
  }

  /**
   * The prove host kernel already confirmed both isolated rounds over host-recorded exchanges, so its receipt
   * persists directly through the run's FindingSink (no re-settlement). An unroutable oracle, an unbound port or a
   * receipt whose exchanges are absent from the run fact log fails closed (downgrade), never a silent confirm.
   */
  function settleProofScriptOutcome(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    probeExchangeId: string | null,
  ): ProofScriptOutcome {
    if (!outcome.confirmed) return outcome
    const identity = hostReceiptIdentity(input.oracle, outcome)
    if (!identity) {
      st.bump('kernel.script_sink_rejected.oracle_not_routable')
      const hint = `No run FindingSink can persist ${input.oracle}.`
      return sinkRejected(input, outcome, 'oracle_not_routable', hint)
    }
    const persisted = persistReceipt({
      ...identity,
      confirmed: outcome.confirmed,
      reasonCode: outcome.reasonCode ?? 'kernel_confirmed',
      exchangeIds: allRoundExchangeIds(outcome),
      probeExchangeId,
      ...(input.hypothesis ? { hypothesis: input.hypothesis } : {}),
      settlement: 'two_round',
    })
    if (persisted.kind === 'refused') {
      st.bump(`kernel.script_sink_rejected.${persisted.reasonCode}`)
      return sinkRejected(input, outcome, persisted.reasonCode, persisted.hint)
    }
    st.bump('kernel.script_host_receipt_persisted')
    persistProveArtifact(input, persisted.findingId)
    return { ...outcome, receiptId: persisted.findingId }
  }

  function sinkRejected(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    reasonCode: string,
    hint: string,
  ): ProofScriptOutcome {
    return {
      confirmed: false,
      oracle: input.oracle,
      round: outcome.round,
      ...(outcome.pathTemplate !== undefined ? { pathTemplate: outcome.pathTemplate } : {}),
      failedStage: 'finding_sink_settlement',
      reasonCode,
      hint,
    }
  }
}
