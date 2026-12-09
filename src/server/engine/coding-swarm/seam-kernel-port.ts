/**
 * The seam bridge's `kernel` port (extracted from `seam-runtime-bridge.ts`, C38 W3 S8c):
 *
 *   - `prove`          -> `seam.swarmRuntime.verifyFinding` (live kernel settlement + run `FindingSink`).
 *   - `runProofScript` -> `CodingProveHost` over the seam's single-hop broker send. Host-minted boolean pairs and
 *                         expression challenges carry per-exchange custody stamps into the run fact log (the transport
 *                         binds them to the recorded exchange id), so a 2-round confirmation re-settles through
 *                         `verifyFinding` custody under the EXACT host-settled class (`sqli_error`, `nosqli`, `cmdi`,
 *                         ...); a sink rejection downgrades the outcome (fail closed). An oracle the host
 *                         cannot route settles its identity through `verifyFinding` (the ONE oracle-identity gate,
 *                         shared with `prove`), so the run's verify ledger records `unknown_oracle`; never upgraded.
 *   - RBAC premises    -> the run's live role-denial ledger (`getRoleDenialWitnesses`), as the hosted adapter does.
 *   - Rejected rounds  -> the run's lead tap (structured codes + host exchange ids only), never only a counter.
 *   - Premise gaps     -> an AuthZ witness round the host rejected ONLY for a missing role premise (`premise_gap`
 *                         class: the host sees just the live denial ledger) re-settles through `verifyFinding` (Mode A,
 *                         the round's host exchanges, probe terminal): the run's host role premises (white-box guards)
 *                         adjudicate it and its Kernel-Input Snapshot is persisted for the lead tap. A substantive
 *                         host rejection stays final and never reaches `verifyFinding` (clean twin: 0 FP).
 *   - `kovo.ws`        -> the seam's brokered WebSocket transport (`seam.v9WebSocketTransport`); a seam without one
 *                         leaves `kovo.ws` failing closed (`coding_prove.ws.unavailable`).
 *   - Host receipts   -> a confirmed class no `verify_finding` oracle re-settles (terminal `file_boundary` /
 *                         `auth_state_machine`) persists its own 2-round kernel receipt directly through the run's
 *                         FindingSink (`swarmRuntime.persistHostConfirmedReceipt`); never a `*_needs_script` downgrade.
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
  CANONICAL_PROVE_ORACLES,
  createCodingProveHost,
  resolveOracleRoute,
  type CodingProvePersonaInfo,
} from '../../verify/coding-prove/index.ts'
import type {
  CodingProveHostOptions,
  CodingProveRejection,
} from '../../verify/coding-prove/prove-host.ts'
import { buildPersistedProveArtifact } from '../../verify/coding-prove/prove-artifact.ts'
import {
  bindRecordedEvidence,
  createProveHostKernel,
  NO_SESSION_JARS,
  type ProveEvidenceBinding,
} from '../../verify/coding-prove/prove-host-ports.ts'
import type { ProveExchangeStamper } from '../../verify/coding-prove/prove-exchange-custody.ts'
import { classifyKernelRejectCode } from '../../verify/leads/reject-lattice.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import {
  ALL_VERIFY_FINDING_ORACLES,
  isAuthzVerifyFindingOracle,
  type VerifyFindingArgs,
  type VerifyFindingOutcome,
} from '../tools/verify-finding.ts'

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

/** Canonical receipt id: reordered evidence for the same verdict maps to ONE id (hosted-adapter parity). */
export function canonicalReceiptId(runId: string, refs: readonly string[]): string {
  return `${runId}:${[...refs].sort().join('+')}`
}

const VERIFY_FINDING_ORACLES: ReadonlySet<string> = new Set(ALL_VERIFY_FINDING_ORACLES)

/**
 * The `verify_finding` oracle id for an engine-facing prove oracle name. `listOracles()` advertises the prove-route
 * canonicals (`cross_tenant_read`, ...), which `verify_finding` does not know: resolve through the shared route table
 * (the route's own names first, then a sibling route with the same settlement + kernel vulnClass). An unroutable name
 * passes through unchanged so `verify_finding` fails it closed (`unknown_oracle`).
 */
function verifyFindingOracleOf(oracle: string): string {
  const given = oracle.trim()
  if (VERIFY_FINDING_ORACLES.has(given)) return given
  const route = resolveOracleRoute(given)
  if (!route) return given
  const siblings = CANONICAL_PROVE_ORACLES.map(resolveOracleRoute).filter(
    r =>
      r !== null &&
      r !== route &&
      r.settlement === route.settlement &&
      r.kernelVulnClass === route.kernelVulnClass,
  )
  for (const r of [route, ...siblings]) {
    const hit = [r!.canonical, ...r!.aliases].find(n => VERIFY_FINDING_ORACLES.has(n))
    if (hit) return hit
  }
  return given
}

function settleProveResult(
  runId: string,
  oracle: string,
  out: VerifyFindingOutcome,
): RuntimeProveResult {
  if (!out.verified) return { confirmed: false, oracle, reasonCode: out.failureCode }
  // Projects the kernel's own verdict (`verified`); the bridge never mints one.
  return {
    confirmed: out.verified,
    oracle: out.oracleId || oracle,
    reasonCode: out.reason,
    receiptId: out.findingId ?? canonicalReceiptId(runId, out.exchangeIds),
  }
}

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

/** Exchange ids the confirming round cited. */
function receiptExchangeIds(outcome: ProofScriptOutcome): string[] {
  const ids = confirmingRound(outcome)?.['exchangeIds']
  return Array.isArray(ids) ? ids.filter((x): x is string => typeof x === 'string') : []
}

/**
 * The `verify_finding` oracle the receipt re-settles under: the host-settled class the round confirmed
 * (`sqli_error` / `nosqli` / `cmdi` / ...) when `verify_finding` knows it, else the route's oracle id.
 */
function settlementOracleOf(input: ProofScriptInput, outcome: ProofScriptOutcome): string {
  const settled = confirmingRound(outcome)?.['vulnClass']
  if (typeof settled === 'string' && VERIFY_FINDING_ORACLES.has(settled)) return settled
  return verifyFindingOracleOf(input.oracle)
}

/** The `verify_finding` family of a rejected proof round (an explicit known mode wins over the route oracle). */
function rejectionFamilyOf(r: CodingProveRejection): string {
  return r.mode && VERIFY_FINDING_ORACLES.has(r.mode) ? r.mode : verifyFindingOracleOf(r.oracle)
}

/** An AuthZ witness round the kernel rejected only for a missing / unverifiable role premise (`premise_gap` class). */
function isPremiseGap(r: CodingProveRejection): boolean {
  return (
    isAuthzVerifyFindingOracle(rejectionFamilyOf(r)) &&
    classifyKernelRejectCode(r.reasonCode) === 'premise_gap'
  )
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

export function createSeamKernelPort(
  st: SeamKernelState,
  proveSend: SeamProveSend,
  allowedOrigins: readonly string[],
  personas: readonly CodingProvePersonaInfo[],
  /** C39-E4: each proof-script verdict + its decisive probe exchange (the run's coverage ledger settles on it). */
  onOutcome?: CodingProveHostOptions['onOutcome'],
): SeamKernelPort {
  const verifyFinding: SeamVerifyFinding = st.seam.swarmRuntime!.verifyFinding!
  const ledger = st.seam.swarmRuntime?.liveRoleDenialLedger ?? null
  const wsTransport = st.seam.v9WebSocketTransport ?? null
  // Probe-targeted AuthZ premise-gap rejections awaiting `verifyFinding` re-settlement, keyed by probe exchange id. Each
  // entry is consumed by the `runProofScript` call whose round produced it (same decisive probe): nothing outlives it.
  const pendingPremiseGaps = new Map<string, CodingProveRejection>()
  const onRejected = (r: CodingProveRejection): void => {
    tapRoundRejection(st, r)
    if (r.probe && isPremiseGap(r)) pendingPremiseGaps.set(r.probe.exchangeId, r)
  }
  // The run fact log the broker transport records every prove hop into; only ids it holds become terminal evidence.
  const factLog = st.seam.swarmRuntime?.factLog ?? null
  const recording: { send: CodingProveHostOptions['send']; evidence: ProveEvidenceBinding } =
    factLog
      ? bindRecordedEvidence(factLog, proveSend)
      : { send: proveSend, evidence: { kind: 'unbound', reason: 'seam_fact_log_absent' } }
  const proveHost = createCodingProveHost({
    runId: st.runId,
    targetOrigin: allowedOrigins[0]!,
    allowedOrigins,
    send: recording.send,
    personas,
    evidence: recording.evidence,
    // The port's one bound confirmation kernel; round session jars live in (and are released by) the run broker.
    kernel: createProveHostKernel(),
    endSession: NO_SESSION_JARS,
    ...(ledger ? { getRoleDenialWitnesses: filter => ledger.witnesses(filter) } : {}),
    onCounter: (name, delta) => st.bump(name, delta),
    onRejected,
    ...(wsTransport ? { sendWebsocket: wsTransport } : {}),
    // `kovo.browser`: the run's ONE broker-proxied `ScopedBrowser` (absent => every call fails closed).
    ...(st.seam.browser ? { browserPort: st.seam.browser } : {}),
    // The run's canary broker: real `kovo.mint('oobCanary')` callbacks + fact-log OOB events on the receipt.
    oobCustody: st.seam.swarmRuntime?.oobCustody ?? {
      kind: 'unavailable',
      reason: 'seam_oob_broker_absent',
    },
    // No host-side `onOutcome`: the coverage tap fires on the FINAL verdict, after `FindingSink` re-settlement.
  })
  return {
    listOracles: () => proveHost.listOracles(),
    // Zero custody, never settled: the outcome is returned as-is (no `verifyFinding`, no `FindingSink`).
    runExploreScript: input => proveHost.runExploreScript(input),
    async prove(input: RuntimeProveInput): Promise<RuntimeProveResult> {
      st.bump('kernel.prove_calls')
      const out = await verifyFinding({
        exchangeIds: [...input.evidenceRefs],
        oracle: verifyFindingOracleOf(input.oracle),
        title: input.hypothesis,
      })
      st.bump(out.verified ? 'kernel.confirmed' : `kernel.rejected.${out.failureCode}`)
      return settleProveResult(st.runId, input.oracle, out)
    },
    async runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome> {
      st.bump('kernel.prove_calls')
      const { outcome, probeExchangeId } = await proveHost.runProofScriptDecisive(input)
      const premiseGap = probeExchangeId ? pendingPremiseGaps.get(probeExchangeId) : undefined
      if (probeExchangeId) pendingPremiseGaps.delete(probeExchangeId)
      const settled = premiseGap
        ? await settlePremiseGap(input, outcome, premiseGap)
        : outcome.reasonCode === 'oracle_not_routable' && !proveHost.routesOracle(input.oracle)
          ? await settleUnroutableOracle(input, outcome)
          : await settleProofScriptOutcome(input, outcome, probeExchangeId ?? null)
      // These settlement paths call verifyFinding directly, so only the final script verdict is counted here.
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
   * The host refused to route `input.oracle`: the oracle id is adjudicated by `verifyFinding`'s identity gate (the
   * same one `prove` reaches), which records the structured `unknown_oracle` rejection in the run's verify ledger.
   * The host rejection (and its routable-oracle hint) is returned unchanged: this path never confirms.
   */
  async function settleUnroutableOracle(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
  ): Promise<ProofScriptOutcome> {
    const gate = await verifyFinding({
      exchangeIds: [],
      oracle: verifyFindingOracleOf(input.oracle),
      title: input.hypothesis ?? `Unroutable ${input.oracle}`,
    })
    st.bump(
      gate.verified
        ? 'kernel.script_unroutable_gate_confirmed_refused'
        : `kernel.script_unroutable.${gate.failureCode}`,
    )
    return outcome
  }

  /**
   * The prove host rejected an AuthZ witness round only for a role premise it could not see (it holds just the live
   * role-denial ledger). The run's authoritative premise settlement is `verifyFinding` (Mode A, probe terminal): it
   * adds the run's host role premises, persists the attempt's Kernel-Input Snapshot (which the lead tap binds), and
   * records the verify ledger. Its verdict is projected unchanged; a rejection keeps the host's structured diagnostics.
   */
  async function settlePremiseGap(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    r: CodingProveRejection,
  ): Promise<ProofScriptOutcome> {
    const settled = await verifyFinding({
      exchangeIds: [...r.exchangeIds],
      terminalExchangeId: r.probe!.exchangeId,
      oracle: rejectionFamilyOf(r),
      title: input.hypothesis ?? `Verified ${input.oracle}`,
    })
    if (!settled.verified) {
      st.bump(`kernel.script_premise_gap_rejected.${settled.failureCode}`)
      // Verdict + reasonCode stay the host's; the white-box re-check's own failure is appended as a factual hint.
      const note = `whitebox_premise:${settled.failureCode} ${settled.nextHint}`
      return { ...outcome, hint: outcome.hint ? `${outcome.hint}\n${note}` : note }
    }
    st.bump('kernel.script_premise_gap_confirmed')
    return {
      confirmed: settled.verified,
      oracle: settled.oracleId || input.oracle,
      round: outcome.round,
      ...(outcome.pathTemplate !== undefined ? { pathTemplate: outcome.pathTemplate } : {}),
      reasonCode: settled.reason,
      receiptId: settled.findingId ?? canonicalReceiptId(st.runId, settled.exchangeIds),
    }
  }

  /**
   * Persist the host-confirmed script as the finding's `PersistedProveArtifact` (Gate-6 `retestProveScript` input).
   * Auxiliary to the verdict: a missing finding id / persistence port / write failure is counted, never a downgrade.
   */
  function persistProveArtifact(
    input: ProofScriptInput,
    findingId: string | null | undefined,
  ): void {
    const persist = st.seam.swarmRuntime?.persistProveArtifact
    if (!persist || !findingId) {
      st.bump(persist ? 'prove_artifact.no_finding_id' : 'prove_artifact.unbound')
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

  async function settleProofScriptOutcome(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    probeExchangeId: string | null,
  ): Promise<ProofScriptOutcome> {
    if (!outcome.confirmed) return outcome
    const oracle = settlementOracleOf(input, outcome)
    // No `verify_finding` oracle re-settles this class from exchanges: persist the host's own 2-round receipt.
    if (!VERIFY_FINDING_ORACLES.has(oracle))
      return persistHostReceipt(input, outcome, probeExchangeId)
    // The prove host settled two rounds; the run's FindingSink is the one persistence authority, so the receipt's
    // exchanges are re-settled through the live `verifyFinding` path. A sink rejection downgrades the outcome.
    const ids = receiptExchangeIds(outcome)
    const settled = await verifyFinding({
      exchangeIds: ids,
      oracle,
      title: input.hypothesis ?? `Verified ${input.oracle}`,
    })
    if (settled.verified) {
      st.bump('kernel.script_persisted')
      persistProveArtifact(input, settled.findingId)
      return {
        ...outcome,
        receiptId: settled.findingId ?? outcome.receiptId ?? canonicalReceiptId(st.runId, ids),
      }
    }
    st.bump(`kernel.script_sink_rejected.${settled.failureCode}`)
    return sinkRejected(input, outcome, settled.failureCode, settled.nextHint)
  }

  /**
   * Terminal script-only classes (`file_boundary`, `auth_state_machine`): the prove host kernel already confirmed both
   * isolated rounds, so its receipt persists directly through the run's FindingSink. An unbound port or a receipt
   * whose target is absent from the run fact log fails closed (downgrade), never a silent confirm.
   */
  function persistHostReceipt(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    probeExchangeId: string | null,
  ): ProofScriptOutcome {
    const route = resolveOracleRoute(input.oracle)
    const persist = st.seam.swarmRuntime?.persistHostConfirmedReceipt ?? null
    if (!route || !persist) {
      const code = route ? 'host_receipt_sink_unbound' : 'oracle_not_routable'
      st.bump(`kernel.script_sink_rejected.${code}`)
      return sinkRejected(input, outcome, code, `No run FindingSink can persist ${input.oracle}.`)
    }
    const ref = persist({
      oracle: route.canonical,
      vulnClass: route.kernelVulnClass,
      confirmed: outcome.confirmed,
      reasonCode: outcome.reasonCode ?? 'kernel_confirmed',
      exchangeIds: allRoundExchangeIds(outcome),
      probeExchangeId,
      ...(input.hypothesis ? { hypothesis: input.hypothesis } : {}),
    })
    if (!ref) {
      st.bump('kernel.script_sink_rejected.host_receipt_target_unrecorded')
      return sinkRejected(
        input,
        outcome,
        'host_receipt_target_unrecorded',
        'The confirming round cited no exchange recorded in the run fact log.',
      )
    }
    st.bump('kernel.script_host_receipt_persisted')
    persistProveArtifact(input, ref.findingId)
    return { ...outcome, receiptId: ref.findingId }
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
