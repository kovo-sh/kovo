/**
 * The seam bridge's `kernel` port (extracted from `seam-runtime-bridge.ts`, C38 W3 S8c):
 *
 *   - `prove`          -> `seam.swarmRuntime.verifyFinding` (live kernel settlement + run `FindingSink`).
 *   - `runProofScript` -> `CodingProveHost` over the seam's single-hop broker send. ONE settlement authority: the prove
 *                         host's untouched kernel confirms both isolated rounds, and its 2-round receipt persists
 *                         directly through the run's FindingSink (`swarmRuntime.persistHostConfirmedReceipt`) under the
 *                         EXACT class the confirming round settled (`sqli_error`, `nosqli`, `cmdi`, ...); there is no
 *                         second `verifyFinding` re-replay of a host-settled receipt. A receipt the sink cannot persist
 *                         (unbound port, unroutable identity, target absent from the run fact log) is downgraded (fail
 *                         closed). An oracle the host cannot route settles its identity through `verifyFinding` (the ONE
 *                         oracle-identity gate, shared with `prove`), so the run's verify ledger records
 *                         `unknown_oracle`; never upgraded.
 *   - RBAC premises    -> the run's live role-denial ledger (`getRoleDenialWitnesses`) and the white-box guard-anchor
 *                         port (`guardAnchors`: `--guard-anchor`, `kovo.bind({ guardAnchor })` or the auto-resolved
 *                         route guard), both judged inside the host round by the untouched kernel.
 *   - Rejected rounds  -> the run's lead tap (structured codes + host exchange ids only), never only a counter.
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
  CANONICAL_PROVE_ORACLES,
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
import {
  bindRecordedEvidence,
  createProveHostKernel,
  NO_SESSION_JARS,
  type ProveEvidenceBinding,
} from '../../verify/coding-prove/prove-host-ports.ts'
import type { ProveExchangeStamper } from '../../verify/coding-prove/prove-exchange-custody.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import {
  ALL_VERIFY_FINDING_ORACLES,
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

export const VERIFY_FINDING_ORACLES: ReadonlySet<string> = new Set(ALL_VERIFY_FINDING_ORACLES)

/** Canonical receipt id: reordered evidence for the same verdict maps to ONE id (hosted-adapter parity). */
function canonicalReceiptId(runId: string, refs: readonly string[]): string {
  return `${runId}:${[...refs].sort().join('+')}`
}

/**
 * The `verify_finding` oracle id for an engine-facing prove oracle name (`prove` / the unroutable identity gate /
 * the lead tap). `listOracles()` advertises the prove-route canonicals (`cross_tenant_read`, ...), which
 * `verify_finding` does not know: resolve through the shared route table (the route's own names first, then a sibling
 * route with the same settlement + kernel vulnClass). An unroutable name passes through unchanged so `verify_finding`
 * fails it closed (`unknown_oracle`).
 */
export function verifyFindingOracleOf(oracle: string): string {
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

/** The `verify_finding` family of a rejected proof round (an explicit known mode wins over the route oracle). */
function rejectionFamilyOf(r: CodingProveRejection): string {
  return r.mode && VERIFY_FINDING_ORACLES.has(r.mode) ? r.mode : verifyFindingOracleOf(r.oracle)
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

/** The class the confirming round settled (`sqli_error`, `cmdi`, ...), else null (the route's kernel class applies). */
function settledVulnClassOf(outcome: ProofScriptOutcome): string | null {
  const settled = confirmingRound(outcome)?.['vulnClass']
  return typeof settled === 'string' && settled.trim().length > 0 ? settled : null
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
    getRoleDenialWitnesses: ledger
      ? { kind: 'bound', witnesses: filter => ledger.witnesses(filter) }
      : { kind: 'unavailable', reason: 'seam_live_role_denial_ledger_absent' },
    guardAnchors: camGuardAnchorPortOf(st.seam.v9RepoDir ?? null, c => st.bump(c)),
    onCounter: (name, delta) => st.bump(name, delta),
    onRejected: r => tapRoundRejection(st, r),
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
      const settled =
        outcome.reasonCode === 'oracle_not_routable' && !proveHost.routesOracle(input.oracle)
          ? await settleUnroutableOracle(input, outcome)
          : outcome.confirmed
            ? persistHostReceipt(input, outcome, probeExchangeId ?? null)
            : outcome
      // Only the final script verdict is counted here (after FindingSink persistence).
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

  /**
   * The persisted identity of a host-confirmed receipt: its route (canonical + kernel vulnClass), else — for an oracle
   * the host itself settled outside the route table (a registered v8 family or a kernel single-hop vulnClass, both
   * matched by exact id in `routesOracle`) — the oracle id, which IS the kernel class. `null` only when the host
   * cannot route the oracle at all (fail closed: `oracle_not_routable`).
   */
  function hostReceiptIdentity(
    oracle: string,
    settledClass: string | null,
  ): { oracle: string; vulnClass: string } | null {
    const route = resolveOracleRoute(oracle)
    if (route) return { oracle: route.canonical, vulnClass: settledClass ?? route.kernelVulnClass }
    return proveHost.routesOracle(oracle) ? { oracle, vulnClass: oracle } : null
  }

  /**
   * Every host-confirmed receipt (route canonicals, registered v8 families, kernel single-hop classes): the prove host
   * kernel already confirmed both isolated rounds, so its receipt persists directly through the run's FindingSink under
   * the confirming round's settled class. An unroutable oracle, an unbound port or a receipt whose target is absent from the run fact
   * log fails closed (downgrade), never a silent confirm.
   */
  function persistHostReceipt(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    probeExchangeId: string | null,
  ): ProofScriptOutcome {
    const identity = hostReceiptIdentity(input.oracle, settledVulnClassOf(outcome))
    const persist = st.seam.swarmRuntime?.persistHostConfirmedReceipt ?? null
    if (!identity || !persist) {
      const code = identity ? 'host_receipt_sink_unbound' : 'oracle_not_routable'
      st.bump(`kernel.script_sink_rejected.${code}`)
      return sinkRejected(input, outcome, code, `No run FindingSink can persist ${input.oracle}.`)
    }
    const ref = persist({
      ...identity,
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
