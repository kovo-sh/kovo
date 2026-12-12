/**
 * The seam bridge's `kernel` port (extracted from `seam-runtime-bridge.ts`, C38 W3 S8c). Every `CodingProveHost` /
 * kernel confirmation settles ONCE and persists via `FindingSink` (`persistHostConfirmedReceipt`), never re-settled:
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
 *   - RBAC premises    -> the run's live role-denial ledger (`getRoleDenialWitnesses`) and the white-box guard-anchor
 *                         port (`guardAnchors`: `--guard-anchor`, `kovo.bind({ guardAnchor })` or the auto-resolved
 *                         route guard), both judged inside the host round by the untouched kernel.
 *   - Rejected rounds  -> the run's lead tap (structured codes + host exchange ids only), never only a counter.
 *   - Source leads     -> `postSourceLead` hands each worker `kovo-board lead` / child final reply to the run's
 *                         durable board (`swarmRuntime.persistSwarmLead`) at emission time; a seam without a swarm
 *                         runtime or a refused write is counted + evented (`coding_swarm.source_lead.*`), never silent.
 *   - KIS              -> every host RBAC kernel evaluation persists its Kernel-Input Snapshot (`liveKisSink`, the
 *                         secret-free capsule): the lead tap's `premise_gap` admission replays it.
 *   - Verdict events   -> every final `prove` / `runProofScript` verdict emits ONE `v9.option7.verify_result` event.
 *   - `kovo.ws`        -> the seam's brokered WebSocket transport (`seam.v9WebSocketTransport`); a seam without one
 *                         leaves `kovo.ws` failing closed (`coding_prove.ws.unavailable`).
 *   - Prove artifacts -> a host-confirmed script that the FindingSink persisted is stored as the finding's versioned
 *                         `PersistedProveArtifact` (no minted values) via `swarmRuntime.persistProveArtifact`.
 *   - `runExploreScript` -> one zero-custody `kovo.round === 0` round on the same prove host: it never settles and never
 *                         reaches the `FindingSink`.
 *   - Round custody   -> the prove host's origin quiesce port is the run broker's (`seam.v9ProveRoundBroker`, C47-MWPI
 *                         W1-S3a): a proof round's first hop on an origin acquires its `EXCLUSIVE_PROVE` lease, every
 *                         hop carrying the round's `leaseToken` re-enters it on the broker (`workerId` + token), and
 *                         round end releases the lease (retiring in-flight writes as uncertain) and the round's broker
 *                         session jar (`releaseRoundSessionJar`).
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
  RuntimeSourceLead,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  createCodingProveHost,
  resolveOracleRoute,
  type CodingProvePersonaInfo,
  type CodingProveWsSend,
} from '../../verify/coding-prove/index.ts'
import type {
  CodingProveHostOptions,
  CodingProveRejection,
} from '../../verify/coding-prove/prove-host.ts'
import { camGuardAnchorPortOf } from '../../discovery/audit/cam-guard-anchor-verifier.ts'
import { buildPersistedProveArtifact } from '../../verify/coding-prove/prove-artifact.ts'
import { settleSingleHopProve } from '../../verify/coding-prove/prove-single-hop.ts'
import { personaPrivilegeLookup } from '../../verify/coding-prove/prove-persona-privilege.ts'
import {
  bindRecordedEvidence,
  createProveHostKernel,
  type ProveEvidenceBinding,
  type ProveSessionEnd,
} from '../../verify/coding-prove/prove-host-ports.ts'
import type { ProveExchangeStamper } from '../../verify/coding-prove/prove-exchange-custody.ts'
import type {
  ProveBrowserBinding,
  ProveKernelSnapshotPort,
  ProveOriginQuiescePort,
  ProveWebsocketPort,
} from '../../verify/coding-prove/prove-host-core.ts'
import type { ProveHopQuiesce } from '../../verify/coding-prove/prove-round-quiesce.ts'
import { withBrowserQuiesce } from '../../boundary/browser/scoped-browser-grant.ts'
import { createPersonaCorsReader } from '../../boundary/browser/cors-read-probe.ts'
import type { ProveFsSentinelPort } from '../../verify/coding-prove/prove-host-ports.ts'
import { liveKernelKisTaps } from '../../verify/adjudicator/v11-claim-adjudicator.ts'
import { liveKisSink } from '../../verify/replay/live-kis-sink.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { V9QuiesceHold, V9WsQuiesce } from '../live-egress.ts'
import { brokerSessionHandle } from '../live-wire-body.ts'
import { hostReceiptTargetOf, type HostConfirmedProofReceipt } from './seam-host-receipt.ts'
import { assertNever, horizonEngineBounds, resolveRunTimeHorizon } from './seam-contracts.ts'
import type { VerifySettlementSource } from './swarm-floor.ts'

/**
 * Where the run's `kovo.mint('fsSentinel')` plants: `mounted_lab` hands the containerized target's lab mount port
 * (`labFsSentinelPortOf`: read-only mount -> `mounted_lab_read_only`, none -> `unavailable`); `host_local_tmp`
 * declares the target host-colocated (an in-process / loopback fixture sharing the host filesystem).
 */
export type SeamFsSentinelBinding =
  | { readonly kind: 'mounted_lab'; readonly port: ProveFsSentinelPort }
  | { readonly kind: 'host_local_tmp'; readonly reason: string }

declare module '../index.ts' {
  interface V9Option7ExecutionSeam {
    /**
     * The run's declared FS sentinel binding (live sessions: the run's lab mount; in-process cells: theirs). A seam
     * that declares none fails closed `unavailable` (`seam_fs_sentinel_undeclared`), never a host temp dir.
     */
    readonly v9FsSentinel?: SeamFsSentinelBinding
  }
}

/** The prove host's sentinel port for the seam's declared binding (undeclared: counted + `unavailable`, fail closed). */
export function seamFsSentinelPort(
  binding: SeamFsSentinelBinding | undefined,
  bump: (name: string) => void,
): ProveFsSentinelPort {
  if (binding === undefined) {
    bump('kernel.fs_sentinel_undeclared')
    return { kind: 'unavailable', reason: 'seam_fs_sentinel_undeclared' }
  }
  switch (binding.kind) {
    case 'mounted_lab':
      bump(`kernel.fs_sentinel_${binding.port.kind}`)
      return binding.port
    case 'host_local_tmp':
      bump('kernel.fs_sentinel_host_local_tmp')
      return { kind: 'host_local_tmp', reason: binding.reason }
    default:
      return assertNever(binding, 'SeamFsSentinelBinding')
  }
}

/** A live read of the bridge's counter sink: `live` while the bridge state carries one, else the named absence. */
export type SeamLiveCounters =
  | { readonly kind: 'live'; readonly counters: Readonly<Record<string, number>> }
  | { readonly kind: 'unavailable'; readonly reason: 'seam_kernel_state_counters_unbound' }

/** Prove-host send: single-hop + the round's abort signal + the exchange's host custody stamper + its held lease. */
export type SeamProveSend = (
  persona: string,
  req: RuntimeHttpRequest,
  signal: AbortSignal,
  custody?: ProveExchangeStamper,
  hold?: V9QuiesceHold,
) => Promise<RuntimeHttpResponse>

export type SeamKernelPort = KovoScanRuntime['kernel'] & {
  listOracles(): readonly string[]
  runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
  runExploreScript(input: ExploreScriptInput): Promise<ExploreScriptOutcome>
  /** Read-only live view of the bridge's counters (`kernel.*`, `llm.*`, `broker.*`, `coverage.*`) mid-run. */
  liveCounters(): SeamLiveCounters
  /** Bridge close: refuse new proofs, then await every in-flight proof's settlement (no confirm lands after the report). */
  drainProofs(): Promise<void>
}

/** The bridge state the kernel port reads (run id, seam, counter sink). */
export interface SeamKernelState {
  readonly runId: string
  readonly seam: V9Option7ExecutionSeam
  /** The bridge's counter map (`SeamBridgeState.counters`); absent => `liveCounters()` reports `unavailable`. */
  readonly counters?: ReadonlyMap<string, number>
  bump(name: string, delta?: number): void
}

/**
 * The lead-tap family of an engine-facing prove oracle name: its registered route canonical (`ORACLE_SPEC_REGISTRY`
 * via `resolveOracleRoute`, so an alias such as `tenancy_canary` keys the same family as `cross_tenant_read`). A name
 * the registry does not route (a kernel v8 family id) passes through unchanged.
 */
function routeFamilyOf(oracle: string): string {
  const given = oracle.trim()
  return resolveOracleRoute(given)?.canonical ?? given
}

/**
 * A route alias the catalog also settles as its own dialect mode (the `protocol_state` sub-oracles, `sqli_error`,
 * `open_redirect`, ...): a distinct settlement, never a synonym, so it keys its own lead instead of collapsing onto
 * its route canonical. `null` when neither name is such an alias.
 */
function settledSubOracleOf(names: readonly (string | null)[]): string | null {
  for (const raw of names) {
    const name = raw?.trim().toLowerCase() ?? ''
    const route = name ? resolveOracleRoute(name) : null
    if (route?.aliases.includes(name) && route.dialects.some(d => d.mode === name)) return name
  }
  return null
}

/** The lead-tap family of a rejected proof round (settled sub-oracle, then the route canonical). */
export function rejectionFamilyOf(r: CodingProveRejection): string {
  return settledSubOracleOf([r.mode, r.oracle]) ?? routeFamilyOf(r.oracle)
}

/**
 * The run's KIS store as the prove host's kernel-snapshot tap: each host RBAC kernel evaluation persists the same
 * secret-free capsule (`liveKisSink`), so the lead tap's `premise_gap` admission replays it.
 */
function seamKernelSnapshotPort(st: SeamKernelState): ProveKernelSnapshotPort {
  const personas = st.seam.swarmRuntime?.personas
  if (!personas) return { kind: 'unavailable', reason: 'seam_personas_absent' }
  const taps = liveKernelKisTaps(() => liveKisSink(st.seam.storage, st.runId), personas)
  return { kind: 'bound', onRbacKernel: taps.onRbacKernel }
}

/** The confirming round (round 2, else round 1) of a 2-round proof receipt. */
function confirmingRound(outcome: ProofScriptOutcome): Record<string, unknown> | null {
  for (const round of [outcome.receipt?.['round2'], outcome.receipt?.['round1']]) {
    if (round && typeof round === 'object') return round as Record<string, unknown>
  }
  return null
}

/** Exchange / OOB event ids both confirming rounds' kernel receipts cited (round 1 first, de-duplicated). */
function allRoundIds(outcome: ProofScriptOutcome, key: 'exchangeIds' | 'oobEventIds'): string[] {
  const ids = [outcome.receipt?.['round1'], outcome.receipt?.['round2']].flatMap(r => {
    const cited = r && typeof r === 'object' ? (r as Record<string, unknown>)[key] : null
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

/** One worker source lead -> the run's durable board (auxiliary to every verdict: a refusal is counted + evented). */
function persistSourceLead(st: SeamKernelState, lead: RuntimeSourceLead): void {
  const runtime = st.seam.swarmRuntime
  const detail = { workerId: lead.workerId, mode: lead.mode, source: lead.source }
  if (!runtime) {
    st.bump('coding_swarm.source_lead.unbound')
    st.seam.storage.event(
      st.runId,
      'coding_swarm.source_lead.unbound',
      'Source lead not persisted',
      detail,
    )
    return
  }
  try {
    runtime.persistSwarmLead(lead)
    st.bump('coding_swarm.source_lead.persisted')
  } catch (err) {
    st.bump('coding_swarm.source_lead.persist_failed')
    const error = err instanceof Error ? err.message : String(err)
    st.seam.storage.event(
      st.runId,
      'coding_swarm.source_lead.persist_failed',
      'Source lead not persisted',
      {
        ...detail,
        error,
      },
    )
  }
}

/**
 * One final seam verdict -> the run's structured verdict event (`v9.option7.verify_result`, the same secret-free
 * secret-free stream), so run forensics / recall / coverage readers see every prove-host and single-hop
 * settlement. Codes and ids only (never request / response material); the event never alters the verdict. `source`
 * tags the caller (`floor` single-hop differential vs. `agent_prove` proof script) so readers never conflate them.
 */
function reportSeamVerdict(
  st: SeamKernelState,
  mode: HostConfirmedProofReceipt['settlement'],
  source: VerifySettlementSource,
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
      ? {
          verified: true,
          outcome: 'confirmed',
          mode,
          source,
          oracleId: v.oracle,
          findingId: v.findingId,
        }
      : {
          verified: false,
          outcome: 'rejected',
          mode,
          source,
          oracleId: v.oracle,
          failedStage: v.failedStage,
          rejectedBy: v.reasonCode ?? 'kernel_rejected',
          reason: v.reasonCode ?? 'kernel_rejected',
        },
  )
}

/**
 * A proof round's broker custody: the lease-forwarding prove send, `kovo.ws` port and `kovo.browser` binding, the
 * round-end jar disposal, the quiesce port.
 */
export interface SeamRoundCustody {
  readonly send: SeamProveSend
  readonly sendWebsocket: ProveWebsocketPort
  readonly browser: ProveBrowserBinding
  readonly endSession: ProveSessionEnd
  readonly originQuiesce: ProveOriginQuiescePort
}

/**
 * A round broker entry's admission on the run broker: a proof hop's `round_lease` token rides the round broker's worker
 * (the barrier refuses a token presented under another worker), exactly as the round `send` forwards an HTTP hop's
 * lease; a hop lease passes.
 */
function seamHopQuiesce(
  quiesce: ProveHopQuiesce,
  workerId: string | null,
  api: string,
): V9WsQuiesce {
  switch (quiesce.kind) {
    case 'hop_lease':
      return quiesce
    case 'round_lease':
      // An unbound round custody exposes an `unavailable` quiesce port, so no round lease can exist without a worker.
      if (workerId === null) throw new Error(`${api}: a round lease without the seam round broker`)
      return { kind: 'round_lease', hold: { workerId, leaseToken: quiesce.leaseToken } }
    default:
      return assertNever(quiesce, 'ProveHopQuiesce')
  }
}

/** The seam's `kovo.ws` port: every conversation enters on its round admission ({@link seamHopQuiesce}). */
function seamWebsocketPort(st: SeamKernelState, workerId: string | null): ProveWebsocketPort {
  const ws = st.seam.v9WebSocketTransport ?? null
  if (!ws) return { kind: 'unavailable', reason: 'seam_websocket_transport_absent' }
  const send: CodingProveWsSend = async (persona, req, quiesce, exchangeId) =>
    ws(persona, req, seamHopQuiesce(quiesce, workerId, 'kovo.ws'), exchangeId)
  return { kind: 'bound', send }
}

/**
 * The seam's `kovo.browser` binding: each round opens the run's ONE broker-proxied `ScopedBrowser` on its own quiesce
 * admission, so a page subrequest to an origin the round holds re-enters the round's lease ({@link seamHopQuiesce})
 * instead of parking behind it until the visit aborts.
 */
function seamBrowserBinding(st: SeamKernelState, workerId: string | null): ProveBrowserBinding {
  const browser = st.seam.browser
  if (!browser) return { kind: 'unavailable', reason: 'seam_browser_absent' }
  const personas = st.seam.swarmRuntime?.personas
  return {
    kind: 'bound',
    forRound: quiesceOf =>
      withBrowserQuiesce(browser, async origin =>
        seamHopQuiesce(await quiesceOf(origin), workerId, 'kovo.browser'),
      ),
    // The CORS browser witness seeds only the read persona's issued cookies from the run's credential custody.
    crossOriginRead: personas
      ? { kind: 'bound', read: createPersonaCorsReader(personas) }
      : { kind: 'unavailable', reason: 'seam_persona_custody_absent' },
  }
}

/**
 * Round custody over the run broker (`seam.v9ProveRoundBroker`). The prove host acquires each round's
 * `EXCLUSIVE_PROVE` lease per origin through `originQuiesce` (as the port's barrier worker); a hop carrying the round's
 * `leaseToken` forwards it as the broker hold, so the round never waits on itself. `endSession` releases the round's
 * session jar. Explore hops carry no token and hold nothing. A seam without the port is counted, never a silent hold.
 */
export function createSeamRoundCustody(
  st: SeamKernelState,
  proveSend: SeamProveSend,
): SeamRoundCustody {
  const port = st.seam.v9ProveRoundBroker ?? null
  if (!port) {
    st.bump('kernel.round_custody_unbound')
    return {
      send: proveSend,
      sendWebsocket: seamWebsocketPort(st, null),
      browser: seamBrowserBinding(st, null),
      endSession: () => st.bump('kernel.round_session_unreleased'),
      originQuiesce: { kind: 'unavailable', reason: 'seam_prove_round_broker_absent' },
    }
  }
  const { workerId, broker } = port
  const send: SeamProveSend = (persona, req, signal, custody) =>
    proveSend(
      persona,
      req,
      signal,
      custody,
      req.leaseToken !== undefined ? { workerId, leaseToken: req.leaseToken } : undefined,
    )
  const originQuiesce: ProveOriginQuiescePort = {
    kind: 'bound',
    acquire: (origin, signal) =>
      broker.acquireQuiesceLease({ runId: st.runId, assignmentId: workerId, origin }, signal),
    release: leaseToken => {
      try {
        return broker.releaseQuiesceLease(st.runId, leaseToken)
      } catch (err) {
        // A torn-down run disposed its barrier (and the lease with it): reported here, counted by the prove host.
        const error = err instanceof Error ? err.message : String(err)
        st.seam.storage.event(
          st.runId,
          'kernel.round_lease_release_failed',
          'Round lease not released',
          {
            error,
          },
        )
        throw err
      }
    },
  }
  const endSession: ProveSessionEnd = session => {
    const jars = broker.releaseRoundSessionJar(st.runId, brokerSessionHandle(session))
    st.bump('kernel.round_session_jars_released', jars)
  }
  return {
    send: Object.assign(
      send,
      (proveSend as { byteBodies?: true }).byteBodies ? { byteBodies: true as const } : {},
    ),
    sendWebsocket: seamWebsocketPort(st, workerId),
    browser: seamBrowserBinding(st, workerId),
    endSession,
    originQuiesce,
  }
}

/** The run FindingSink's answer to one host-confirmed receipt: its finding id, or the structured refusal code. */
type HostReceiptPersistence =
  | { readonly kind: 'persisted'; readonly findingId: string }
  | {
      readonly kind: 'refused'
      readonly reasonCode:
        | 'host_receipt_sink_unbound'
        | 'host_receipt_target_unrecorded'
        | 'finding_sink_persist_failed'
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
  const ledger = st.seam.swarmRuntime?.liveRoleDenialLedger ?? null
  // The run fact log the broker transport records every prove hop into; only ids it holds become terminal evidence.
  const factLog = st.seam.swarmRuntime?.factLog ?? null
  // Proof rounds hold their exclusive quiesce lease on the run broker; round end releases it + the round's jar.
  const rounds = createSeamRoundCustody(st, proveSend)
  const recording: { send: CodingProveHostOptions['send']; evidence: ProveEvidenceBinding } =
    factLog
      ? bindRecordedEvidence(factLog, rounds.send)
      : { send: rounds.send, evidence: { kind: 'unbound', reason: 'seam_fact_log_absent' } }
  // The port's one bound confirmation kernel (prove-host rounds and single-hop `prove` settle on it).
  const kernel = createProveHostKernel()
  // The run's upstream cancellation (the engine config's horizon signal): it aborts every running proof round.
  const runSignal = horizonEngineBounds(resolveRunTimeHorizon(st.seam), st.seam).signal ?? null
  // In-flight real proofs (run-scoped, emptied as each settles); `drainProofs` refuses new ones and awaits these.
  const inFlight = new Set<Promise<ProofScriptOutcome>>()
  let draining = false
  const proveHost = createCodingProveHost({
    runId: st.runId,
    targetOrigin: allowedOrigins[0]!,
    allowedOrigins,
    send: recording.send,
    personas,
    evidence: recording.evidence,
    kernel,
    endSession: rounds.endSession,
    originQuiesce: rounds.originQuiesce,
    // The seam's declared sentinel binding: a containerized lab target reaches only its mounted sentinel tree.
    fsSentinels: seamFsSentinelPort(st.seam.v9FsSentinel, name => st.bump(name)),
    getRoleDenialWitnesses: ledger
      ? { kind: 'bound', witnesses: filter => ledger.witnesses(filter) }
      : { kind: 'unavailable', reason: 'seam_live_role_denial_ledger_absent' },
    guardAnchors: camGuardAnchorPortOf(st.seam.v9RepoDir ?? null, c => st.bump(c)),
    sourceRepo: st.seam.v9RepoDir
      ? { kind: 'mounted', repoRoot: st.seam.v9RepoDir }
      : { kind: 'unavailable', reason: 'seam_black_box_no_repo' },
    kernelSnapshots: seamKernelSnapshotPort(st),
    onCounter: (name, delta) => st.bump(name, delta),
    onRejected: r => tapRoundRejection(st, r),
    // `kovo.ws` hops of a proof round re-enter the round's quiesce lease on the run broker (as `send` above).
    sendWebsocket: rounds.sendWebsocket,
    // `kovo.browser`: the run's ONE broker-proxied `ScopedBrowser`, its round subrequests on the round's lease (as `ws`).
    browserPort: rounds.browser,
    // The run's canary broker: real `kovo.mint('oobCanary')` callbacks + fact-log OOB events on the receipt.
    oobCustody: st.seam.swarmRuntime?.oobCustody ?? {
      kind: 'unavailable',
      reason: 'seam_oob_broker_absent',
    },
    // No host-side `onOutcome`: the coverage tap fires on the FINAL verdict, after `FindingSink` persistence.
  })
  return {
    liveCounters: () =>
      st.counters
        ? { kind: 'live', counters: Object.fromEntries(st.counters) }
        : { kind: 'unavailable', reason: 'seam_kernel_state_counters_unbound' },
    listOracles: () => proveHost.listOracles(),
    // Zero custody, never settled: the outcome is returned as-is (no `FindingSink`).
    runExploreScript: input => proveHost.runExploreScript(input),
    postSourceLead: lead => persistSourceLead(st, lead),
    async prove(input: RuntimeProveInput): Promise<RuntimeProveResult> {
      st.bump('kernel.prove_calls')
      const result = settleProve(input)
      st.bump(result.confirmed ? 'kernel.confirmed' : `kernel.rejected.${result.reasonCode}`)
      // Single-hop `kernel.prove` is the deterministic floor's differential channel (`runSwarmDeterministicFloor`).
      reportSeamVerdict(st, 'single_hop', 'floor', {
        confirmed: result.confirmed,
        oracle: result.oracle,
        reasonCode: result.reasonCode ?? null,
        failedStage: 'kernel_prove',
        findingId: result.receiptId ?? null,
      })
      return result
    },
    async drainProofs() {
      draining = true
      if (inFlight.size > 0) st.bump('kernel.proof_drain_awaited', inFlight.size)
      await Promise.allSettled([...inFlight])
    },
    async runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome> {
      // Static dry run: no round, no verdict event, no coverage tap.
      if (input.dryRun === true) return proveHost.runProofScript(input, { dryRun: true })
      if (draining) {
        st.bump('kernel.proof_refused_after_close')
        const hint = 'The run bridge is closing; no new proof round may start.'
        return {
          confirmed: false,
          oracle: input.oracle,
          round: 1,
          failedStage: 'seam_closed',
          reasonCode: 'seam_closed',
          hint,
        }
      }
      const proof = runTrackedProof(input)
      inFlight.add(proof)
      try {
        return await proof
      } finally {
        inFlight.delete(proof)
      }
    },
  }

  /** One real 2-round proof: host rounds (aborted by the run's cancellation), FindingSink settlement, verdict + coverage taps. */
  async function runTrackedProof(input: ProofScriptInput): Promise<ProofScriptOutcome> {
    st.bump('kernel.prove_calls')
    const { outcome, probeExchangeId } = await proveHost.runProofScriptDecisive(input, runSignal)
    const settled =
      outcome.reasonCode === 'oracle_not_routable' && !proveHost.routesOracle(input.oracle)
        ? settleUnroutableOracle(input, outcome)
        : settleProofScriptOutcome(input, outcome, probeExchangeId ?? null)
    reportSeamVerdict(st, 'two_round', 'agent_prove', {
      confirmed: settled.confirmed,
      oracle: input.oracle,
      reasonCode: settled.reasonCode ?? null,
      failedStage: settled.failedStage ?? 'kernel_prove',
      findingId: settled.receiptId ?? null,
    })
    // The host settles directly (bypassing `prove`), so only the final script verdict is counted here.
    st.bump(
      settled.confirmed
        ? 'kernel.confirmed'
        : `kernel.rejected.${settled.reasonCode ?? 'kernel_rejected'}`,
    )
    onOutcome?.(settled, probeExchangeId)
    return settled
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
        personaPrivilegeOf: personaPrivilegeLookup(personas),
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
      oobEventIds: [], // a single-hop `kernel.prove` receipt cites no OOB event (buildSingleHopProof)
      target: { kind: 'last_cited_exchange' },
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
    let ref: ReturnType<typeof persist>
    try {
      ref = persist(receipt)
    } catch (err) {
      return persistFailed(receipt, err)
    }
    if (ref) return { kind: 'persisted', findingId: ref.findingId }
    return {
      kind: 'refused',
      reasonCode: 'host_receipt_target_unrecorded',
      hint: 'The confirmation cited no exchange recorded in the run fact log.',
    }
  }

  /** A FindingSink write threw (the sink rolled the confirm back): a durable event + a downgrade, never a confirm. */
  function persistFailed(receipt: HostConfirmedProofReceipt, err: unknown): HostReceiptPersistence {
    const error = err instanceof Error ? err.message : String(err)
    st.bump('finding.persist_failed')
    const detail = { oracle: receipt.oracle, settlement: receipt.settlement, error }
    try {
      st.seam.storage.event(
        st.runId,
        'finding.persist_failed',
        'Confirmed finding not persisted',
        detail,
      )
    } catch {
      st.bump('finding.persist_failed_event_unwritten') // the store itself is down: the counter still reports it
    }
    const hint = `The run FindingSink failed to persist ${receipt.oracle}: ${error}`
    return { kind: 'refused', reasonCode: 'finding_sink_persist_failed', hint }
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
      exchangeIds: allRoundIds(outcome, 'exchangeIds'),
      oobEventIds: allRoundIds(outcome, 'oobEventIds'),
      target: hostReceiptTargetOf(confirmingRound(outcome), probeExchangeId),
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
