/**
 * The ONE canonical test factory for `CodingProveHost`'s explicit seam ports (SEAM-ADT-AUDIT): an `unbound` fact-log
 * evidence binding unless the test records one, a fresh confirmation kernel, no host-held session jars, and explicit
 * `unavailable` role-denial ledger / rendered browser / WebSocket ports (a test binds one by overriding the field), and
 * a fresh in-memory origin quiesce barrier (proof rounds hold real exclusive leases on it).
 */
import { runSessionAssignment } from '../../src/server/core/ids/broker-assignment.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { createHash } from 'node:crypto'
import { BrokerWireAuthCustody } from '../../src/server/boundary/transport/wire-auth-atoms.ts'
import {
  freezeHostArmIdentity,
  type HostArmIdentity,
} from '../../src/server/core/ports/arm-identity-port.ts'
import {
  OriginQuiesceBarrierRegistry,
  type OriginQuiesceBarrier,
} from '../../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { PersonaAuthCustody } from '../../src/server/boundary/transport/persona-auth-custody.ts'
import { sharedPrincipalAddressedAmong } from '../../src/server/boundary/transport/persona-principal-vetoes.ts'
import type { RuntimeHttpRequest } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { RecordedRequestExchange } from '../../src/server/core/ports/recorded-exchange.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
  type CodingProvePersonaInfo,
  type ProveHostCore,
  type ProveKernelSnapshotPort,
  type ProveOriginQuiescePort,
} from '../../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_ROLE_DENIAL_WITNESSES,
  type ProveEvidenceBinding,
  type ProveRoleWitnessPort,
  type ProveRoleWitnesses,
  type ProveSessionEnd,
  type ProveSessionEndingRoundPort,
  type SameOriginTranscript,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { NO_REDEEMED_TOKEN_BROKER } from '../../src/server/verify/coding-prove/prove-redeemed-token-custody.ts'
import type {
  HostOrderFields,
  WitnessDispatchOrder,
} from '../../src/server/verify/coding-prove/prove-host-order.ts'
import { TEST_SOURCE_REPO } from './source-repo.ts'
import { valueOf } from './result-arms.ts'

/** Round-end jar disposal of a test host whose transport keeps no round jars. */
export const NO_SESSION_JARS: ProveSessionEnd = () => undefined

/**
 * The run broker's session-ending port over a real `PersonaAuthCustody` of run `runKey`, exactly as the broker binds it
 * (`openSessionEndingRound` + `addressesSharedPrincipal`); `onOpen` observes each round's protected persona set.
 */
export function sessionEndingRoundsOver(
  custody: PersonaAuthCustody,
  runKey: string,
  onOpen: (shared: ReadonlySet<string>) => void = () => undefined,
): ProveSessionEndingRoundPort {
  return {
    kind: 'bound',
    open: shared => {
      onOpen(shared)
      return custody.leases.openSessionEndingRound(runKey, shared)
    },
    addressesSharedPrincipal: (pathname, shared) =>
      sharedPrincipalAddressedAmong(custody, runKey, pathname, shared),
    // This host's transport judges no session, so its hops carry no stamp to ask about.
    verifySessions: async () => [],
  }
}

/** The prove quiesce port over an in-process run barrier; `workerId` is the identity the transport enters hops as. */
export function barrierQuiescePort(
  barrier: OriginQuiesceBarrier,
  workerId: string,
): ProveOriginQuiescePort {
  return {
    kind: 'bound',
    acquire: (origin, signal, hold) => barrier.acquireHoldLease({ origin, workerId, signal, hold }),
    release: (leaseToken, end) => {
      if (end === 'round_end') barrier.retireUncertainEpoch(leaseToken)
      return barrier.releaseLease(leaseToken)
    },
    snapshot: leaseToken => barrier.snapshotLease(leaseToken),
    holdDeadline: leaseToken => barrier.holdDeadlineMs(leaseToken),
    renewHold: leaseToken => barrier.renewHold(leaseToken),
    assignmentOf: () => runSessionAssignment(workerId),
  }
}

/** The loopback origin a core-only test's prove host targets when the round's exchanges name no other. */
export const TEST_PROVE_ORIGIN = 'http://127.0.0.1:9'

/** A prove send bound to no wire: a core-only test settles recorded exchanges and must never dispatch a hop. */
const noWireProveSend: CodingProveHostOptions['send'] = async () => {
  throw new Error('test prove core: no wire transport bound (settle recorded exchanges only)')
}

/**
 * The ONE canonical typed test `ProveHostCore`: the production `buildProveHostCore` over {@link proveHostTestPorts}
 * (explicit `unavailable` / `unbound` ports), no personas, a wire-less send and {@link TEST_PROVE_ORIGIN}; a test binds
 * any host option by overriding it (`personas`, `evidence`, `kernelSnapshots`, `onCounter`, ...). Never a hand-rolled
 * partial core cast through `unknown`: every member a settlement reads is the real run-scoped state.
 */
export function testProveHostCore(opts: Partial<CodingProveHostOptions> = {}): ProveHostCore {
  return buildProveHostCore({
    runId: 'test-run',
    targetOrigin: TEST_PROVE_ORIGIN,
    send: noWireProveSend,
    personas: [],
    ...proveHostTestPorts(),
    ...opts,
  })
}

/** An authenticated test persona with no attested routing headers (the grant projection's `{}`). */
export function testProvePersona(
  id: string,
  tenant: string | null,
  role: string | null = 'member',
): CodingProvePersonaInfo {
  return { id, tenant, role, authenticated: true, routingHeaders: {} }
}

/**
 * A `recorded` evidence binding over a REAL `HostFactLog` that sealed every round exchange except `unsealed` (the
 * host-recorded request / response planes of each hop, attributed to its actor persona).
 */
export function sealedRoundEvidence(
  exchanges: readonly RecordedProveExchange[],
  unsealed: ReadonlySet<string> = new Set(),
): Extract<ProveEvidenceBinding, { readonly kind: 'recorded' }> {
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  for (const ex of exchanges) {
    if (unsealed.has(ex.exchangeId)) continue
    factLog.recordExchange({
      exchangeId: ex.exchangeId,
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders,
      rawRequestBody: ex.requestBody ?? null,
      responseHeaders: ex.responseHeaders,
      rawResponseBody: ex.responseBody,
      actor: ex.actorPersona,
    })
    recordedIds.add(ex.exchangeId)
  }
  return { kind: 'recorded', factLog, recordedIds }
}

type BoundKernelSnapshotTaps = Omit<
  Extract<ProveKernelSnapshotPort, { readonly kind: 'bound' }>,
  'kind'
>

/** A `bound` Kernel-Input Snapshot port: the taps a test observes, every other tap a no-op (never persisted). */
export function boundKernelSnapshotTestPort(
  taps: Partial<BoundKernelSnapshotTaps>,
): ProveKernelSnapshotPort {
  return {
    kind: 'bound',
    onTenancyCanaryEvaluated: () => undefined,
    onProjectorSettled: () => undefined,
    onCausalProofEvaluated: () => undefined,
    onScenarioOracleEvaluated: () => undefined,
    onDirectKernelEvaluated: () => undefined,
    ...taps,
  }
}

export function proveHostTestPorts(
  evidence: ProveEvidenceBinding = { kind: 'unbound', reason: 'test_no_fact_log' },
): Pick<
  import('../../src/server/verify/coding-prove/prove-host.ts').CodingProveHostOptions,
  | 'accountStanding'
  | 'evidence'
  | 'runtime'
  | 'kernel'
  | 'endSession'
  | 'sessionEndingRounds'
  | 'redeemedTokens'
  | 'oobCustody'
  | 'sourceRepo'
  | 'declaredRoutes'
  | 'kernelSnapshots'
  | 'getRoleDenialWitnesses'
  | 'forkRoleWitnesses'
  | 'browserPort'
  | 'sendWebsocket'
  | 'originQuiesce'
  | 'fsSentinels'
  | 'credentialVault'
  | 'targetLogs'
  | 'dbSnapshots'
  | 'planeCaptures'
  | 'forkUniverse'
  | 'statementJournal'
  | 'runHorizon'
> {
  return {
    accountStanding: { kind: 'incomplete', why: 'no_set_up_record' },
    evidence,
    runtime: liveHostRuntime,
    kernel: createKernel(),
    endSession: NO_SESSION_JARS,
    sessionEndingRounds: { kind: 'unavailable', reason: 'test_no_run_broker' },
    redeemedTokens: NO_REDEEMED_TOKEN_BROKER,
    oobCustody: { kind: 'unavailable', reason: 'test_no_oob_broker' },
    sourceRepo: TEST_SOURCE_REPO,
    declaredRoutes: { kind: 'unavailable', reason: 'test_no_declared_routes' },
    kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    forkRoleWitnesses: { kind: 'unavailable', reason: 'test_no_role_denial_ledger' },
    browserPort: { kind: 'unavailable', reason: 'test_no_rendered_browser' },
    sendWebsocket: { kind: 'unavailable', reason: 'test_no_websocket_transport' },
    originQuiesce: barrierQuiescePort(
      new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('test-run'),
      'test:prove',
    ),
    fsSentinels: { kind: 'host_local_tmp', reason: 'test_loopback_colocated_target' },
    credentialVault: { kind: 'unavailable', reason: 'test_no_credential_vault' },
    targetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
    dbSnapshots: { kind: 'unavailable', reason: 'test_default' },
    planeCaptures: { kind: 'unavailable', reason: 'test_no_lab_ext' },
    forkUniverse: { kind: 'unavailable', reason: 'test_no_lab_fork' },
    statementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
    runHorizon: { kind: 'unbounded', reason: 'test_round_timeout_only' },
  }
}

/**
 * The ONE canonical test factory for a `bound` role-witness port over a fake witness source (a test with a real
 * `LiveRoleDenialLedger` binds it through the production `createRoleWitnessPort`). `aliveProbeTarget` defaults to no
 * observed alive probe target; `dispatchOrderOf` to {@link sequentialTestDispatchOrder}; `sameOriginExchanges` to a
 * `truncated` transcript (a fake witness source records no veto transcript: no soft-200 witness ever verifies).
 */
export function boundRoleWitnessTestPort(
  witnesses: ProveRoleWitnesses,
  dispatchOrderOf: (
    exchange: RecordedRequestExchange,
  ) => WitnessDispatchOrder | null = sequentialTestDispatchOrder(),
  sameOriginExchanges: (origin: string) => SameOriginTranscript = () => ({ kind: 'truncated' }),
): ProveRoleWitnessPort {
  return {
    kind: 'bound',
    witnesses,
    vetoWitnesses: () => [],
    dispatchOrderOf,
    sameOriginExchanges,
  }
}

/**
 * A fake ledger's n14 dispatch order: each witness id, in first-query order, was dispatched only after every earlier one
 * completed (`sentAfter = seq - 1`), i.e. a ledger that recorded the fake witnesses one after another.
 */
export function sequentialTestDispatchOrder(): (
  exchange: RecordedRequestExchange,
) => WitnessDispatchOrder {
  const order = new Map<string, number>()
  return ({ exchangeId }) => {
    if (!order.has(exchangeId)) order.set(exchangeId, order.size + 1)
    const seq = order.get(exchangeId)!
    return { seq, sentAfter: seq - 1 }
  }
}

/**
 * The ONE canonical test fact-log sequencer for RBAC settlement (`ProveRbacSettlementDeps.factLogSeqOf`): a round
 * exchange sits at its round `seq` past every ledger witness, and each other (ledger-recorded) id takes the next earlier
 * fact-log slot in first-query order, i.e. the order a real fact log recorded the pre-round witnesses.
 */
export function preRoundFactLogTestSeq(
  round: () => readonly { readonly exchangeId: string; readonly seq: number }[],
): (exchangeId: string) => number {
  const ledger = new Map<string, number>()
  return id => {
    const hop = round().find(e => e.exchangeId === id)
    if (hop) return 1_000_000 + hop.seq
    if (!ledger.has(id)) ledger.set(id, ledger.size)
    return ledger.get(id)!
  }
}

/**
 * The ONE canonical test host-order stamper of a sequential round (`ProveRbacSettlementDeps.hostOrder`), as the prove
 * host's dispatch stamps it: hop `seq` n was sent at tick `2n-1` and completed at tick `2n`; a non-round id is unstamped.
 */
export function sequentialRoundHostOrder(
  round: () => readonly { readonly exchangeId: string; readonly seq: number }[],
): (exchangeId: string) => HostOrderFields {
  return id => {
    const hop = round().find(e => e.exchangeId === id)
    return hop
      ? { sentOrder: 2 * hop.seq - 1, doneOrder: 2 * hop.seq }
      : { sentOrder: null, doneOrder: null }
  }
}

/** A fake transport's deterministic, secret-free credential attestation of `persona` (the broker hashes the wire). */
export function testCredentialFingerprint(persona: string): string {
  return createHash('sha256').update(`kovo.test-credential\0${persona}`).digest('hex')
}

/**
 * A fake `RequestBroker.executeHttp` result's persona-credential attestation (what the real broker stamps on a vault-
 * credentialed persona hop): authenticated wire provenance plus the persona's `testCredentialFingerprint`.
 */
export function fakeBrokerPersonaAttestation(persona: string, headerName = 'authorization') {
  return {
    credentialFingerprint: testCredentialFingerprint(persona),
    wireCredentialProvenance: {
      authenticated: true,
      source: 'persona_vault' as const,
      sources: ['persona_vault' as const],
      personaHandle: persona,
      session: null,
      headerNames: [headerName],
      cookieNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
      vaultHeaderNames: [headerName],
      callerAuthHeaderNames: [],
      authMutated: false,
    },
  }
}

/**
 * `personas` with every authenticated, unattested entry given its `testCredentialFingerprint`: a fake transport attests
 * no wire credential, and the prove host never synthesizes one (`credential_fingerprint_unattested`).
 */
export function attestedPersonas(
  personas: readonly CodingProvePersonaInfo[],
): CodingProvePersonaInfo[] {
  return personas.map(p =>
    p.authenticated && !p.credentialFingerprint
      ? { ...p, credentialFingerprint: testCredentialFingerprint(p.id) }
      : p,
  )
}

const PASSIVE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

/**
 * A fake transport's barrier entry, exactly like the hosted adapter / broker: a hop carrying the round's `leaseToken`
 * re-enters its `EXCLUSIVE_PROVE` hold as `workerId`; any other hop enters on its own per-hop lease (explore). Returns
 * the hop's release (call it when the response settles).
 */
export async function enterBarrierLikeTransport(
  barrier: OriginQuiesceBarrier,
  req: RuntimeHttpRequest,
  signal: AbortSignal,
  workerId: string,
): Promise<() => void> {
  const origin = new URL(req.url).origin
  const mutating = !PASSIVE_METHODS.has(req.method.toUpperCase())
  if (req.leaseToken !== undefined) {
    const base = { origin, leaseToken: req.leaseToken, workerId, signal }
    const hop = valueOf(await barrier.enterHop({ ...base, mode: 'EXCLUSIVE_PROVE', mutating }))
    return () => hop.release()
  }
  const leaseToken = barrier.openLease({ origin, workerId: `${workerId}:hop` })
  const mode = mutating ? 'EXPLORE_MUTATION' : 'PASSIVE_READ'
  const base = { origin, leaseToken, workerId: `${workerId}:hop`, signal }
  const hop = valueOf(await barrier.enterHop({ ...base, mode }))
  return () => (hop.release(), barrier.releaseLease(leaseToken))
}

/**
 * The canonical test `ProveRbacSettlementDeps.smallDomainK6` of a round with no K6 claim (the role-premise kernel
 * settles every probe); a K6 RBAC test binds the production `settleRbacSmallDomainK6` instead.
 */
export const NO_SMALL_DOMAIN_K6 = async (): Promise<{ readonly kind: 'not_applicable' }> => ({
  kind: 'not_applicable',
})

/**
 * The canonical test `ProveRbacSettlementDeps.wireAuthCustodyOf` of a round with no bound fact log (every hop seals
 * unattested, so the kernel reads the header plane); a custody test binds `factLogWireAuthCustody` instead.
 */
export const NO_WIRE_AUTH_CUSTODY = (): {
  readonly kind: 'unprojected'
  readonly reason: 'fact_log_unbound'
} => ({ kind: 'unprojected', reason: 'fact_log_unbound' })

/**
 * The canonical test `ProveRbacSettlementDeps.armIdentityOf` of a round with no bound fact log: every hop reads the
 * live view's `fact_log_unbound` identity (`recordedArmIdentityOf`), never the pre-W1 legacy marker.
 */
export const NO_ARM_IDENTITY = (): {
  readonly kind: 'unattested'
  readonly reason: 'fact_log_unbound'
} => ({
  kind: 'unattested',
  reason: 'fact_log_unbound',
})

/**
 * The arm identity stamp of a test transport that dials the target itself instead of riding a `RequestBroker` (whose
 * exchanges carry their own): a persona's hop holds exactly its vault `Authorization`, an anonymous hop no atom.
 */
export function bearerArmIdentityStamp(): (hop: {
  readonly persona: { readonly id: string; readonly tenant: string | null } | null
  readonly authorization: string | undefined
}) => Readonly<HostArmIdentity> {
  const custody = new BrokerWireAuthCustody()
  const run = 'test-direct-dial'
  return ({ persona, authorization }) => {
    const base = { kind: 'attested', domain: custody.domain(run), negotiation: [] }
    if (persona === null || authorization === undefined)
      return freezeHostArmIdentity({ ...base, principal: { kind: 'anonymous' }, atoms: [] })
    const valueHmac = custody.bind(run, authorization)
    const source = { kind: 'persona_vault', persona: persona.id }
    return freezeHostArmIdentity({
      ...base,
      principal: {
        ...{ kind: 'persona', handle: persona.id, tenant: persona.tenant },
        vaultAtomHmacs: [valueHmac],
      },
      atoms: [{ carrier: 'header', name: 'authorization', valueHmac, source }],
    })
  }
}
