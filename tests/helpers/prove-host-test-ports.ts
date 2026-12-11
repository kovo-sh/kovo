/**
 * The ONE canonical test factory for `CodingProveHost`'s explicit seam ports (SEAM-ADT-AUDIT): an `unbound` fact-log
 * evidence binding unless the test records one, a fresh confirmation kernel, no host-held session jars, and explicit
 * `unavailable` role-denial ledger / rendered browser / WebSocket ports (a test binds one by overriding the field), and
 * a fresh in-memory origin quiesce barrier (proof rounds hold real exclusive leases on it).
 */
import { createHash } from 'node:crypto'
import {
  OriginQuiesceBarrierRegistry,
  type OriginQuiesceBarrier,
} from '../../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { RuntimeHttpRequest } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import type {
  CodingProvePersonaInfo,
  ProveOriginQuiescePort,
} from '../../src/server/verify/coding-prove/prove-host-core.ts'
import {
  NO_ROLE_DENIAL_WITNESSES,
  NO_SESSION_JARS,
  type ProveEvidenceBinding,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'

/** The prove quiesce port over an in-process run barrier; `workerId` is the identity the transport enters hops as. */
export function barrierQuiescePort(
  barrier: OriginQuiesceBarrier,
  workerId: string,
): ProveOriginQuiescePort {
  return {
    kind: 'bound',
    acquire: (origin, signal) => barrier.acquireExclusiveLease({ origin, workerId, signal }),
    release: leaseToken => {
      barrier.retireUncertainEpoch(leaseToken)
      return barrier.releaseLease(leaseToken)
    },
  }
}

export function proveHostTestPorts(
  evidence: ProveEvidenceBinding = { kind: 'unbound', reason: 'test_no_fact_log' },
): Pick<
  import('../../src/server/verify/coding-prove/prove-host.ts').CodingProveHostOptions,
  | 'evidence'
  | 'kernel'
  | 'endSession'
  | 'oobCustody'
  | 'guardAnchors'
  | 'sourceRepo'
  | 'kernelSnapshots'
  | 'getRoleDenialWitnesses'
  | 'browserPort'
  | 'sendWebsocket'
  | 'originQuiesce'
  | 'fsSentinels'
> {
  return {
    evidence,
    kernel: createKernel(),
    endSession: NO_SESSION_JARS,
    oobCustody: { kind: 'unavailable', reason: 'test_no_oob_broker' },
    guardAnchors: { kind: 'unavailable', reason: 'test_no_source_repo' },
    sourceRepo: { kind: 'unavailable', reason: 'test_no_source_repo' },
    kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    browserPort: { kind: 'unavailable', reason: 'test_no_rendered_browser' },
    sendWebsocket: { kind: 'unavailable', reason: 'test_no_websocket_transport' },
    originQuiesce: barrierQuiescePort(
      new OriginQuiesceBarrierRegistry().forRun('test-run'),
      'test:prove',
    ),
    fsSentinels: { kind: 'host_local_tmp', reason: 'test_loopback_colocated_target' },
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
    const hop = await barrier.enterHop({ ...base, mode: 'EXCLUSIVE_PROVE', mutating })
    return () => hop.release()
  }
  const leaseToken = barrier.openLease({ origin, workerId: `${workerId}:hop` })
  const mode = mutating ? 'EXPLORE_MUTATION' : 'PASSIVE_READ'
  const base = { origin, leaseToken, workerId: `${workerId}:hop`, signal }
  const hop = await barrier.enterHop({ ...base, mode })
  return () => (hop.release(), barrier.releaseLease(leaseToken))
}
