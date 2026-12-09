/**
 * The ONE canonical test factory for `CodingProveHost`'s explicit seam ports (SEAM-ADT-AUDIT): an `unbound` fact-log
 * evidence binding unless the test records one, a fresh confirmation kernel, no host-held session jars, and explicit
 * `unavailable` role-denial ledger / rendered browser / WebSocket ports (a test binds one by overriding the field).
 */
import { createKernel } from '../../src/server/kernel/index.ts'
import {
  NO_ROLE_DENIAL_WITNESSES,
  NO_SESSION_JARS,
  type ProveEvidenceBinding,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'

export function proveHostTestPorts(
  evidence: ProveEvidenceBinding = { kind: 'unbound', reason: 'test_no_fact_log' },
): Pick<
  import('../../src/server/verify/coding-prove/prove-host.ts').CodingProveHostOptions,
  | 'evidence'
  | 'kernel'
  | 'endSession'
  | 'oobCustody'
  | 'guardAnchors'
  | 'kernelSnapshots'
  | 'getRoleDenialWitnesses'
  | 'browserPort'
  | 'sendWebsocket'
> {
  return {
    evidence,
    kernel: createKernel(),
    endSession: NO_SESSION_JARS,
    oobCustody: { kind: 'unavailable', reason: 'test_no_oob_broker' },
    guardAnchors: { kind: 'unavailable', reason: 'test_no_source_repo' },
    kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    browserPort: { kind: 'unavailable', reason: 'test_no_rendered_browser' },
    sendWebsocket: { kind: 'unavailable', reason: 'test_no_websocket_transport' },
  }
}
