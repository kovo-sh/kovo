/**
 * Two real parts of a prove host (`testProveHostCore`) whose round was recorded ahead of the test: the run's fact log, and its
 * ledger of who was refused what another account of the same tenant was served.
 */
import {
  createForkRoleWitnessPort,
  createRoleWitnessPort,
} from '../../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog, type HostExchangeFactInput } from '../../src/server/host-fact-log.ts'
import type {
  ProveEvidenceBinding,
  ProveRoleWitnessPort,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { recordSequential } from './live-denial-sequential.ts'
import { sentHeadersOf } from '../../src/server/boundary/transport/broker-outbound-request-plane.ts'

/** The fact log of a run that sent `facts` in this order. Unlike `sealedRoundEvidence` a fact may carry its wire custody. */
export function recordedFacts(
  facts: readonly HostExchangeFactInput[],
): Extract<ProveEvidenceBinding, { readonly kind: 'recorded' }> {
  const factLog = new HostFactLog()
  for (const fact of facts) factLog.recordExchange(fact)
  return { kind: 'recorded', factLog, recordedIds: new Set(facts.map(f => f.exchangeId)) }
}

/** One `GET` of `path` that `served` was answered with 200 and `refused`, of the same tenant, with 403. */
export interface RecordedDenial {
  readonly tenant: string
  readonly origin: string
  readonly path: string
  readonly served: string
  readonly refused: string
}

/** `ledger` sees both hops of each denial, in this order. */
export function feedDenials(
  ledger: LiveRoleDenialLedger,
  denials: readonly RecordedDenial[],
): void {
  denials.forEach(({ tenant, origin, path, served, refused }, i) => {
    const hop = {
      ...{ tenant, origin, method: 'GET', pathAndQuery: path },
      requestHeaders: sentHeadersOf({}),
      responseHeaders: { 'content-type': 'application/json' },
    }
    recordSequential(ledger, {
      ...{ ...hop, exchangeId: `denial-${i}-served`, credKey: served },
      ...{ status: 200, responseBody: '{"id":"s-1","plan":"team"}' },
    })
    recordSequential(ledger, {
      ...{ ...hop, exchangeId: `denial-${i}-refused`, credKey: refused },
      ...{ status: 403, responseBody: '{"error":"forbidden"}' },
    })
  })
}

/** The role witnesses of a run whose ledger saw these denials, and nothing else. */
export function recordedDenials(denials: readonly RecordedDenial[] = []): ProveRoleWitnessPort {
  const ledger = new LiveRoleDenialLedger({})
  feedDenials(ledger, denials)
  return createRoleWitnessPort(ledger)
}

/** The role witnesses of a round on its own fork: `fork` happened there, `live` on the live target. */
export function forkRecordedDenials(
  live: readonly RecordedDenial[],
  fork: readonly RecordedDenial[],
): ProveRoleWitnessPort {
  const ledger = new LiveRoleDenialLedger({})
  feedDenials(ledger, live)
  const port = createForkRoleWitnessPort(ledger)
  if (port.kind !== 'bound') throw new Error(port.reason)
  const { witnesses } = port.open('fork-1')
  const own = ledger.forks.ledgerOf('fork-1')
  if (own === null) throw new Error('fork-1 has no ledger')
  feedDenials(own, fork)
  return witnesses
}

/** `fact` of a persona whose session cookies the target had first handed to a guest: the broker stamped them as a guest's. */
export function withPromotedGuestCookies(fact: HostExchangeFactInput): HostExchangeFactInput {
  const custody = fact.wireAuthCustody
  if (!custody || custody.hostPersonaBinding.kind !== 'persona') return fact
  const guestAtomHmacs = custody.wireCredentialAtoms.map(a => a.valueHmac)
  return { ...fact, wireAuthCustody: { ...custody, guestAtomHmacs } }
}
