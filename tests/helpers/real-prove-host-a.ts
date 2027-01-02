/**
 * What a live run puts around its prove host core (`testProveHostCore`), made by the product's own parts:
 *   - its role witnesses: the role-denial ledger, bound by the port the seam binds and fed with what the run saw before
 *     the round;
 *   - a script page whose first `goto` never came through: the page's own entry custody, which was told of no document.
 */
import assert from 'node:assert/strict'
import { NO_LIVE_LEASE } from '../../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { openLiveEntryCustody } from '../../src/server/boundary/browser/scoped-browser-live-page-entry.ts'
import type { LiveNavCustody } from '../../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { createRoleWitnessPort } from '../../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../../src/server/engine/live-role-denial-ledger.ts'
import type { ProveRoleWitnessPort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { sentHeadersOf } from '../../src/server/boundary/transport/broker-outbound-request-plane.ts'

/** A page one account of a tenant was served and another account of it was refused (`403`), both as JSON. */
export interface SeenDenial {
  readonly tenant: string
  readonly origin: string
  readonly path: string
  readonly served: string
  readonly refused: string
}

/** The ledger of a run that saw `denials`, in order; none: a run that watched and saw no one refused. */
export function ledgerRoleWitnesses(denials: readonly SeenDenial[] = []): ProveRoleWitnessPort {
  const ledger = new LiveRoleDenialLedger({})
  for (const [i, { tenant, origin, path, served, refused }] of denials.entries())
    for (const [credKey, status] of [
      [served, 200],
      [refused, 403],
    ] as const) {
      const seq = ledger.dispatchOrder() + 1
      ledger.recordExchange({
        ...{ exchangeId: `seen-${i}-${credKey}`, origin, method: 'GET', pathAndQuery: path },
        ...{ status, credKey, tenant, dispatchedAfter: seq - 1 },
        requestHeaders: sentHeadersOf({}),
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: status === 200 ? '{"ok":true}' : '{"error":"forbidden"}',
        session: { kind: 'unattested' },
        hostOrder: { kind: 'fact_log', seq },
      })
    }
  return createRoleWitnessPort(ledger)
}

/** The custody of a script page on which no document was ever loaded. */
export const unenteredPage = (): LiveNavCustody =>
  openLiveEntryCustody(
    'jar-of-the-page',
    { kind: 'navigate' },
    () => undefined,
    () => [],
    () => NO_LIVE_LEASE,
    () => false,
  ).custody

/** The host never turned to a browser to render the arms: their answers redirect, or are no page a browser shows. */
export const assertNoPageRendered = (counters: readonly string[]): void =>
  assert.deepEqual(
    counters.filter(c => c.startsWith('coding_prove.live_nav_witness.')),
    [],
  )
