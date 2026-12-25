/**
 * Post-merge P0 pmr-18079c0d2585 / pmr-d51408eb5093 (Rung 1, hermetic, `$0`, < 1s) over the REAL hop tap,
 * `RunSurfaceAdapter` and `proveDispositionOf`: a flagless prove (no `--op`) settles the very operation the hop tap
 * sighted. The prove side's attested facts (`dispatchIdentityOf` of the recorded exchange, as `prove-host` and the
 * rejection diagnostics stamp them) carry the front-controller dispatch query and the override verb, so a confirmed
 * `POST /index.php?action=remove` or an override `DELETE /api/items/:id` leaves `unprovedLive2xxOps` and closes its
 * exact-method family, while a sibling action stays owed.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  dispositionKeyOf,
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  type DispatchRequest,
  dispatchIdentityOf,
} from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'
import { answered2xxOps } from './helpers/route-coverage.ts'

const TARGET = 'http://app-a.test'
const ORACLE = 'cross_tenant_write'
let seq = 0

function harness() {
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: () => undefined,
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'bob', authenticated: true },
    ],
    onAnomaly: () => undefined,
  })
  const send = (method: string, path: string, o: Partial<HopSpec> = {}) =>
    ledger.recordHop(
      tappedHop({
        url: `${TARGET}${path}`,
        method,
        persona: 'alice',
        status: 200,
        exchangeId: `ad${(seq += 1)}`,
        ...o,
      }),
    )
  const answered = () => answered2xxOps(ledger)
  return { send, answered }
}

/** A recorded prove exchange's request facts; `script` is the script-authored URL (defaults to the sent one). */
const recorded = (
  method: string,
  path: string,
  o: { headers?: Record<string, string>; body?: string; script?: string } = {},
): DispatchRequest => ({
  origin: TARGET,
  method,
  pathAndQuery: path,
  rawRequestUrl: `${TARGET}${o.script ?? path}`,
  requestHeaders: o.headers ?? {},
  requestBody: o.body,
})

/** The confirmed outcome `prove-host` builds from its receipt probe (oracle-normalized, query-free path template). */
function confirmedOf(ex: DispatchRequest, pathTemplate: string) {
  const { method, dispatch } = dispatchIdentityOf(ex)
  return {
    confirmed: true,
    receiptId: 'rc-1',
    pathTemplate,
    probeMethod: method,
    probeDispatch: dispatch,
    probeProtocolOp: null,
  }
}

describe('a flagless prove settles the operation the hop tap sighted', () => {
  test('a confirmed front-controller action settles itself, never its sibling action', () => {
    const { send, answered } = harness()
    for (const persona of ['alice', 'bob'])
      for (const path of ['/index.php?action=remove&id=7', '/index.php?action=export'])
        send('POST', path, { persona })
    const REMOVE = 'POST /index.php?action=remove'
    assert.deepEqual(answered(), [REMOVE, 'POST /index.php?action=export'])
    const outcome = confirmedOf(recorded('POST', '/index.php?id=7&action=remove'), '/index.php')
    const d = proveDispositionOf({ oracle: ORACLE }, outcome)
    assert.equal(dispositionKeyOf(d), `${REMOVE} ${ORACLE}`)
    assert.equal(settlesOperation(d), true)
  })

  test('a host-anchored rejection keys its decisive probe with the same dispatch', () => {
    const { method, dispatch } = dispatchIdentityOf(recorded('POST', '/index.php?action=remove'))
    const d = proveDispositionOf(
      { oracle: ORACLE },
      {
        confirmed: false,
        reasonCode: 'probe_not_2xx',
        decisive: {
          probe: {
            probeMethod: method,
            dispatch,
            wireRoute: '/index.php',
            probeAnchor: 'tagged',
            persona: 'bob',
            protocolOp: null,
            accessDecision: 'observed',
          },
        },
      },
    )
    assert.equal(dispositionKeyOf(d), `POST /index.php?action=remove ${ORACLE}`)
  })

  test('a confirmed override POST settles the DELETE operation the tap sighted', () => {
    const FORM = 'application/x-www-form-urlencoded'
    const carriers: { headers: Record<string, string>; body?: string }[] = [
      { headers: { 'X-HTTP-Method-Override': 'DELETE' } },
      { headers: { 'content-type': FORM }, body: '_method=delete' },
    ]
    for (const req of carriers) {
      const { send, answered } = harness()
      send('POST', '/api/items/7', { req })
      assert.deepEqual(answered(), ['DELETE /api/items/:id'], JSON.stringify(req))
      const outcome = confirmedOf(recorded('POST', '/api/items/7', req), '/api/items/:id')
      const d = proveDispositionOf({ oracle: ORACLE }, outcome)
      assert.equal(dispositionKeyOf(d), `DELETE /api/items/:id ${ORACLE}`, JSON.stringify(req))
    }
  })

  test('a dispatch pair the egress substitution rewrote is dropped, as the hop tap drops a mint', () => {
    const ex = recorded('POST', '/index.php?action=plain-value', {
      script: '/index.php?action=handle-value',
    })
    assert.deepEqual(dispatchIdentityOf(ex), { method: 'POST', dispatch: '' })
  })
})
