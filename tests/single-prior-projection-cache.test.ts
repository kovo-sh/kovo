/**
 * EP-W1 M4c: the tenancy `priorRunGrants` and the PGT-E1 causal run ledger read ONE `WeakMap`-cached per-fact kernel
 * projection (`projectKernelExchange`), a broker-cut response is never decoded into a structured view, and the
 * `tenancy_handle_squat` round sits on the run-wide axis (`roundKernelView`), never the retired mixed C53-only stamp.
 *
 * Defensive QA verification only: in-memory fact log, no network.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { roundKernelView } from '../src/server/verify/coding-prove/prove-derived-copy-plan.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import * as priorRunGrants from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { recordedExchangeOfFact } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'

/** A round whose host dispatched nothing: every exchange reads unstamped. */
const UNSTAMPED_ROUND = {
  choreography: newRoundChoreographyState(),
  hostClock: newRoundOrderClock(),
} as RoundState

const { projectKernelExchange, proveCausalRunLedger } = priorRunGrants

const ORIGIN = 'http://127.0.0.1:4100'

const dir = {
  personaInfoOf: (p: string) =>
    p === 'owner_b' ? { tenant: 'tenant-b', role: 'owner' } : { tenant: null, role: null },
  credentialFingerprintOf: (p: string) => `fp-${p}`,
}

const recorded = (factLog: HostFactLog) =>
  ({ kind: 'recorded', factLog, recordedIds: new Set<string>() }) as const

function brokerHop(
  log: HostFactLog,
  hop: {
    readonly exchangeId: string
    readonly contentType: string
    readonly body: string
    readonly bodyTruncated: boolean
  },
): Readonly<HostExchangeFact> {
  const pathAndQuery = `/api/docs/${hop.exchangeId}`
  return log.recordBrokerExchange(
    hop.exchangeId,
    { origin: ORIGIN, method: 'GET', pathAndQuery, persona: 'owner_b' },
    {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
      personaHandle: 'owner_b',
      status: 200,
      reqHeaders: {},
      respHeaders: { 'content-type': hop.contentType },
      body: hop.body,
      durationMs: 1,
      bodyTruncated: hop.bodyTruncated,
    },
  )
}

const JSON_BODY = '{"id":"d-1","owner":"tenant-b"}'
const FLIGHT_BODY = '0:{"a":"$@1"}\n1:{"id":"doc_1","title":"t"}\n'

describe('a broker-cut response is never decoded (fail closed on truncation)', () => {
  it('a truncated JSON / RSC Flight capture keeps its raw bytes but no structured decode; whole twins decode', () => {
    const log = new HostFactLog()
    const json = { contentType: 'application/json', body: JSON_BODY }
    const flight = { contentType: 'text/x-component', body: FLIGHT_BODY }
    const cutJson = brokerHop(log, { exchangeId: 'cut_json', ...json, bodyTruncated: true })
    const cutFlight = brokerHop(log, { exchangeId: 'cut_flight', ...flight, bodyTruncated: true })
    const wholeJson = brokerHop(log, { exchangeId: 'whole_json', ...json, bodyTruncated: false })
    const wholeFlight = brokerHop(log, { exchangeId: 'whole_fl', ...flight, bodyTruncated: false })

    for (const cut of [cutJson, cutFlight]) {
      const view = recordedExchangeOfFact(cut)
      assert.equal(view.responseJson, undefined, `${cut.exchangeId}: a cut body never decodes`)
      assert.equal(
        view.responseBody,
        cut.rawResponseBody,
        'the raw bytes still ride for the kernel seal',
      )
      assert.equal(view.responseHeaders?.['x-kovo-truncated'], '1')
    }
    assert.deepEqual(recordedExchangeOfFact(wholeJson).responseJson, JSON.parse(JSON_BODY))
    assert.deepEqual(recordedExchangeOfFact(wholeFlight).responseJson, { id: 'doc_1', title: 't' })

    const grants = provePriorRunGrantsWithCustody(recorded(log), [], dir).priorRunGrants
    const byId = new Map(grants.map(g => [g.exchangeId, g] as const))
    assert.equal('responseJson' in byId.get('cut_json')!, false)
    assert.equal('responseJson' in byId.get('cut_flight')!, false)
    assert.deepEqual(byId.get('whole_json')!.responseJson, JSON.parse(JSON_BODY))
  })
})

describe('one WeakMap-cached kernel projection per host fact', () => {
  function runLog(): HostFactLog {
    const log = new HostFactLog()
    for (const exchangeId of ['sib_a', 'sib_b']) {
      const d = originDispatchLedgerOf(log).dispatch(ORIGIN, 'POST', { kind: 'canonical' })
      d.admitted()
      d.recorded(
        log.recordExchange({
          exchangeId,
          method: 'POST',
          origin: ORIGIN,
          pathAndQuery: `/api/docs/${exchangeId}/shares`,
          status: 201,
          requestHeaders: { 'content-type': 'application/json' },
          rawRequestBody: '{"role":"viewer"}',
          responseHeaders: { 'content-type': 'application/json' },
          rawResponseBody: '{"ok":true}',
          actor: 'owner_b',
        }),
      )
      d.settle()
    }
    return log
  }

  it('repeated rounds hit the cache: same frozen projection, unchanged prior grants and causal ledger', () => {
    const log = runLog()
    const fact = log.getExchange('sib_a')!
    const first = projectKernelExchange(fact)
    assert.equal(projectKernelExchange(fact), first, 'a second read is a cache hit (same object)')
    assert.ok(
      Object.isFrozen(first) && Object.isFrozen(first.recorded) && Object.isFrozen(first.raw),
    )
    assert.ok(
      Object.isFrozen(first.recorded.requestHeaders) && Object.isFrozen(first.raw.responseHeaders),
    )
    assert.throws(() => {
      ;(first.raw.requestHeaders as Record<string, string>)['x-forged'] = '1'
    }, TypeError)

    const evidence = recorded(log)
    const round1 = provePriorRunGrantsWithCustody(evidence, [], dir).priorRunGrants
    const round2 = provePriorRunGrantsWithCustody(evidence, [], dir).priorRunGrants
    assert.deepEqual(round2, round1, 'a later round reads the identical projection')
    assert.deepEqual(
      round1.map(g => [g.exchangeId, g.seq, g.factLogSeq, g.requestBody, g.responseJson]),
      [
        ['sib_a', 1, 1, '{"role":"viewer"}', { ok: true }],
        ['sib_b', 2, 2, '{"role":"viewer"}', { ok: true }],
      ],
    )
    assert.equal(
      round1[0]!.requestHeaders,
      first.recorded.requestHeaders,
      'the grant reads the cached view',
    )

    const ledger = proveCausalRunLedger(evidence, [], [] as readonly RawFactExchangeInput[], {
      personaInfoOf: dir.personaInfoOf,
      onCounter: () => undefined,
    })
    assert.equal(ledger.kind, 'run_window')
    if (ledger.kind !== 'run_window') return
    const prior = ledger.priorRunExchanges.find(x => x.exchangeId === 'sib_a')!
    assert.equal(
      prior.requestHeaders,
      first.raw.requestHeaders,
      'the causal ledger reads the same projection',
    )
    assert.deepEqual(
      [prior.seq, prior.requestBody, prior.responseBody, prior.actorPersona],
      [1, '{"role":"viewer"}', '{"ok":true}', 'owner_b'],
    )
    // c60-f2d4b85f59: the host-resolved tenant / role of the persona the hop rode (never `tenant: null`).
    assert.deepEqual([prior.tenant, prior.role], ['tenant-b', 'owner'])
    assert.equal(
      projectKernelExchange(fact),
      first,
      'no consumer replaced or mutated the cached projection',
    )
  })
})

describe('the handle-squat round sits on the run-wide axis', () => {
  it('the mixed C53-only round stamp is retired; the round view stamps fact seq + dispatch span', () => {
    assert.equal('roundExchangeStamps' in priorRunGrants, false)
    const log = new HostFactLog()
    const d = originDispatchLedgerOf(log).dispatch(ORIGIN, 'GET', { kind: 'canonical' })
    d.admitted()
    d.recorded(
      log.recordExchange({
        exchangeId: 'r_probe',
        method: 'GET',
        origin: ORIGIN,
        pathAndQuery: '/api/docs/d-1',
        status: 200,
        actor: 'member_a',
      }),
    )
    d.settle()
    const probe = {
      exchangeId: 'r_probe',
      seq: 7,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/docs/d-1',
      pathAndQuery: '/api/docs/d-1',
      query: {},
      requestHeaders: {},
      status: 200,
      responseHeaders: {},
      responseBody: '{}',
      responseJson: {},
      actorPersona: 'member_a',
      actorTenant: 'tenant-a',
      actorRole: 'member',
      credentialFingerprint: 'fp-member_a',
    } as unknown as RecordedProveExchange
    const view = roundKernelView(recorded(log), UNSTAMPED_ROUND, () => {})(probe)
    assert.equal(view.seq, 1, 'the round seq is replaced by the fact-log seq')
    assert.equal(view.factLogSeq, 1)
    assert.equal(typeof view.sentOrder, 'number')
    assert.equal(typeof view.doneOrder, 'number')
  })
})
