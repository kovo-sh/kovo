/**
 * One access-control verdict closes access control on its row and judges only the served id it tested (Rung 1, hermetic, `$0`,
 * no internal mocks): on a request that names several served objects, `accessOpen` names whom no verdict judged on each of
 * them. Real host fact log, dispatch ledger, served-id reader, verdict recorder, surface adapter and open-work list.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  recordProveVerdict,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { servedIdParamsReader } from '../src/server/engine/coding-swarm/served-id-params.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { tappedHop } from './helpers/route-hops.ts'

const A = 'http://app-a.test'
const PATH = '/api/shipments'
const OWN = { orderId: '41001', warehouseId: '52001', note: 'first' }
const FOREIGN = { orderId: '41002', warehouseId: '52002' }
const JSON_TYPE = { 'content-type': 'application/json' }
type Fields = Readonly<Record<string, unknown>>
type Ending = 'confirmed' | 'enforced'

/** A run whose app has served every id above; `path` takes the writes. */
function run(path = PATH) {
  const factLog = new HostFactLog()
  const ledger = new RunSurfaceLedger()
  const servedIdParamsOf = servedIdParamsReader(factLog)
  const adapter = new RunSurfaceAdapter({
    ...{ target: A, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: ['ada', 'bob'].map(id => ({ id, authenticated: true })),
  })
  let n = 0
  const record = (
    actor: string,
    status: number,
    method: string,
    at: string,
    body: Fields | null,
  ) => {
    const sent = originDispatchLedgerOf(factLog).dispatch(A, method, { kind: 'canonical' })
    sent.admitted()
    const exchangeId = `x${++n}`
    const fact = factLog.recordExchange({
      ...{ exchangeId, origin: A, method, pathAndQuery: at, status, actor },
      requestHeaders: body === null ? {} : JSON_TYPE,
      rawRequestBody: body === null ? null : JSON.stringify(body),
      responseHeaders: JSON_TYPE,
      rawResponseBody:
        body === null
          ? JSON.stringify([OWN, FOREIGN].flatMap(o => [{ id: o.orderId }, { id: o.warehouseId }]))
          : '{}',
    })
    sent.recorded(fact)
    sent.settle()
    return exchangeId
  }
  record('ada', 200, 'GET', '/api/catalog', null)
  const row = () =>
    adapter
      .coverage()
      .open_operations.find(r => r.method === 'POST' && r.pathTemplate.startsWith(path))
  return {
    row,
    /** Whom the row names as not judged on every served id it was sent with. */
    unjudged: () => (row()?.accessOpen ?? []).map(f => f.persona),
    owesAccess: () => row()?.outstandingProofFamilies.includes('authz') === true,
    /** One explored write the app answered `status`. */
    send: (persona: string, body: Fields, status = 201) => {
      const exchangeId = record(persona, status, 'POST', path, body)
      const spec = { url: `${A}${path}`, method: 'POST', persona, status, exchangeId }
      adapter.recordHop(tappedHop({ ...spec, servedIdParamsOf }))
    },
    /** One settled access-control round: `control` (none: `null`), then the decisive probe. */
    prove: (
      persona: string,
      control: Fields | null,
      probe: Fields,
      ending: Ending = 'enforced',
    ) => {
      const controls = control === null ? [] : [record(persona, 201, 'POST', path, control)]
      const status = ending === 'enforced' ? 403 : 201
      const exchangeId = record(persona, status, 'POST', path, probe)
      const receipt = { round1: { exchangeIds: [...controls, exchangeId] }, round2: null }
      const bumps: string[] = []
      recordProveVerdict(
        { ledger, factLog, servedIdParamsOf, bump: name => void bumps.push(name) },
        ending === 'confirmed'
          ? {
              ...({ confirmed: true, oracle: 'tenancy_canary', round: 2 } as const),
              ...{ receiptId: `rc-${exchangeId}`, receipt },
              ...{ probeMethod: 'POST', pathTemplate: path, probeOrigin: A },
            }
          : {
              ...({ confirmed: false, oracle: 'tenancy_canary', round: 1 } as const),
              ...({ failedStage: 'kernel_prove', reasonCode: 'public_operation_veto' } as const),
              receipt,
              decisive: {
                probe: {
                  ...({ probeAnchor: 'tagged', accessDecision: 'observed' } as const),
                  ...{
                    probeMethod: 'POST',
                    dispatch: '',
                    wireRoute: path,
                    persona,
                    protocolOp: null,
                  },
                },
              },
            },
        exchangeId,
      )
      assert.match(bumps.join(), /^surface\.prove_outcome\./)
      return ledger
        .snapshot()
        .operations.flatMap(o => o.proofs)
        .at(-1)?.probedInput
    },
  }
}
const bodyParam = (name: string) => ({ kind: 'params', params: [{ plane: 'body', name }] })
const swap = (...names: (keyof typeof FOREIGN)[]) => ({
  ...OWN,
  ...Object.fromEntries(names.map(name => [name, FOREIGN[name]])),
})

describe('a write that names two served objects', () => {
  it('an enforced orderId closes the row and leaves warehouseId a fact until it is proved', () => {
    const s = run()
    s.send('ada', OWN)
    assert.deepEqual(s.row()?.wireObservedServedIdParams, ['orderId', 'warehouseId'])
    assert.deepEqual(s.prove('ada', OWN, swap('orderId')), bodyParam('orderId'))
    assert.deepEqual([s.owesAccess(), s.row()?.servedOwners, s.unjudged()], [false, [], ['ada']])
    s.prove('ada', OWN, swap('orderId'))
    assert.deepEqual(s.unjudged(), ['ada'], 'a second one on orderId says nothing of warehouseId')
    assert.deepEqual(
      s.prove('ada', OWN, swap('warehouseId'), 'confirmed'),
      bodyParam('warehouseId'),
    )
    assert.deepEqual([s.owesAccess(), s.unjudged()], [false, []])
  })

  it('clean twin: both enforced judge it whole, whatever else each round varied', () => {
    const s = run()
    s.send('ada', OWN)
    s.prove('ada', OWN, { ...swap('warehouseId'), note: 'second' })
    assert.deepEqual([s.owesAccess(), s.unjudged()], [false, ['ada']])
    s.prove('ada', OWN, swap('orderId'))
    assert.deepEqual([s.owesAccess(), s.row()?.servedOwners, s.unjudged()], [false, [], []])
  })

  it('closes on one verdict even where the prober was never served', () => {
    const s = run()
    s.send('ada', OWN, 403)
    assert.equal(s.owesAccess(), true)
    s.prove('ada', OWN, swap('orderId'))
    assert.deepEqual([s.owesAccess(), s.unjudged()], [false, []])
  })

  it('reads a refusal of both swapped at once as a verdict on neither', () => {
    const s = run()
    s.send('ada', OWN)
    s.prove('ada', OWN, swap('orderId'))
    s.prove('ada', OWN, swap('orderId', 'warehouseId'))
    assert.deepEqual(s.unjudged(), ['ada'], 'the orderId check alone explains it')
  })

  it('lets rounds that name no parameter cover the last one left, and never two', () => {
    const s = run()
    s.send('ada', OWN)
    for (const probe of [swap('orderId', 'warehouseId'), OWN])
      assert.deepEqual(s.prove('ada', null, probe), { kind: 'unattributed' })
    assert.deepEqual(s.unjudged(), ['ada'])
    s.prove('ada', OWN, swap('orderId'))
    assert.deepEqual(s.unjudged(), [])
  })

  it('keeps the verdicts of two personas apart', () => {
    const s = run()
    for (const persona of ['ada', 'bob']) s.send(persona, OWN)
    s.prove('ada', OWN, swap('orderId'))
    s.prove('bob', OWN, swap('warehouseId'))
    assert.deepEqual(s.unjudged(), ['ada', 'bob'])
    s.prove('ada', OWN, swap('warehouseId'))
    assert.deepEqual(s.unjudged(), ['bob'])
    s.prove('bob', OWN, swap('orderId'))
    assert.deepEqual([s.owesAccess(), s.unjudged()], [false, []])
  })
})

it('reads a GraphQL argument as the served id of the variable that has its name', () => {
  const s = run('/graphql')
  const query =
    'mutation Ship($orderId: ID!, $warehouseId: ID!) ' +
    '{ ship(orderId: $orderId, warehouseId: $warehouseId) { ok } }'
  const { note: _, ...own } = OWN
  const call = (variables: Fields) => ({ query, variables: { ...own, ...variables } })
  s.send('ada', call({}))
  s.prove('ada', call({}), call({ orderId: FOREIGN.orderId }))
  assert.deepEqual(s.unjudged(), ['ada'])
  s.prove('ada', call({}), call({ warehouseId: FOREIGN.warehouseId }))
  assert.deepEqual([s.owesAccess(), s.unjudged()], [false, []])
})

it('clean twin: a write that names one served object closes on one verdict, whatever it names', () => {
  for (const control of [null, { orderId: OWN.orderId, note: 'x' }]) {
    const s = run()
    s.send('ada', { orderId: OWN.orderId, note: 'y' })
    s.prove('ada', control, { orderId: OWN.orderId, note: 'y' })
    assert.equal(s.owesAccess(), false)
  }
})
