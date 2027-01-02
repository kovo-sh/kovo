// @kernel
/**
 * A collection readback row that the registered JSON walk could not flatten whole (nesting depth, node count, or two
 * leaves on one flat path) credits no state delta: the field missing from the cut view is still served on the wire.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyReceipt } from '../src/server/proof-receipt.ts'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../src/server/kernel/support/bounded-json-walk.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'

const ORIGIN = 'https://app.example.test'
const LIST = '/api/items'
const ITEM = `${LIST}/1001`
const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
})
const [A, B] = [member('member_a'), member('member_b')]

function step(
  id: string,
  seq: number,
  arm: ImpactStep['arm'],
  actor: ActorIdentity,
  method: string,
  path: string,
  status: number,
  json: unknown,
  sent?: unknown,
): ImpactStep {
  return {
    id,
    seq,
    arm,
    actor,
    method,
    status,
    json,
    route: path,
    pathAndQuery: path,
    body: JSON.stringify(json),
    requestHeaders: {
      authorization: `Bearer ${actor.handle}-qa-token`,
      ...(sent === undefined ? {} : { 'content-type': 'application/json' }),
    },
    responseHeaders: { 'content-type': 'application/json' },
    startedAt: seq * 100,
    endedAt: seq * 100 + 10,
    ...(sent === undefined ? {} : { requestJson: sent, requestBody: JSON.stringify(sent) }),
  }
}

/** Item 1001 with `layout` served ahead of `role`, inside the collection. */
const list = (layout: unknown, role: string) => [
  { id: 1001, layout, role },
  { id: 1002, layout: 'flat', role: 'viewer' },
]
const chain = (before: unknown, after: unknown, sent: unknown): ImpactStep[] => [
  step('ctl', 1, 'control', B, 'PATCH', ITEM, 403, { error: 'forbidden' }, sent),
  step('before', 2, 'control', A, 'GET', LIST, 200, before),
  step(
    'prb',
    3,
    'probe',
    A,
    'PATCH',
    ITEM,
    200,
    { id: 1001, title: 'plan', summary: 'quarterly plan' },
    sent,
  ),
  step('after', 4, 'control', A, 'GET', LIST, 200, after),
]

const assess = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps, allTranscriptSteps: steps })

const receiptFor = (steps: ImpactStep[]) =>
  buildProofReceipt({
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: ITEM },
    exchangeIds: steps.map(s => s.id),
    claimedDelta: 'A member changed a protected item field that a same-tenant peer was denied.',
  })

const verify = (steps: ImpactStep[]) =>
  verifyReceipt(receiptFor(steps), {
    runId: 'collection-row-cut-walk',
    entries: steps.map(s => ({
      exchangeId: s.id,
      seq: s.seq!,
      op: 'http',
      startedAt: s.startedAt!,
      endedAt: s.endedAt!,
      origin: ORIGIN,
      step: s,
    })),
    oobEvents: [],
    browserTraces: [],
  })

function terminal(steps: ImpactStep[]) {
  const log = new HostFactLog()
  for (const s of steps)
    log.recordExchange({
      seq: s.seq!,
      exchangeId: s.id,
      arm: s.arm,
      method: s.method,
      origin: ORIGIN,
      pathAndQuery: s.pathAndQuery!,
      status: s.status!,
      actor: s.actor.handle,
      actorRoleLabel: 'member (t1)',
      rawResponseBody: s.body ?? '',
      responseHeaders: s.responseHeaders ?? {},
      requestHeaders: s.requestHeaders ?? {},
      ...(typeof s.requestBody === 'string' ? { requestBody: s.requestBody } : {}),
      timestampMs: s.startedAt!,
      cleanSession: true,
    })
  return evaluateTerminalOracle(log, { kind: 'single_hop', receipt: receiptFor(steps) })
}

const nested = (levels: number): unknown =>
  Array.from({ length: levels }).reduce<unknown>(child => ({ child }), 'x')
const CUT = {
  'nesting past the walk depth': nested(KERNEL_JSON_WALK_MAX_DEPTH + 1),
  'more nodes than the walk budget': Array.from(
    { length: KERNEL_JSON_WALK_MAX_NODES + 1 },
    () => 0,
  ),
}

/** The verdict of the impact oracle, the receipt verifier and the terminal oracle over one chain. */
const verdicts = (steps: ImpactStep[]) => ({
  assess: assess(steps).satisfied,
  verify: verify(steps).confirmed,
  terminal: terminal(steps).confirmed,
})
const REFUSED = { assess: false, verify: false, terminal: false }
const CONFIRMED = { assess: true, verify: true, terminal: true }
const WIDGET = { widget: 'chart' }

describe('a collection row the walk could not flatten whole credits no delta', () => {
  for (const [name, layout] of Object.entries(CUT))
    for (const [side, before, after] of [
      ['after', 'flat', layout],
      ['before', layout, 'flat'],
    ] as const)
      test(`${name} (${side} read): the unchanged role is not a protected-field write`, () => {
        const steps = chain(list(before, 'viewer'), list(after, 'viewer'), WIDGET)
        assert.deepEqual(verdicts(steps), REFUSED, assess(steps).reason)
        assert.deepEqual(assess(steps).evidence.changedFields, [])
      })

  test('clean twin: the same benign layout write on whole rows is refused', () => {
    const steps = chain(list('flat', 'viewer'), list(nested(3), 'viewer'), WIDGET)
    assert.deepEqual(verdicts(steps), REFUSED, assess(steps).reason)
  })

  test('positive: a role change on whole rows keeps confirming', () => {
    const steps = chain(list('flat', 'viewer'), list('flat', 'admin'), { role: 'admin' })
    assert.deepEqual(verdicts(steps), CONFIRMED, assess(steps).reason)
    assert.deepEqual(assess(steps).evidence.changedFields, ['role'])
  })
})
