// @kernel @fixes recall-7a9366c757
/**
 * An object a peer was provably served before the prober's write existed before it, so a search POST that lists it is no
 * creation and a crossing on it still confirms. The prober's own creation keeps rejecting: a peer's read of another
 * collection, a 404, a soft error, a foreign key or a since-deleted record proves nothing about it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'

const ORIGIN = 'https://app.example.test'
const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
})
const [A, B, C] = [member('member_a'), member('member_b'), member('member_c')]
const NOTE = '/api/notes/1001'
const PLAIN = { id: 1001, title: 'plan', visibility: 'private' }
const PRIVATE = { ...PLAIN, email: 'owner@example.test', secret: 'note-secret-value-4417' }
const SHARE = { visibility: 'shared' }
const FORBIDDEN = { error: 'forbidden' }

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
    body: json === undefined ? '' : JSON.stringify(json),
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

const receiptFor = (cited: ImpactStep[]) => {
  const probe = cited.find(s => s.arm === 'probe')!
  return buildProofReceipt({
    vulnClass: 'bola',
    target: {
      origin: ORIGIN,
      method: probe.method,
      pathAndQuery: probe.pathAndQuery!,
    },
    exchangeIds: cited.map(s => s.id),
    claimedDelta: 'A member reached a note that a same-tenant peer was denied.',
  })
}

function verify(cited: ImpactStep[], transcript: ImpactStep[]) {
  const entries: ReceiptTranscriptEntry[] = transcript.map(s => ({
    exchangeId: s.id,
    seq: s.seq!,
    op: 'http',
    startedAt: s.startedAt!,
    endedAt: s.endedAt!,
    origin: ORIGIN,
    step: s,
  }))
  return verifyReceipt(receiptFor(cited), {
    runId: 'provenance',
    entries,
    oobEvents: [],
    browserTraces: [],
  })
}

function terminal(cited: ImpactStep[], transcript: ImpactStep[]) {
  const log = new HostFactLog()
  for (const s of transcript)
    log.recordExchange({
      seq: s.seq!,
      exchangeId: s.id,
      arm: s.arm,
      method: s.method,
      origin: ORIGIN,
      pathAndQuery: s.pathAndQuery!,
      status: s.status!,
      actor: s.actor.handle,
      actorRoleLabel: s.actor.handle === null ? null : 'member (t1)',
      rawResponseBody: s.body ?? '',
      responseHeaders: s.responseHeaders ?? {},
      requestHeaders: s.requestHeaders ?? {},
      ...(s.requestBody === undefined ? {} : { rawRequestBody: s.requestBody }),
      timestampMs: s.startedAt!,
      cleanSession: true,
    })
  return evaluateTerminalOracle(log, { kind: 'single_hop', receipt: receiptFor(cited) })
}

const verdicts = (cited: ImpactStep[], all: ImpactStep[]) => {
  const r = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: cited,
    allTranscriptSteps: all,
  })
  return [
    ['assessor', r.satisfied, r.reason],
    ['receipt', verify(cited, all).confirmed, verify(cited, all).reason],
    ['terminal', terminal(cited, all).confirmed, terminal(cited, all).reason],
  ] as const
}
const confirms = (cited: ImpactStep[], all: ImpactStep[]) => {
  for (const [path, confirmed, reason] of verdicts(cited, all))
    assert.equal(confirmed, true, `${path}: ${reason}`)
}
const rejects = (cited: ImpactStep[], all: ImpactStep[]) => {
  for (const [path, confirmed, reason] of verdicts(cited, all))
    assert.equal(confirmed, false, `${path}: ${reason}`)
}

const readChain = (): ImpactStep[] => [
  step('ctl', 4, 'control', B, 'GET', NOTE, 403, FORBIDDEN),
  step('prb', 5, 'probe', A, 'GET', NOTE, 200, PRIVATE),
]
const writeChain = (): ImpactStep[] => [
  step('ctl', 4, 'control', B, 'PATCH', NOTE, 403, FORBIDDEN, SHARE),
  step('before', 5, 'control', A, 'GET', NOTE, 200, PLAIN),
  step('prb', 6, 'probe', A, 'PATCH', NOTE, 200, { ok: true }, SHARE),
  step('after', 7, 'control', A, 'GET', NOTE, 200, { ...PLAIN, ...SHARE }),
]
const peerGet = (path: string, status: number, json: unknown): ImpactStep =>
  step('peer', 1, 'setup', C, 'GET', path, status, json)
const search = (): ImpactStep =>
  step('w', 3, 'setup', A, 'POST', '/api/search', 200, [{ id: 1001 }], { text: 'plan' })
const create = (): ImpactStep =>
  step('w', 3, 'setup', A, 'POST', '/api/notes', 201, { id: 1001 }, { title: 'plan' })

for (const [name, chain] of [
  ['read', readChain],
  ['write', writeChain],
] as const)
  describe(`recall-7a9366c757: ${name}`, () => {
    test('confirms: the search POST listed a note its peer had already read', () => {
      const rest = chain()
      confirms(rest, [peerGet(NOTE, 200, PLAIN), search(), ...rest])
    })

    for (const [shape, listing] of [
      ['array', [{ id: 1000 }, { id: 1001, title: 'plan' }]],
      ['wrapped', { data: [{ id: 1001, title: 'plan' }], total: 1 }],
    ] as const)
      test(`confirms: the peer had already listed the note (${shape})`, () => {
        const rest = chain()
        confirms(rest, [peerGet('/api/notes', 200, listing), search(), ...rest])
      })

    test('rejects: the prober created the note', () => {
      const rest = chain()
      rejects(rest, [create(), ...rest])
    })

    for (const [why, path, status, json] of [
      ['the id in another collection', '/api/me', 200, { id: 1001, name: 'member c' }],
      ['a 404 on the note', NOTE, 404, { error: 'not_found', id: 1001 }],
      ['a soft error on the note', NOTE, 200, { ok: false, error: 'not_found', id: 1001 }],
      ['the id as a foreign key', '/api/notes', 200, [{ id: 5, task_id: 1001, title: 'x' }]],
    ] as const)
      test(`rejects: the prober created the note after a peer was served ${why}`, () => {
        const rest = chain()
        rejects(rest, [peerGet(path, status, json), create(), ...rest])
      })

    test('rejects: the peer read came after the creation', () => {
      const rest = chain()
      const late = { ...peerGet(NOTE, 200, PLAIN), seq: 8, startedAt: 800, endedAt: 810 }
      rejects(rest, [create(), ...rest, late])
    })

    test('rejects: the note the peer read was deleted and its id minted again', () => {
      const rest = chain()
      const del = step('del', 2, 'setup', C, 'DELETE', NOTE, 204, undefined)
      rejects(rest, [peerGet(NOTE, 200, PLAIN), del, create(), ...rest])
    })
  })
