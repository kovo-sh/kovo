// @kernel @fixes c60-68c21e90c7 kernel-r305-agents-mo-revert-d38b75d52eca-p0-64313638c0
/**
 * A peer's 403 on an object the probe's own principal created in the run is the app isolating that object, never a role
 * or tenant gate its creator crossed. The creation may be cited or sit only in the host transcript, and may name the new
 * id in its body or its `Location`. An object another principal created, and a host-verified role premise, still confirm.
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

type Via = 'body' | 'location'
const mint = (actor: ActorIdentity, via: Via): ImpactStep => {
  const s = step('mint', 1, 'setup', actor, 'POST', '/api/notes', 201, undefined, { title: 'plan' })
  return via === 'body'
    ? { ...s, json: { id: 1001 }, body: '{"id":1001}' }
    : { ...s, responseHeaders: { location: `${ORIGIN}${NOTE}` } }
}
const FORBIDDEN = { error: 'forbidden' }
const readChain = (record: object): ImpactStep[] => [
  step('ctl', 4, 'control', B, 'GET', NOTE, 403, FORBIDDEN),
  step('prb', 5, 'probe', A, 'GET', NOTE, 200, record),
]
const writeChain = (): ImpactStep[] => [
  step('ctl', 4, 'control', B, 'PATCH', NOTE, 403, FORBIDDEN, SHARE),
  step('before', 5, 'control', A, 'GET', NOTE, 200, PLAIN),
  step('prb', 6, 'probe', A, 'PATCH', NOTE, 200, { ok: true }, SHARE),
  step('after', 7, 'control', A, 'GET', NOTE, 200, { ...PLAIN, ...SHARE }),
]
const CHAINS = {
  'plain read': () => readChain(PLAIN),
  'read with email / secret fields': () => readChain(PRIVATE),
  'protected-field write': writeChain,
} as const

const assess = (
  cited: ImpactStep[],
  transcript: ImpactStep[],
  impactClass: 'authorization' | 'bfla' | 'disclosure' = 'authorization',
) =>
  assessAuthorizationImpact({
    impactClass,
    steps: cited,
    allTranscriptSteps: transcript,
  })

const receiptFor = (cited: ImpactStep[]) =>
  buildProofReceipt({
    vulnClass: 'bola',
    target: {
      origin: ORIGIN,
      method: cited.find(s => s.arm === 'probe')!.method,
      pathAndQuery: NOTE,
    },
    exchangeIds: cited.map(s => s.id),
    claimedDelta: 'A member reached a note that a same-tenant peer was denied.',
  })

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
    runId: 'own-created-object',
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
      actorRoleLabel: 'member (t1)',
      rawResponseBody: s.body ?? '',
      responseHeaders: s.responseHeaders ?? {},
      requestHeaders: s.requestHeaders ?? {},
      ...(s.requestBody === undefined ? {} : { requestBody: s.requestBody }),
      timestampMs: s.startedAt!,
      cleanSession: true,
    })
  return evaluateTerminalOracle(log, { kind: 'single_hop', receipt: receiptFor(cited) })
}

describe('c60-68c21e90c7: a creator using its own in-run object crosses no boundary', () => {
  for (const [name, chain] of Object.entries(CHAINS))
    for (const via of ['body', 'location'] as const)
      for (const citeMint of [true, false])
        test(`${name}, id in ${via}, creation ${citeMint ? 'cited' : 'transcript-only'}`, () => {
          const [m, rest] = [mint(A, via), chain()]
          const all = [m, ...rest]
          const cited = citeMint ? all : rest
          for (const impactClass of ['authorization', 'bfla', 'disclosure'] as const) {
            const r = assess(cited, all, impactClass)
            assert.equal(r.evidence.boundaryControlDenied, false, r.reason)
            assert.equal(r.satisfied, false, `${impactClass}: ${r.reason}`)
          }
          const v = verify(cited, all)
          assert.equal(v.confirmed, false, v.reason)
          const t = terminal(cited, all)
          assert.equal(t.confirmed, false, t.reason)
        })

  test('a client-chosen PUT creation no peer named before is the creator own object', () => {
    const put = step('mint', 1, 'setup', A, 'PUT', NOTE, 201, { id: 1001 }, { title: 'plan' })
    const rest = readChain(PRIVATE)
    const r = assess(rest, [put, ...rest])
    assert.equal(r.satisfied, false, r.reason)
  })

  for (const [name, method, path] of [
    ['its own path', 'DELETE', NOTE],
    ['an action', 'POST', `${NOTE}/delete`],
    ['a collection query', 'DELETE', '/api/notes?id=1001'],
  ] as const)
    test(`p0-64313638c0: a peer created the id first and removed it by ${name}`, () => {
      const removed = step('del', 2, 'setup', C, method, path, 200, { ok: true })
      const own = { ...mint(A, 'body'), id: 'own', seq: 3, startedAt: 300, endedAt: 310 }
      const rest = readChain(PRIVATE)
      const all = [mint(C, 'body'), removed, own, ...rest]
      for (const r of [verify(rest, all), terminal(rest, all)])
        assert.equal(r.confirmed, false, r.reason)
      const r = assess(rest, all)
      assert.equal(r.satisfied, false, r.reason)
    })

  test('a creation that overlaps the probe still vetoes', () => {
    const rest = readChain(PRIVATE)
    const m = { ...mint(A, 'body'), startedAt: 100, endedAt: 505 }
    const r = assess(rest, [m, ...rest])
    assert.equal(r.satisfied, false, r.reason)
  })
})

describe('c60-68c21e90c7: real crossings keep confirming', () => {
  const confirms = (cited: ImpactStep[], all: ImpactStep[]) => {
    const r = assess(cited, all)
    assert.equal(r.satisfied, true, r.reason)
    const v = verify(cited, all)
    assert.equal(v.confirmed, true, v.reason)
    const t = terminal(cited, all)
    assert.equal(t.confirmed, true, t.reason)
  }

  for (const [name, chain] of [
    ['read', () => readChain(PRIVATE)],
    ['write', writeChain],
  ] as const) {
    test(`${name}: a peer-created object the prober already wrote once`, () => {
      const earlier = step('w', 2, 'setup', A, 'PATCH', NOTE, 200, { id: 1001 }, { title: 'x' })
      const rest = chain()
      confirms(rest, [mint(C, 'body'), earlier, ...rest])
    })

    test(`${name}: a peer-created object the prober's own search POST listed`, () => {
      const search = step('w', 2, 'setup', A, 'POST', '/api/search', 200, [{ id: 1001 }], {
        text: 'plan',
      })
      const rest = chain()
      confirms(rest, [mint(C, 'body'), search, ...rest])
    })

    test(`${name}: the prober created another object of the collection`, () => {
      const own = { ...mint(A, 'body'), id: 'own', seq: 2, startedAt: 200, endedAt: 210 }
      const rest = chain()
      confirms(rest, [
        mint(C, 'body'),
        { ...own, json: { id: 2002 }, body: '{"id":2002}' },
        ...rest,
      ])
    })
  }

  test('vertical self-approval of an own object under a host-verified required role', () => {
    const path = '/api/expenses/1001/approve'
    const item = '/api/expenses/1001'
    const cited = [
      step('mint', 1, 'setup', A, 'POST', '/api/expenses', 201, { id: 1001 }, { amount: 5 }),
      step('ctl', 2, 'control', B, 'POST', path, 403, FORBIDDEN, { status: 'approved' }),
      step('before', 3, 'control', A, 'GET', item, 200, { id: 1001, status: 'pending' }),
      step('prb', 4, 'probe', A, 'POST', path, 200, { ok: true }, { status: 'approved' }),
      step('after', 5, 'control', A, 'GET', item, 200, { id: 1001, status: 'approved' }),
    ]
    const r = assessAuthorizationImpact({
      impactClass: 'bfla',
      steps: cited,
      allTranscriptSteps: cited,
      requiredRole: 'admin',
      verifiedRolePremise: { hostVerified: true, method: 'POST', route: path },
    })
    assert.equal(r.evidence.roleDifferential, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})
