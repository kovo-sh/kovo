// @kernel @fixes recall-337b093d71
/**
 * batch_partial_authz beside ordinary idempotency traffic: an API that echoes each request's own `Idempotency-Key` in its
 * answer declares no replay, so the refused single-record control still binds. Any other idempotency response header, and
 * a shared key the batch may have bound before the control, still refuses.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  batchControlBinds,
  controlIdempotencyKeyOf,
} from '../src/server/kernel/support/batch-control-binding.ts'
import {
  hostBefore,
  reqPlane,
  sealHost,
} from '../src/server/kernel/support/transcript-host-view.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'batch-control-echoed-idempotency-key-signing-key-0123456789'
const OWN = 'rec_own_x'
const FOREIGN = 'rec_foreign_f'
const ROUTE = '/api/v1/records/batch'
const ACTOR = {
  handle: 'actor_x',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}
const OWN_ROW = { id: OWN, tenantId: 'org-a', title: 'own record', amount: 10 }
const FOREIGN_ROW = { id: FOREIGN, tenantId: 'org-b', title: 'foreign record', amount: 99 }
const LEAKED = { items: [OWN_ROW, FOREIGN_ROW] }
const K1 = '5f0c1c5e-7a55-4c39-9d0e-3f1f5a0b7c11'
const K2 = 'b81d7f0a-2f3e-4d06-8a47-64c2e9d3a522'

type Headers = Record<string, string>
const JSON_TYPE: Headers = { 'content-type': 'application/json' }
const key = (value: string): Headers => ({ 'idempotency-key': value })

interface Send {
  /** Idempotency request headers. */
  readonly sent: Headers
  /** Response headers beside the content type; `null`: none were recorded. */
  readonly answer: Headers | null
  readonly ids: readonly string[]
  readonly action: string
  readonly status: number
  readonly json: unknown
}
const CTRL: Send = {
  sent: key(K1),
  answer: key(K1),
  ids: [FOREIGN],
  action: 'read',
  status: 403,
  json: { error: 'forbidden' },
}
const BATCH: Send = { ...CTRL, ids: [OWN, FOREIGN], status: 200, json: LEAKED }

const stepOf = (id: string, s: Send): ImpactStep => ({
  id,
  arm: id === 'ctrl' ? 'control' : 'probe',
  method: 'POST',
  status: s.status,
  actor: ACTOR,
  route: ROUTE,
  pathAndQuery: ROUTE,
  requestHeaders: { ...JSON_TYPE, ...s.sent },
  requestBody: JSON.stringify({ action: s.action, ids: s.ids }),
  ...(s.answer === null ? {} : { responseHeaders: { ...JSON_TYPE, ...s.answer } }),
  json: s.json,
})
const entryOf = (step: ImpactStep, at: number): HostTranscriptEntry => {
  const base: HostTranscriptEntry = {
    exchangeId: step.id,
    step,
    seq: at,
    timestampMs: at * 1_000,
    actorPersona: ACTOR.handle,
    cleanSession: true,
    actorRoleLabel: 'member (org-a)',
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

/** Judged on the real hydrate + registry path, the exchanges in the order given. */
const judgeSteps = (steps: readonly ImpactStep[]) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: steps.map((s, i) => entryOf(s, i + 1)) }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId: OWN,
        foreignRecordId: FOREIGN,
        requestedIds: [OWN, FOREIGN],
        singleForeignControlDenied: 'ctrl',
        batchRequest: 'batch',
      },
    },
    { signingKey: SIGNING_KEY },
  )
const judge = (ctrl: Partial<Send> = {}, batch: Partial<Send> = {}) =>
  judgeSteps([stepOf('ctrl', { ...CTRL, ...ctrl }), stepOf('batch', { ...BATCH, ...batch })])

/** The pure binder told both keys are fresh: its own response-header guard must hold alone. */
const bindsFresh = (ctrl: Partial<Send> = {}, batch: Partial<Send> = {}): boolean =>
  batchControlBinds(
    stepOf('ctrl', { ...CTRL, ...ctrl }),
    stepOf('batch', { ...BATCH, ...batch }),
    { own: OWN, foreign: FOREIGN, requested: new Set([OWN, FOREIGN]) },
    new Set(['org-a', 'org-b']),
    'fresh',
  )
const scan = (c: HostTranscriptEntry, b: HostTranscriptEntry) => {
  const entries = [c, b]
  return controlIdempotencyKeyOf(c, b, {
    entries,
    order: () => hostBefore(sealHost(entries)),
    requestText: e => reqPlane(e).text,
  })
}

const FRESH: Partial<Send> = { sent: key(K2), answer: key(K2) }
const confirms = (res: ReturnType<typeof judge>) => assert.equal(res.confirmed, true, res.reason)
const rejects = (res: ReturnType<typeof judge>) => {
  assert.equal(res.confirmed, false)
  assert.match(res.reason, /control_and_variant_route_mismatch/)
}

describe('an answer that only echoes its own request key confirms', () => {
  const PADDED = { 'Idempotency-Key': ` ${K1} ` }
  test('one shared key, echoed by both arms', () => confirms(judge()))
  test('one shared key, echoed under other casing and padding', () =>
    confirms(judge({ answer: PADDED }, { answer: PADDED })))
  test('a fresh key per send, each echoed', () => {
    confirms(judge({}, FRESH))
    assert.equal(bindsFresh({}, FRESH), true)
  })
  test('no echo at all, under one key or two', () => {
    confirms(judge({ answer: {} }, { answer: {} }))
    confirms(judge({ answer: {} }, { sent: key(K2), answer: {} }))
  })
})

describe('clean twins under echoed keys never confirm', () => {
  const cases: Record<string, readonly [Partial<Send>, Partial<Send>]> = {
    'the batch filters the foreign record out': [{}, { ...FRESH, json: { items: [OWN_ROW] } }],
    'the batch is refused whole': [{}, { ...FRESH, status: 403, json: { error: 'forbidden' } }],
    'the control was refused for another body action': [{ action: 'delete' }, FRESH],
    'the control was refused under another request-shaping header': [
      { sent: { ...key(K1), 'x-view': 'raw' } },
      FRESH,
    ],
  }
  for (const [name, [ctrl, batch]] of Object.entries(cases))
    test(name, () => assert.equal(judge(ctrl, batch).confirmed, false))
})

describe('any other idempotency response header refuses, on either arm', () => {
  /** Answers to a request that sent the sole key `own`. */
  const answers = (own: string): Record<string, Headers | null> => ({
    'a declared replay alone': { 'Idempotent-Replayed': 'true' },
    'a declared replay beside the echo': { ...key(own), 'Idempotent-Replayed': 'true' },
    'a prefixed replay alone': { 'X-Idempotent-Replayed': 'true' },
    'a prefixed replay beside the echo': { ...key(own), 'X-Idempotent-Replayed': 'true' },
    'another key': key('9c1e-other'),
    'the own key joined with another': key(`${K1}, ${K2}`),
    'the own key in other casing': key(own.toUpperCase()),
    'the echo repeated by header casing': { 'Idempotency-Key': own, 'idempotency-key': own },
    'unrecorded response headers': null,
  })
  for (const [name, answer] of Object.entries(answers(K1))) {
    test(`control: ${name}`, () => {
      rejects(judge({ answer }))
      rejects(judge({ answer }, FRESH))
      assert.equal(bindsFresh({ answer }, FRESH), false)
    })
    test(`batch, one shared key: ${name}`, () => rejects(judge({}, { answer })))
  }
  for (const [name, answer] of Object.entries(answers(K2)))
    test(`batch, a fresh key: ${name}`, () => rejects(judge({}, { ...FRESH, answer })))
})

describe('an echo of a key the request did not send as its sole Idempotency-Key refuses', () => {
  const sends: Record<string, Headers> = {
    'only another idempotency header': { 'X-Idempotency-Key': K1 },
    'the header repeated by casing': { 'Idempotency-Key': K1, 'idempotency-key': K1 },
  }
  for (const [name, sent] of Object.entries(sends)) {
    test(`control: ${name}`, () => rejects(judge({ sent }, { sent, answer: {} })))
    test(`batch: ${name}`, () => rejects(judge({ sent, answer: {} }, { sent })))
    test(`the scan, ${name}: the echo alone refuses`, () => {
      const at = (answer: Headers) =>
        scan(
          entryOf(stepOf('ctrl', { ...CTRL, sent, answer }), 1),
          entryOf(stepOf('batch', { ...BATCH, sent, answer: {} }), 2),
        )
      assert.equal(at({}), undefined)
      assert.equal(at(key(K1)), 'reused')
    })
  }
  test('one arm sent no key at all', () => {
    // The control-legitimacy gate refuses a keyless control before the binder runs.
    assert.equal(judge({ sent: {} }).confirmed, false)
    assert.equal(judge({}, { sent: {} }).confirmed, false)
    assert.equal(bindsFresh({ sent: {} }, FRESH), false)
  })
})

describe('a shared key the batch may have bound before the control refuses', () => {
  const [ctrl, batch] = [stepOf('ctrl', CTRL), stepOf('batch', BATCH)]
  test('the batch came first', () => rejects(judgeSteps([batch, ctrl])))
  test('the batch came first and neither arm echoes', () =>
    rejects(
      judgeSteps([
        stepOf('batch', { ...BATCH, answer: {} }),
        stepOf('ctrl', { ...CTRL, answer: {} }),
      ]),
    ))
  test('the scan: only a control the host places first is live', () => {
    assert.equal(scan(entryOf(ctrl, 1), entryOf(batch, 2)), undefined)
    assert.equal(scan(entryOf(ctrl, 2), entryOf(batch, 1)), 'reused')
  })
  test('the scan: overlapping or half-timed arms never count as control first', () => {
    const c = entryOf(ctrl, 1),
      b = entryOf(batch, 2)
    const span = (e: HostTranscriptEntry, startedAt: number, endedAt: number) => ({
      ...e,
      step: { ...e.step, startedAt, endedAt },
    })
    assert.equal(scan(span(c, 100, 200), span(b, 300, 400)), undefined)
    assert.equal(scan(span(c, 100, 300), span(b, 200, 400)), 'reused')
    assert.equal(scan(c, span(b, 300, 400)), 'reused')
  })
  test('the batch came first under its own key: still live', () =>
    confirms(judgeSteps([stepOf('batch', { ...BATCH, ...FRESH }), ctrl])))
  test('an earlier third exchange carried the shared key', () =>
    rejects(judgeSteps([stepOf('earlier', { ...CTRL, action: 'delete' }), ctrl, batch])))
})
