// @kernel @fixes kernel-r305-qa-recall-2221ec-c35180a8a604-p0-6ac9f9bc97
/**
 * A bystander read replayed after the probe must repeat every value it was served before, in one read or in two
 * (`controlAliveBeforeSecond`). A value that moves on every read is no noise to set aside: a per-caller quota or a status line
 * naming the viewer moves too, and its next value hides that the session ended (R3-05 P0 e6cb51bf5ea9). A live page with
 * a clock, a request id or a countdown therefore proves nothing; a page that repeats confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import {
  NOT_JSON,
  wireResponseContinuedFrom,
  type WireResponse,
} from '../src/server/kernel/support/protocol-state-arms-view.ts'

const CASE = './parity/corpus/r305-recall-2221ec0c12-b1-b2-expiry-fp.json'
const { publicDataPins } = JSON.parse(readFileSync(new URL(CASE, import.meta.url), 'utf8')) as {
  readonly publicDataPins: readonly {
    readonly side: 'tp' | 'fp'
    readonly input: ForcedSessionInvalidationInput
  }[]
}
const confirming = publicDataPins.find(p => p.side === 'tp')
assert.ok(confirming)

type Arm = {
  exchangeId: string
  seq: number
  method: string
  pathAndQuery: string
  status: number
  principalId: string | null
  credentialFingerprint: string | null
  startedAtMs: number
  endedAtMs: number
  responseBody: string
}
interface Round {
  controlAliveBefore: Arm
  controlAliveBeforeSecond?: Arm
  victimAliveBefore: Arm
  controlAfter: Arm
  transcript: Arm[]
}
type Reads = readonly [first: unknown, second: unknown, after: unknown]

/** Judges the confirming two-read round after `edit`; the transcript records the same arms. */
function judge(edit: (r: Round) => void) {
  const round = structuredClone(confirming!.input) as unknown as Round
  edit(round)
  const arms = [
    round.controlAliveBefore,
    round.controlAliveBeforeSecond,
    round.victimAliveBefore,
    round.controlAfter,
  ]
  round.transcript = round.transcript.map(x => arms.find(a => a?.exchangeId === x.exchangeId) ?? x)
  return evaluateForcedSessionInvalidation(round as unknown as ForcedSessionInvalidationInput)
}
const serve = (r: Round, [first, second, after]: Reads): void => {
  r.controlAliveBefore.responseBody = JSON.stringify(first)
  r.controlAliveBeforeSecond!.responseBody = JSON.stringify(second)
  r.controlAfter.responseBody = JSON.stringify(after)
}
const twoReads = (reads: Reads) => judge(r => serve(r, reads))
/** The same round without its second read (and without that read's transcript entry). */
const oneRead = (reads: Reads) =>
  judge(r => {
    serve(r, reads)
    const dropped = r.controlAliveBeforeSecond!.exchangeId
    delete r.controlAliveBeforeSecond
    r.transcript = r.transcript.filter(x => x.exchangeId !== dropped)
  })

const ENDED = 'forced_session_invalidation_control_session_ended'
const CHANGED = 'forced_session_invalidation_control_response_changed'
const VIEWER = { id: 7, name: 'Ada' }
const GUEST = { id: 0, name: 'Guest' }
const [T1, T2, T3] = ['2026-12-27T10:00:01Z', '2026-12-27T10:00:05Z', '2026-12-27T10:00:09Z']

const MOVING: Readonly<Record<string, Reads>> = {
  'server time': [
    { ...VIEWER, serverTime: T1 },
    { ...VIEWER, serverTime: T2 },
    { ...VIEWER, serverTime: T3 },
  ],
  'request id': [
    { data: VIEWER, meta: { requestId: 'r-1a2b' } },
    { data: VIEWER, meta: { requestId: 'r-5c6d' } },
    { data: VIEWER, meta: { requestId: 'r-9z8y' } },
  ],
  'session countdown': [
    { user: VIEWER, session: { expiresIn: 3600 } },
    { user: VIEWER, session: { expiresIn: 3597 } },
    { user: VIEWER, session: { expiresIn: 3592 } },
  ],
  'rotated form token': [
    { ...VIEWER, csrfToken: 'aaaa1111' },
    { ...VIEWER, csrfToken: 'cccc3333' },
    { ...VIEWER, csrfToken: 'bbbb2222' },
  ],
  'job progress': [
    { jobs: [{ id: 1, pct: 10 }] },
    { jobs: [{ id: 1, pct: 25 }] },
    { jobs: [{ id: 1, pct: 40 }] },
  ],
}

describe('a page with a value that moves on every read proves no live session', () => {
  for (const [label, reads] of Object.entries(MOVING))
    test(`${label}: read once or twice before the probe, it rejects`, () => {
      assert.equal(oneRead(reads).rejectedBy, CHANGED)
      assert.equal(twoReads(reads).rejectedBy, CHANGED)
    })
  test('TP twin: a page that does not move confirms on one read and on two', () => {
    const still: Reads = [{ viewer: VIEWER }, { viewer: VIEWER }, { viewer: VIEWER }]
    assert.equal(oneRead(still).confirmed, true)
    assert.equal(twoReads(still).confirmed, true)
  })
})

describe('clean twin: the bystander session is gone after the probe', () => {
  const app = 'console'
  const slot = (last: unknown): Reads => [
    { ...VIEWER, slot: 'aaaa1111' },
    { ...VIEWER, slot: 'cccc3333' },
    { ...VIEWER, slot: last },
  ]
  const count = (last: unknown): Reads => [
    { ...VIEWER, left: 30 },
    { ...VIEWER, left: 20 },
    { ...VIEWER, left: last },
  ]
  const pages: Readonly<Record<string, Reads>> = {
    'a per-caller quota counter beside an app constant': [
      { app, quotaLeft: 97 },
      { app, quotaLeft: 96 },
      { app, quotaLeft: 41 },
    ],
    'a status line with viewer and clock beside an app constant': [
      { app, line: 'Ada 10:00:01' },
      { app, line: 'Ada 10:00:05' },
      { app, line: 'Guest 10:00:09' },
    ],
    'viewer is null': [{ viewer: VIEWER }, { viewer: VIEWER }, { viewer: null }],
    'viewer is null beside a moving server time': [
      { viewer: VIEWER, serverTime: 1 },
      { viewer: VIEWER, serverTime: 5 },
      { viewer: null, serverTime: 9 },
    ],
    'viewer became a guest': [VIEWER, VIEWER, GUEST],
    'viewer became a guest beside a moving server time': [
      { viewer: VIEWER, serverTime: T1 },
      { viewer: VIEWER, serverTime: T2 },
      { viewer: GUEST, serverTime: T3 },
    ],
    'a slot reports the 401': [
      { parts: [{ id: 'me', payload: VIEWER }] },
      { parts: [{ id: 'me', payload: VIEWER }] },
      { parts: [{ id: 'me', payload: { code: 401, error: 'unauthenticated' } }] },
    ],
    'expired between the first reads: flag': [
      { app, authenticated: true },
      { app, authenticated: false },
      { app, authenticated: false },
    ],
    'expired between the first reads: status': [
      { app, status: 200 },
      { app, status: 401 },
      { app, status: 401 },
    ],
    'expired between the first reads: viewer': [
      { app, viewer: VIEWER },
      { app, viewer: GUEST },
      { app, viewer: GUEST },
    ],
    'expired between the first reads: viewer name': [
      { app, viewer: 'Ada' },
      { app, viewer: 'Guest' },
      { app, viewer: 'Guest' },
    ],
    'all noise': [{ serverTime: T1 }, { serverTime: T2 }, { serverTime: T3 }],
    'all noise beside a type name and defaults': [
      { __typename: 'Query', viewer: null, live: false, n: 0, serverTime: T1 },
      { __typename: 'Query', viewer: null, live: false, n: 0, serverTime: T2 },
      { __typename: 'Query', viewer: null, live: false, n: 0, serverTime: T3 },
    ],
    'moving text became empty': slot(''),
    'moving text became blank': slot('  '),
    'moving text became null': slot(null),
    'moving text became an error': slot({ error: 'unauthenticated' }),
    'moving text became a number': slot(401),
    'moving text went back to its first value': slot('aaaa1111'),
    'moving number became 0': count(0),
    'moving number became negative': count(-1),
    'moving number became null': count(null),
    'moving number became an error': count({ error: 'unauthenticated' }),
  }
  /** The replay itself reports a failure in a slot, so it is no served read; every other page is served with other values. */
  const failedSlot = new Set([
    'a slot reports the 401',
    'moving text became an error',
    'moving number became an error',
  ])
  test('every failed-slot label names a page', () => {
    for (const label of failedSlot) assert.ok(label in pages, label)
  })
  for (const [label, reads] of Object.entries(pages))
    test(`clean twin: ${label}`, () => {
      const v = twoReads(reads)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, failedSlot.has(label) ? ENDED : CHANGED)
    })
})

describe('the second read is bound like the first', () => {
  const second = (edit: (x: Arm, r: Round) => void) =>
    judge(r => edit(r.controlAliveBeforeSecond!, r)).rejectedBy?.replace(
      /^forced_session_invalidation_/,
      '',
    )
  test('it is an exchange of its own', () => {
    assert.equal(
      second((x, r) => (x.exchangeId = r.controlAliveBefore.exchangeId)),
      'arm_reuse',
    )
  })
  test('it rides the same session', () => {
    assert.equal(
      second(x => (x.principalId = 'dave')),
      'control_unattested',
    )
    assert.equal(
      second(x => (x.credentialFingerprint = 'fp-carol-2')),
      'control_unattested',
    )
  })
  test('it is a read', () => {
    assert.equal(
      second(x => (x.method = 'POST')),
      'control_unattested',
    )
  })
  test('it is the same request', () => {
    assert.equal(
      second(x => (x.pathAndQuery = '/api/feed?page=2')),
      'control_replay_mismatch',
    )
  })
  test('it was served', () => {
    assert.equal(
      second(x => (x.status = 401)),
      'control_not_alive_before',
    )
  })
  test("it precedes principal_b's first read", () => {
    const late = second((x, r) => {
      const v = r.victimAliveBefore
      ;[x.seq, v.seq] = [v.seq, x.seq]
      ;[x.startedAtMs, v.startedAtMs] = [v.startedAtMs, x.startedAtMs]
      ;[x.endedAtMs, v.endedAtMs] = [v.endedAtMs, x.endedAtMs]
    })
    assert.equal(late, 'ordering')
  })
})

describe('wireResponseContinuedFrom over repeated reads', () => {
  const json = (v: unknown): WireResponse => ({ response: v, responseText: JSON.stringify(v) })
  const text = (t: string): WireResponse => ({ response: NOT_JSON, responseText: t })
  const repeated = (first: WireResponse, second: WireResponse, after: WireResponse) =>
    wireResponseContinuedFrom({ kind: 'repeated', first, second }, after)
  const values = (first: unknown, second: unknown, after: unknown) =>
    repeated(json(first), json(second), json(after))

  test('non-JSON text repeats exactly and never mixes with JSON', () => {
    assert.equal(repeated(text('ok'), text('ok'), text('ok')), true)
    assert.equal(repeated(text('a'), text('b'), text('c')), false)
    assert.equal(repeated(text('a'), text('b'), text('b')), false)
    assert.equal(repeated(text('1'), json(1), json(1)), false)
    assert.equal(repeated(json(1), json(1), text('1')), false)
  })
  test('two equal first reads compare like one', () => {
    assert.equal(values([], [], []), true)
    assert.equal(values([], [], [{ id: 1 }]), false)
    assert.equal(values([{ id: 1 }], [{ id: 1 }], [{ id: 2 }, { id: 1 }]), true)
  })
  test('a value that moves between the reads never continues', () => {
    const page = (t: number) => ({ app: 'x', t })
    assert.equal(values(page(1), page(1), page(1)), true)
    assert.equal(values(page(1), page(2), page(3)), false)
    assert.equal(values(page(1), page(2), page(2)), false)
    assert.equal(values(page(1), page(2), page(1)), false)
    assert.equal(values(page(1), page(1), page(2)), false)
  })
  test('a feed grows, never shrinks or gains a foreign slot', () => {
    const page = (...rows: unknown[]) => ({ app: 'x', rows })
    const [a, b, c] = [{ id: 1 }, { id: 2 }, { id: 3 }]
    assert.equal(values(page(a), page(a), page(b, a)), true)
    assert.equal(values(page(a), page(a, b), page(a, b, c)), true)
    assert.equal(values(page(a), page(a, b), page(a, c)), false)
    assert.equal(values(page(a, b), page(a), page(a)), false)
    assert.equal(values(page(a, b), page(a, b), page(a)), false)
    assert.equal(values(page(a), page(a, { error: 'x' }), page(a, { error: 'x' })), false)
    assert.equal(
      values({ app: 'x', rows: [] }, { app: 'x', rows: [a] }, { app: 'x', rows: [a] }),
      false,
    )
  })
  test('objects keep their exact own keys in all three reads', () => {
    assert.equal(values({ a: 'x', t: 1 }, { a: 'x', t: 2 }, { a: 'x', t: 3, e: 1 }), false)
    assert.equal(values({ a: 'x', t: 1 }, { a: 'x', t: 2, e: 1 }, { a: 'x', t: 3, e: 1 }), false)
    assert.equal(values({ a: 'x', t: 1 }, { a: 'x', t: 2 }, { a: 'x', u: 3 }), false)
  })
  test('no nesting exhausts the call stack', () => {
    const deep = (t: number): unknown => {
      let v: unknown = { app: 'x', t }
      for (let i = 0; i < 50_000; i++) v = i % 2 ? [v] : { v }
      return v
    }
    const at = (t: number): WireResponse => ({ response: deep(t), responseText: '' })
    assert.equal(repeated(at(1), at(1), at(1)), true)
    assert.equal(repeated(at(1), at(2), at(3)), false)
    assert.equal(repeated(at(1), at(2), at(2)), false)
  })
})
