/**
 * c60-94843e8634 / c60-dc4b0b2759 (Leak 8, protocol-state family): the sealed acceptance readings read a whole-`2xx`
 * JSON body only through an exact-case, top-level boolean, so `{"Success":false}`, `{"OK":false}`, a
 * variant contradicting the exact-case success (`{"ok":true,"OK":false}`), a Rails field-to-messages `errors` map or an
 * object-wrapped batch holding a failure slot (`{"results":[{"error":..}]}`) credited a factor-less probe as accepted.
 *
 * Fixed: ONE sealed envelope reading, `readEnvelope` (`clean` / `whole_failure` / `partial_data` / `ambiguous`), read
 * under an explicit polarity (`envelopeReadingAdmits`, the helpers' `accepted`): credit admits only `clean`; veto admits
 * all but an exact data-free `whole_failure`, so every two-reading body still vetoes and never becomes a refusal credit.
 *
 * Pins: `tests/parity/corpus/r305-207-hop1-case-variant-envelope-fp.json` `c21Pins` (FP variants reject
 * `step_up_bypass_probe_rejected`; the `{"OK":true}` probe and the JSON:API wrong-factor denial clean twins confirm),
 * replayed through the oracle and the dispatch root.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import {
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  envelopeReadingAdmits,
  NOT_JSON,
  readEnvelope,
  wireResponseContinued,
  type EnvelopeReading,
} from '../src/server/kernel/support/protocol-state-arms-view.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: StepUpFactorBypassInput
}
const CASE_ID = 'r305-207-hop1-case-variant-envelope-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { confirmed: boolean }
  readonly c21Pins: Pin[]
}

const ex = (status: number, responseJson: unknown): H.ProtocolExchange =>
  ({ exchangeId: 'x', status, responseJson }) as unknown as H.ProtocolExchange

const READINGS: ReadonlyArray<readonly [EnvelopeReading, unknown]> = [
  ['clean', { id: 'u1', mfa: false }],
  ['clean', { OK: true }],
  ['clean', { ok: true, Error: null }],
  ['clean', [{ id: 1 }, { id: 2 }]],
  ['whole_failure', { ok: false }],
  ['whole_failure', { ok: false, OK: false }],
  ['whole_failure', { errors: [{ status: '403', code: 'invalid_factor', title: 'Forbidden' }] }],
  ['partial_data', { errors: [{ index: 0 }], results: [null] }],
  ['ambiguous', { Success: false, Message: 'step-up required' }],
  // The shared REST envelope decoder reads these as errors, the exact grammar does not: two readings.
  ['ambiguous', { code: 40081, msg: 'limit reached' }],
  ['ambiguous', { status: 'error', message: 'limit reached' }],
  ['ambiguous', [{ id: 1 }, { code: 40081, msg: 'limit reached' }]],
  ['ambiguous', { results: [{ code: 40081, msg: 'limit reached' }] }],
  // A non-zero numeric code is no failure by itself.
  ['clean', { code: 200, data: { id: 'o1' } }],
  ['clean', { code: 1, created: true }],
  ['clean', { code: 0, msg: 'ok' }],
  ['clean', { code: 40081, msg: 'done', data: { id: 'o1' } }],
  ['ambiguous', { OK: false }],
  ['ambiguous', { ERRORS: [{ message: 'denied' }] }],
  ['ambiguous', { ok: true, OK: false }],
  ['ambiguous', { ok: false, OK: true }],
  ['ambiguous', { errors: { code: ['is required'] } }],
  ['ambiguous', { results: [{ error: 'step_up_required' }] }],
  ['ambiguous', { results: [{ id: 1 }, { Success: false }] }],
  ['ambiguous', [{ id: 1 }, { Error: 'denied' }]],
]

/** recall-3a5777b548: bodies of one observed non-batch read, whose array slots are rows of the resource it read. */
const SINGLE_READ_READINGS: ReadonlyArray<readonly [EnvelopeReading, unknown]> = [
  ['clean', { id: 'u1', mfa: false }],
  ['clean', undefined],
  ['clean', []],
  ['clean', { results: [] }],
  ['clean', { results: [{ id: 1, error: 'smtp timeout' }, { id: 2 }] }],
  // pmr-93b4ff1408fe: wrapped slots read like top-level ones; an all-failure list is no proof that rows were served.
  ['ambiguous', { results: [{ id: 1, error: 'smtp timeout' }] }],
  ['ambiguous', { results: [{ code: 401, error: 'unauthenticated' }] }],
  [
    'ambiguous',
    {
      results: [
        { id: 1, name: 'a' },
        { index: 1, error: 'unauthenticated' },
      ],
    },
  ],
  ['ambiguous', { results: [{ id: 1 }, { id: 2, Error: 'denied' }] }],
  ['ambiguous', { results: [null, { id: 2, error: 'denied' }] }],
  ['ambiguous', { users: [{ id: 1 }], results: [{ code: 401, error: 'unauthenticated' }] }],
  ['clean', { results: [null, { id: 2 }], tags: ['a'] }],
  // c60-203906f340: a nested failure beside other data may be the reader's own (`lastJob`, `sync`) or a failed part of the
  // read; one body cannot tell, so it never credits (pmr-94f11c24bb37).
  ['ambiguous', { id: 7, lastJob: { id: 4, error: 'timeout' } }],
  ['ambiguous', { id: 7, sync: { at: 'monday', success: false } }],
  ['ambiguous', { data: { id: 7, lastJob: { id: 4, error: 'timeout' } } }],
  ['ambiguous', { count: 0, lastJob: { id: 4, error: 'timeout' } }],
  ['clean', { data: { id: 7, name: 'Ada' }, errors: null }],
  [
    'clean',
    {
      deliveries: [
        { id: 1, error: 'timeout' },
        { id: 2, error: null },
      ],
    },
  ],
  // R3-05 review: a wrapped failure reads the same at any record depth; a row's own members stay its data.
  ['ambiguous', { data: { results: [{ code: 401, error: 'unauthenticated' }] } }],
  ['ambiguous', { data: { code: 401, error: 'unauthenticated' } }],
  ['ambiguous', { data: { status: 'error', error: 'unauthenticated' }, errors: null }],
  ['ambiguous', { ok: true, meta: {}, links: [], next: '', data: { d: { Success: false } } }],
  ['ambiguous', { ok: { code: 401, error: 'unauthenticated' } }],
  ['ambiguous', { feed: { code: 401, error: 'unauthenticated' }, jobs: { items: [] } }],
  [
    'ambiguous',
    {
      feed: { code: 401, error: 'unauthenticated' },
      jobs: { code: 401, error: 'unauthenticated' },
    },
  ],
  ['ambiguous', { requestId: 'r1', viewer: { code: 401, error: 'unauthenticated' } }],
  ['clean', { feed: { unread: 3 }, jobs: { items: [] } }],
  ['clean', { data: { results: [{ id: 1, error: 'smtp timeout' }, { id: 2 }] } }],
  // R3-05 review of pmr-94f11c24bb37: a failure record inside a row is wrapped like any other.
  [
    'ambiguous',
    { data: { results: [{ id: 1, lastRun: { error: 'smtp timeout' } }], error: null } },
  ],
  ['ambiguous', [{ id: 'me', body: { code: 401, error: 'unauthenticated' } }]],
  ['ambiguous', { parts: [[{ id: 'me', body: { code: 401, error: 'unauthenticated' } }]] }],
  ['clean', [{ id: 'me', body: { name: 'Ada' } }]],
  ['clean', { results: [{ id: 1, success: false }, { id: 2 }] }],
  ['clean', [{ id: 1, error: 'smtp timeout' }, { id: 2 }]],
  ['ambiguous', { results: [{ error: 'session_expired' }] }],
  ['ambiguous', { results: [{ id: 1 }, { ok: false, Error: 'session_expired' }] }],
  ['ambiguous', { Success: false }],
  ['ambiguous', { errors: { code: ['is required'] } }],
  ['ambiguous', [{ id: 1 }, { error: 'session_expired' }]],
  [
    'ambiguous',
    [
      { id: 1, result: { name: 'a' } },
      { id: 2, error: { code: -32001 } },
    ],
  ],
  ['ambiguous', [null, { id: 2, error: 'denied' }]],
  ['clean', [null, { id: 2 }]],
  ['ambiguous', [{ id: 1 }, { id: 2, Error: 'denied' }]],
  ['whole_failure', { ok: false }],
  ['whole_failure', { error: 'session_expired', code: 401 }],
  ['whole_failure', [{ code: 401, error: 'unauthenticated' }]],
  ['partial_data', { error: 'session_expired', results: [{ id: 1 }] }],
]

const [P1, P2] = [
  { id: 'p1', title: 'Hello' },
  { id: 'p2', title: 'New' },
]
/** `[continued, label, before, after]` of one read replayed around the probe. */
const CONTINUITY: ReadonlyArray<readonly [boolean, string, unknown, unknown]> = [
  [true, 'the same body', { id: 7, lastJob: { error: 'x' } }, { id: 7, lastJob: { error: 'x' } }],
  [true, 'keys in another order', { a: 1, b: null }, { b: null, a: 1 }],
  [true, 'a feed that grew', { me: 7, posts: [P1] }, { me: 7, posts: [P1, P2] }],
  [true, 'a feed that grew at its head', [P1], [P2, P1]],
  [true, 'reordered rows', [P1, P2], [P2, P1]],
  [true, 'a row whose own list grew', [{ id: 1, posts: [P1] }], [{ id: 1, posts: [P1, P2] }]],
  [true, 'empty lists', { posts: [] }, { posts: [] }],
  [false, 'a changed string', { id: 'a' }, { id: 'b' }],
  [false, 'a degraded status', { status: 200, body: {} }, { status: 401, body: {} }],
  [false, 'a degraded flag', { authenticated: true }, { authenticated: false }],
  [false, 'a number read as text', { id: 1 }, { id: '1' }],
  [false, 'a nulled viewer', { me: { id: 7 }, posts: [P1] }, { me: null, posts: [P1] }],
  [false, 'null turned into an error', { me: 7, error: null }, { me: 7, error: 'expired' }],
  [false, 'a dropped key', { a: 1, b: 2 }, { a: 1 }],
  [false, 'an added key', { a: 1 }, { a: 1, error: 'expired' }],
  [false, 'a renamed key', { a: 1 }, { b: 1 }],
  [false, 'a dropped row', [P1, P2], [P1]],
  [false, 'a dropped duplicate', [P1, P1], [P1, P2]],
  [false, 'an emptied list', [P1], []],
  [false, 'rows out of nowhere', [], [P1]],
  [false, 'an appended error slot', [P1], [P1, { code: 401, error: 'expired' }]],
  [false, 'an appended null for text', [{ v: 'a' }], [{ v: 'a' }, { v: null }]],
  [false, 'an appended text for null', [{ v: null }], [{ v: null }, { v: 'expired' }]],
  [false, 'an array read as a record', [P1], { 0: P1 }],
  [false, 'a prototype-named key', { a: 1 }, JSON.parse('{"__proto__":1}')],
]

describe('wireResponseContinued: a replayed read is served again what it was served (@kernel)', () => {
  const wire = (response: unknown, responseText = '') => ({ response, responseText })
  for (const [want, label, before, after] of CONTINUITY)
    test(`${want ? 'continues' : 'ends'}: ${label}`, () => {
      assert.equal(wireResponseContinued(wire(before), wire(after)), want)
    })
  test('non-JSON text compares verbatim and never continues a JSON body', () => {
    const text = (t: string) => wire(NOT_JSON, t)
    assert.equal(wireResponseContinued(text('<p>Ada</p>'), text('<p>Ada</p>')), true)
    assert.equal(wireResponseContinued(text('<p>Ada</p>'), text('<p>Sign in</p>')), false)
    assert.equal(wireResponseContinued(text('1'), wire(1, '1')), false)
    assert.equal(wireResponseContinued(wire(1, '1'), text('1')), false)
  })
})

describe('the sealed envelope reading has one polarity-typed answer per body (@kernel)', () => {
  test('the corpus case is a rejecting FP pin with confirming clean twins', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.c21Pins.some(p => p.side === 'fp') && corpus.c21Pins.some(p => p.side === 'tp'),
    )
  })

  for (const p of corpus.c21Pins) {
    const want = p.side === 'fp' ? `rejects ${p.expectedRejectedBy}` : 'confirms'
    test(`corpus ${p.id}: ${want} (oracle and dispatch root)`, () => {
      for (const v of [
        evaluateStepUpFactorBypass(structuredClone(p.input)),
        evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input: structuredClone(p.input) }),
      ]) {
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, v.reason)
      }
    })
  }

  test('readEnvelope: case variants, errors maps and object-wrapped batches read ambiguous', () => {
    for (const [want, body] of READINGS)
      assert.equal(readEnvelope(body), want, JSON.stringify(body))
  })

  test('readEnvelope: the default scope is operation, and single_read reads array slots as rows', () => {
    for (const [want, body] of READINGS)
      assert.equal(readEnvelope(body, 'operation'), want, JSON.stringify(body))
    for (const [want, body] of SINGLE_READ_READINGS)
      assert.equal(readEnvelope(body, 'single_read'), want, JSON.stringify(body))
    const rows = { results: [{ id: 1, error: 'smtp timeout' }] }
    assert.equal(readEnvelope(rows), 'ambiguous')
  })

  test('a failure the exact-case grammar misses is never credited and never a whole refusal', () => {
    for (const body of [
      { Success: false },
      { OK: false },
      { results: [{ error: 'x' }] },
      { errors: { a: ['b'] } },
    ]) {
      assert.equal(envelopeReadingAdmits(readEnvelope(body), 'credit'), false, JSON.stringify(body))
      assert.equal(envelopeReadingAdmits(readEnvelope(body), 'veto'), true, JSON.stringify(body))
    }
  })

  test('envelopeReadingAdmits: credit admits only clean; veto refuses only an exact data-free refusal', () => {
    const table: ReadonlyArray<readonly [EnvelopeReading, boolean, boolean]> = [
      ['clean', true, true],
      ['partial_data', false, true],
      ['ambiguous', false, true],
      ['whole_failure', false, false],
    ]
    for (const [r, credit, veto] of table) {
      assert.equal(envelopeReadingAdmits(r, 'credit'), credit, `${r} credit`)
      assert.equal(envelopeReadingAdmits(r, 'veto'), veto, `${r} veto`)
    }
  })

  test('helpers: an ambiguous 200 is no credit, still a veto, and never a refusal or a denial', () => {
    for (const body of [
      { Success: false },
      { ok: true, OK: false },
      { results: [{ error: 'denied' }] },
    ]) {
      const x = ex(200, body)
      assert.equal(H.accepted(x, 'credit'), false, JSON.stringify(body))
      assert.equal(H.accepted(x, 'veto'), true, JSON.stringify(body))
      assert.equal(H.isExplicitDenial(x), false, JSON.stringify(body))
      assert.equal(H.isSemanticRefusal(x), false, JSON.stringify(body))
      assert.equal(H.isSubstantiveObject(body), false, JSON.stringify(body))
    }
  })

  test('helpers: exact refusals, JSON:API error documents and per-item 207 keep their readings', () => {
    const jsonApi = ex(200, {
      errors: [{ status: '403', code: 'invalid_factor', title: 'Forbidden' }],
    })
    assert.equal(H.isExplicitDenial(jsonApi), true)
    assert.equal(H.isSemanticRefusal(jsonApi), true)
    assert.equal(H.accepted(jsonApi, 'veto'), false)
    const denied = ex(403, { error: 'bad_code' })
    assert.equal(H.isExplicitDenial(denied), true)
    assert.equal(H.accepted(denied, 'veto'), false)
    const multi = ex(207, { ok: false })
    assert.equal(H.accepted(multi, 'credit'), false)
    assert.equal(H.accepted(multi, 'veto'), true)
    assert.equal(H.isExplicitDenial(multi), false)
    const clean = ex(200, { user: { mfa: false } })
    assert.equal(H.accepted(clean, 'credit'), true)
    assert.equal(H.isSubstantiveObject({ user: { mfa: false } }), true)
  })
})
