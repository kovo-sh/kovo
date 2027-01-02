/**
 * An answer that hands its caller a credential is recorded as one, beside its redirect (Rung 1, `$0`, no internal mocks):
 * real tap projection, surface adapter, ledger and checkpoint. Each case comes with its clean twin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type {
  CredentialBearing,
  SurfaceAnswer,
} from '../src/server/core/coverage/surface-ledger-types.ts'
import { responseCredentialIssuance } from '../src/server/core/http/credential-response.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { issuesCredential } from '../src/server/verify/policy-corroboration/sign-in-answer.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'
const SESSION = 'sid=issued-1; Path=/; HttpOnly'
const CLEARED = 'sid=; Max-Age=0'
const JWT = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJtaWEifQ', 'c2lnbmF0dXJl'].join('.')

type Answer = Pick<HopSpec, 'location' | 'setCookie' | 'html' | 'json' | 'answerHeaders'>

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'mia', authenticated: true }],
  })
  let n = 0
  return {
    ledger,
    send: (op: string, status: number, answer: Answer) => {
      const [method = '', path = ''] = op.split(' ')
      const sent = { url: `${APP}${path}`, method, persona: 'mia', status, exchangeId: `x${++n}` }
      adapter.recordHop(tappedHop({ ...sent, ...answer }))
    },
  }
}

const NONE: CredentialBearing = { kind: 'none' }
const issued = (carrier: 'cookie' | 'non_cookie' | 'both'): CredentialBearing => ({
  kind: 'issued',
  carrier,
})

const answersOf = (ledger: RunSurfaceLedger): SurfaceAnswer[] =>
  ledger.snapshot().operations.flatMap(o => o.answers)

function sightingOf(op: string, status: number, answer: Answer): SurfaceAnswer {
  const s = surface()
  s.send(op, status, answer)
  const [sighting, ...rest] = answersOf(s.ledger)
  assert.ok(sighting !== undefined && rest.length === 0)
  return sighting
}

function resumed(ledger: RunSurfaceLedger): RunSurfaceLedger {
  const read = parseSurfaceCheckpoint(
    JSON.parse(JSON.stringify(surfaceCheckpointOf(ledger.snapshot()))),
  )
  assert.ok(read.kind === 'loaded')
  const next = new RunSurfaceLedger()
  next.restore(read.surface)
  return next
}

describe('an answer that issues a credential', () => {
  it('a callback redirect that stores a session names both facts', () => {
    const a = sightingOf('GET /auth/callback', 302, { location: '/', setCookie: SESSION })
    assert.equal(a.redirectTarget?.effect, 'session_cookie_issued')
    assert.deepEqual(a.credentialBearing, issued('cookie'))
  })

  it('a read that serves a token in a header or by its shape is a non-cookie one', () => {
    const answers: Answer[] = [
      { answerHeaders: { Authorization: 'Bearer opaque-1' } },
      { answerHeaders: { 'X-Session-Token': 'opaque-1' } },
      { json: { value: JWT } },
      { html: `<script>boot("${JWT}")</script>` },
      { json: { value: '[redacted]' } },
    ]
    for (const answer of answers)
      assert.deepEqual(
        sightingOf('GET /api/token', 200, answer).credentialBearing,
        issued('non_cookie'),
        JSON.stringify(answer),
      )
  })

  it('TP twin: a sign-in write that answers a token and a session is both', () => {
    const json = { accessToken: 'opaque-value-1' }
    const login = (answer: Answer) => sightingOf('POST /api/login', 200, answer).credentialBearing
    assert.deepEqual(login({ json, setCookie: SESSION }), issued('both'))
    assert.deepEqual(login({ json }), issued('non_cookie'))
    assert.deepEqual(login({ json, setCookie: CLEARED }), issued('non_cookie'))
  })

  it('clean twin: a page, a script, a page cursor, a deleted cookie and a refusal issue none', () => {
    const cases: [string, number, Answer][] = [
      ['GET /page', 200, { html: '<input name="csrf_token" value="abc">' }],
      ['POST /page', 200, { html: '<input name="csrf_token" value="abc">' }],
      [
        'GET /app.js',
        200,
        { html: 'x={password:"Password"}', answerHeaders: { 'content-type': 'text/javascript' } },
      ],
      ['GET /items', 200, { json: { next_page_token: 'p2' } }],
      ['GET /logout', 302, { location: '/login', setCookie: CLEARED }],
      ['POST /items', 201, { json: { id: 7, title: 'note' } }],
      ['POST /api/login', 401, { json: { error: 'password: does not match' } }],
    ]
    for (const [op, status, answer] of cases) {
      const sighting = sightingOf(op, status, answer)
      assert.deepEqual(sighting.credentialBearing, NONE, op)
    }
  })
})

describe('the surface ledger and its checkpoint', () => {
  it('one row names every way its answers issued a credential, whatever their order', () => {
    const cookie = { setCookie: SESSION }
    const token = { answerHeaders: { 'x-auth-token': 'opaque-1' } }
    for (const [answers, expected] of [
      [[cookie, token], 'both'],
      [[token, cookie], 'both'],
      [[{}, cookie], 'cookie'],
      [[token, {}], 'non_cookie'],
      [[{ ...cookie, ...token }, cookie], 'both'],
    ] as const) {
      const s = surface()
      for (const answer of answers) s.send('GET /session', 200, answer)
      const rows = answersOf(s.ledger)
      assert.deepEqual(
        rows.map(a => [a.exchangeId, a.credentialBearing]),
        [['x1', issued(expected)]],
      )
    }
  })

  it('a checkpoint keeps the fact and never the value', () => {
    const s = surface()
    s.send('GET /auth/callback', 302, { location: '/', setCookie: SESSION })
    s.send('GET /api/token', 200, { json: { value: JWT } })
    s.send('POST /api/login', 200, { json: { accessToken: 'opaque-value-1' }, setCookie: SESSION })
    s.send('GET /page', 200, { html: '<p>hi</p>' })
    const saved = JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot()))
    for (const value of ['issued-1', JWT, 'opaque-value-1']) assert.ok(!saved.includes(value))
    const after = answersOf(resumed(s.ledger))
    assert.deepEqual(
      after,
      answersOf(s.ledger).map(a => ({ ...a, phase: 'resumed' })),
    )
    assert.deepEqual(
      after.map(a => a.credentialBearing),
      [issued('cookie'), issued('non_cookie'), issued('both'), NONE],
    )
  })

  it('an older checkpoint is lifted to the one field; an unknown value is refused', () => {
    const s = surface()
    s.send('GET /auth/callback', 302, { location: '/', setCookie: SESSION })
    s.send('POST /api/token', 200, { json: { value: JWT } })
    s.send('GET /page', 200, { html: '<p>hi</p>' })
    const saved = JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot()))
    const spelled = (b: CredentialBearing) => `"credentialBearing":${JSON.stringify(b)},`
    const loaded = (body: string) => {
      const read = parseSurfaceCheckpoint(JSON.parse(body))
      assert.ok(read.kind === 'loaded', JSON.stringify(read))
      return read.surface.operations.flatMap(o => o.answers.map(a => a.credentialBearing))
    }
    const [COOKIE, TOKEN] = [issued('cookie'), issued('non_cookie')] as const
    for (const b of [COOKIE, TOKEN, NONE]) assert.ok(saved.includes(spelled(b)))
    // Saved when the field named an issued credential alone.
    const named = saved
      .replace(spelled(COOKIE), '"credentialIssued":"cookie",')
      .replace(spelled(TOKEN), '"credentialIssued":"non_cookie",')
      .replace(spelled(NONE), '')
    assert.deepEqual(loaded(named), [COOKIE, TOKEN, NONE])
    // Older still: only the redirect says that it stored a cookie.
    const older = named.replaceAll(/"credentialIssued":"\w+",/g, '')
    assert.deepEqual(loaded(older), [COOKIE, NONE, NONE])
    const odd = named.replace('"credentialIssued":"cookie"', '"credentialIssued":"none"')
    assert.equal(parseSurfaceCheckpoint(JSON.parse(odd)).kind, 'invalid')
  })
})

describe('the sign-in reading of a recorded answer', () => {
  const fact = (responseHeaders: Record<string, string>, responseBody = '') => ({
    ...{ exchangeId: 'x1', seq: 1, origin: APP, method: 'POST', path: '/api/login', status: 200 },
    ...{ actorPersona: 'mia', actorTenant: null, responseHeaders, responseBody },
  })

  it('TP twin: takes the shared reading, and a sealed value as the credential it stands for', () => {
    assert.equal(issuesCredential(fact({ 'set-cookie': SESSION })), true)
    assert.equal(issuesCredential(fact({ 'set-cookie': '[redacted]' })), true)
    assert.equal(issuesCredential(fact({}, '{"accessToken":"opaque-value-1"}')), true)
    assert.equal(issuesCredential(fact({}, '{"value":"kis-fp:0011"}')), true)
  })

  it('clean twin: a deleted cookie or a form page issues none', () => {
    const page = '<input name="csrf_token" value="abc">'
    assert.equal(issuesCredential(fact({ 'set-cookie': CLEARED })), false)
    assert.equal(issuesCredential(fact({ 'content-type': 'text/html' }, page)), false)
  })

  it('reads the Expires of an undated answer against the time it is given, not the clock', () => {
    const headers = { 'set-cookie': `${SESSION}; Expires=Wed, 01 Jan 2020 00:00:00 GMT` }
    assert.equal(issuesCredential(fact(headers)), true)
    const answer = { method: 'POST', status: 200, headers, body: '' }
    assert.equal(responseCredentialIssuance({ ...answer, undatedAtMs: Date.UTC(2021) }), 'none')
  })
})
