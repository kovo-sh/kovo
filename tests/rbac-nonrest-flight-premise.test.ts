/**
 * Non-REST intra-tenant RBAC premise seam (control vs. variant, clean twins at 0 FP): the shared Next.js Flight
 * (`text/x-component`) payload decoder and its Next-Action codec wiring.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { decodeNextFlightPayload } from '../src/server/core/http/next-flight.ts'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app.example.test'
const MARK = 'kovo_rb_Q7m2Xc9Lp4Rt8Vw1Zy6Nb3'
const ACTION_ID = '7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e0a1b2c3d'
const FLIGHT_ROOT = '0:{"a":"$@1","f":"","b":"dev"}\n'
const JSON_HDRS = { accept: 'application/json', 'content-type': 'application/json' }

test('decodeNextFlightPayload: clean Flight rows decode to JSON; error / denial / truncated / non-Flight do not', () => {
  const body = `${FLIGHT_ROOT}1:{"data":{"id":"n_81f2","note":"$2"}}\n2:T5,hello`
  assert.deepEqual(decodeNextFlightPayload(body, 'text/x-component; charset=utf-8'), {
    data: { id: 'n_81f2', note: 'hello' },
  })
  assert.deepEqual(decodeNextFlightPayload(body), { data: { id: 'n_81f2', note: 'hello' } })
  assert.equal(decodeNextFlightPayload(body, 'application/json'), undefined)
  assert.equal(
    decodeNextFlightPayload(
      `${FLIGHT_ROOT}1:{"serverError":"Not authorized"}\n`,
      'text/x-component',
    ),
    undefined,
  )
  assert.equal(
    decodeNextFlightPayload(`${FLIGHT_ROOT}1:{"id":"n_1"}\n2:T400,short`, 'text/x-component'),
    undefined,
  )

  // Codec wiring: a successful Next-Action response exposes the decoded payload; the raw body stays untouched.
  const req = {
    origin: ORIGIN,
    method: 'POST',
    path: '/en/notes',
    headers: { ...JSON_HDRS, 'next-action': ACTION_ID },
    body: [{ noteId: 'n_81f2' }],
  }
  const raw = `${FLIGHT_ROOT}1:{"id":"n_81f2","note":"${MARK}"}\n`
  const res = decodeProtocolResponse(req, {
    status: 200,
    headers: { 'content-type': 'text/x-component' },
    body: raw,
  })
  assert.equal(res.outcome, 'ok')
  assert.deepEqual(res.dataPayload, { id: 'n_81f2', note: MARK })
  assert.equal(raw, `${FLIGHT_ROOT}1:{"id":"n_81f2","note":"${MARK}"}\n`)
})
