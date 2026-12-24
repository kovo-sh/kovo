/**
 * recall-0e2d272afe (QA bug-hunt 01af96d64 P1-10): COUNCIL-ARM-IDENTITY W1-KERNEL bound proactive negotiation exactly
 * on every pairing, so a script-issued readback (recorded as sent: an omitted `Accept` stays absent, and no host
 * alignment touches a script's own `fetch`) never bound the write it reads back when that write carried a generic
 * `Accept: application/json`. A readback pairing now drops one arm's lone generic JSON / any-media `Accept` the other
 * arm omits; every other negotiation difference (vendor or parameterised types, `Accept-Language`, repeats, two-sided
 * differing values, unrecorded planes) and every non-readback pairing keep the exact binding.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  readbackPlanesBind,
  sameTargetExceptValue,
  type SealedRequestPlanes,
} from '../src/server/kernel/support/evidence-binding.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://api.app-a.example.test'
const NOTE = '/api/notes/7'
type Headers = Readonly<Record<string, string>>

/** A receipt transcript entry (pre-W1 schema: no arm identity on either side). */
const entry = (method: string, requestHeaders: Headers | null, requestBody = '') => ({
  origin: ORIGIN,
  step: { method, pathAndQuery: NOTE, requestHeaders, requestBody },
})
const WRITE_JSON = { 'content-type': 'application/json' }
const write = (h: Headers) => entry('PATCH', { ...WRITE_JSON, ...h }, '{"title":"x"}')
const read = (h: Headers | null) => entry('GET', h)

const planes = (method: string, h: Headers): SealedRequestPlanes => ({
  origin: ORIGIN,
  method,
  pathAndQuery: NOTE,
  headers: { requestHeaders: h, attestedAuthHeaders: [] },
  body: '',
  armIdentity: PRE_W1_ARM_IDENTITY,
})
const READBACK = { kind: 'any_operation', principal: 'other', body: 'state_readback' } as const
/** An S1-RK5 media-type reference pairing (`intra-tenant-rbac-controls` `TARGET_READBACK`): negotiation binds exactly. */
const MEDIA_REFERENCE = { kind: 'any_operation', principal: 'other', body: 'free' } as const

describe('readback pairing: a lone generic Accept on one arm binds (recall-0e2d272afe)', () => {
  it('@kernel TP twin: a readback omitting the write generic Accept binds (rejected on the parent)', () => {
    for (const accept of [
      'application/json',
      '*/*',
      'application/json, */*;q=0.8',
      'application/*;q=1',
    ])
      for (const principal of ['same', 'other'] as const)
        assert.equal(readbackPlanesBind(read({}), write({ accept }), principal), true, accept)
  })
  it('@kernel TP twin: a readback adding its own generic Accept beside a write that sent none binds', () => {
    assert.equal(readbackPlanesBind(read({ Accept: 'application/json' }), write({}), 'same'), true)
    assert.equal(
      sameTargetExceptValue(planes('GET', {}), planes('GET', { accept: '*/*' }), READBACK),
      true,
    )
  })
  it('@kernel clean twin: the same recorded Accept, or none on both, still binds', () => {
    assert.equal(
      readbackPlanesBind(
        read({ accept: 'application/json' }),
        write({ accept: 'application/json' }),
        'same',
      ),
      true,
    )
    assert.equal(readbackPlanesBind(read({}), write({}), 'same'), true)
  })
})

describe('readback pairing: every non-generic or ambiguous negotiation difference still rejects', () => {
  it('@kernel FP: a one-sided vendor, parameterised or non-JSON Accept never binds', () => {
    for (const accept of [
      'application/vnd.org-b+json',
      'application/json; profile=org-b',
      'application/json;q=org-b',
      'application/json;q=',
      'application/json, application/vnd.org-b+json',
      'text/html',
      '',
      'application/json,',
    ]) {
      assert.equal(readbackPlanesBind(read({}), write({ accept }), 'same'), false, accept)
      assert.equal(readbackPlanesBind(read({ accept }), write({}), 'same'), false, accept)
    }
  })
  it('@kernel FP: a one-sided Accept-Language never binds', () => {
    assert.equal(readbackPlanesBind(read({}), write({ 'accept-language': 'de' }), 'same'), false)
  })
  it('@kernel FP: generic Accept on both arms with differing values never binds', () => {
    assert.equal(
      readbackPlanesBind(read({ accept: '*/*' }), write({ accept: 'application/json' }), 'same'),
      false,
    )
  })
  it('@kernel FP: a repeated generic Accept line never binds (two readings), on either arm', () => {
    const repeated = { accept: 'application/json', Accept: 'application/json' }
    assert.equal(readbackPlanesBind(read({}), write(repeated), 'same'), false)
    assert.equal(readbackPlanesBind(read(repeated), write({}), 'same'), false)
  })
  it('@kernel FP: an unrecorded readback header plane never binds', () => {
    assert.equal(
      readbackPlanesBind(read(null), write({ accept: 'application/json' }), 'same'),
      false,
    )
  })
  it('@kernel FP: the allowance is readback-only: a repeated read or a denied control binds Accept exactly', () => {
    const a = planes('GET', { accept: 'application/json' })
    assert.equal(sameTargetExceptValue(a, planes('GET', {}), { kind: 'none' }), false)
    const denied = { kind: 'denied_control', principal: 'same', body: { kind: 'equal' } } as const
    assert.equal(sameTargetExceptValue(a, planes('GET', {}), denied), false)
  })
})

describe('P0 afd12d4401: only a state readback drops a lone generic Accept, never a media-type reference', () => {
  const write = (h: Headers): SealedRequestPlanes => ({
    ...planes('DELETE', h),
    body: '',
  })
  it('@kernel FP: a same-target reference omitting the probe generic Accept never binds (it could type HTML)', () => {
    for (const accept of ['application/json', '*/*']) {
      const probe = write({ accept })
      assert.equal(sameTargetExceptValue(probe, planes('GET', {}), MEDIA_REFERENCE), false, accept)
      assert.equal(sameTargetExceptValue(planes('GET', {}), probe, MEDIA_REFERENCE), false, accept)
    }
  })
  it('@kernel clean twin: a reference under the probe own negotiation (or none on both) binds', () => {
    const json = { accept: 'application/json' }
    assert.equal(sameTargetExceptValue(write(json), planes('GET', json), MEDIA_REFERENCE), true)
    assert.equal(sameTargetExceptValue(write({}), planes('GET', {}), MEDIA_REFERENCE), true)
  })
  it('@kernel TP twin: the same pair as a state readback still binds (recall-0e2d272afe kept)', () => {
    const probe = write({ accept: 'application/json' })
    assert.equal(sameTargetExceptValue(probe, planes('GET', {}), READBACK), true)
  })
})
