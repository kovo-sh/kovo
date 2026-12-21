// @kernel @fixes kernel-r305-qa-p0-c60-8b0e09-5c79157e9bfb-p0-cca4146290
/**
 * R3-05 P0 (veto polarity): `decodeRawWireJson` now fails a body that repeats an object key closed as
 * `json_duplicate_key` (two readings: first-wins / last-wins). The self-read excuse in `assessAuthorizationImpact`
 * (`probeSelfRead` -> `probeOwnsServedRecord`) decoded the probe's raw body through it and, on that failure, saw no
 * JSON at all, so the excuse silently dropped: an owner reading/echoing its own record with one key repeated turned a
 * same-role peer denial into a boundary crossing. The excuse is a veto, so it must hold when EITHER reading is the
 * probe's own record (also when a producer already folded `step.json` last-wins); the unique-key twin keeps its verdict.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
})
const PEER = member('member_p')
const OWNER = member('member_a')
const ROUTE = '/api/profiles/2002'

/** A same-role peer denied strictly before the owner's probe (raw body, optionally a producer-folded `step.json`). */
const boundaryDenied = (probeBody: string, foldedJson?: unknown): boolean => {
  const control: ImpactStep = {
    id: 'ctl',
    arm: 'control',
    method: 'GET',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status: 403,
    actor: PEER,
    json: { error: 'forbidden' },
    body: '{"error":"forbidden"}',
    seq: 1,
  }
  const probe: ImpactStep = {
    id: 'prb',
    arm: 'probe',
    method: 'GET',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status: 200,
    actor: OWNER,
    body: probeBody,
    ...(foldedJson !== undefined ? { json: foldedJson } : {}),
    seq: 2,
  }
  return assessAuthorizationImpact({ impactClass: 'authorization', steps: [control, probe] })
    .evidence.boundaryControlDenied
}

describe('assessAuthorizationImpact: the self-read excuse survives a repeated JSON key in the probe body', () => {
  test('unique-key clean twin: the owner reads its own record, so the peer denial is no boundary', () => {
    assert.equal(
      boundaryDenied('{"id":2002,"owner":"member_a","bio":"Hello there friends"}'),
      false,
    )
  })

  test('the same own record with one key repeated at an identical value still vetoes', () => {
    assert.equal(
      boundaryDenied(
        '{"id":2002,"owner":"member_a","owner":"member_a","bio":"Hello there friends"}',
      ),
      false,
    )
  })

  test('repeated key whose readings differ: either reading being the own record vetoes (fail closed)', () => {
    // First-wins reads the owner's own handle; last-wins does not: one reading is a self-read, so the excuse holds.
    assert.equal(
      boundaryDenied(
        '{"id":2002,"owner":"member_a","owner":"someone","bio":"Hello there friends"}',
      ),
      false,
    )
    assert.equal(
      boundaryDenied(
        '{"id":2002,"owner":"someone","owner":"member_a","bio":"Hello there friends"}',
      ),
      false,
    )
  })

  test('a producer-folded last-wins step.json never hides the first-wins own-record reading of the raw body', () => {
    const body = '{"id":2002,"owner":"member_a","owner":"usr-7781","bio":"Hello there friends"}'
    assert.equal(boundaryDenied(body, JSON.parse(body)), false)
    // Paired TP: the same folded reading over a unique-key body is a non-self record, so the denial stands.
    const unique = '{"id":2002,"owner":"usr-7781","bio":"Hello there friends"}'
    assert.equal(boundaryDenied(unique, JSON.parse(unique)), true)
  })

  test('paired TP: a non-self record (no reading carries the owner handle) is still a boundary denial', () => {
    assert.equal(
      boundaryDenied('{"id":2002,"owner":"someone","owner":"someone","bio":"Hello there friends"}'),
      true,
    )
    assert.equal(boundaryDenied('{"id":2002,"owner":"someone","bio":"Hello there friends"}'), true)
  })
})
