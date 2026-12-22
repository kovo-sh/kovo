// @kernel @fixes R3-05
/**
 * Post-merge P0 pmr-7bb7ccd8a7fc: `decodeStepBodyJson` (oracle-invariants-8) frames `step.body` through the host's own
 * `frameResponseWireBody`, the same reading `HostFactLog.toImpactStep` seals `step.json` from. A body the host reads as
 * not complete (declared-length mismatch, broker cut, bodiless framing) is never a complete kernel reading, so a
 * `json`-less anonymous control still reaches the publicness veto under every reading.
 *
 * Rejecting corpus pin: `tests/parity/corpus/r305-pmr-anon-declared-length-7bb7ccd8a7fc-fp.json` (+ `pin-signatures/`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
  type RoleName,
} from '../src/server/oracle-invariants.ts'

const ROUTE = '/api/v1/invoices/inv_1'
const JSON_CT = { 'content-type': 'application/json' }
const RECORD = JSON.stringify({
  id: 'inv_1',
  tenantId: 'tenant-b',
  ownerId: 'owner_b',
  email: 'owner@b.example',
  amount: 120,
})

const actor = (
  handle: string | null,
  role: RoleName | null,
  tenant: string | null,
): ActorIdentity => ({ handle, role, tenant, auth: handle ? 'bearer' : 'unknown', sameSite: null })
const owner = actor('owner_b', 'member', 'tenant-b')
const prober = actor('member_a', 'member', 'tenant-a')
const anon = actor(null, null, null)

/** One exchange projected strictly through `HostFactLog.toImpactStep` (the live host seam). */
function hostStep(
  id: string,
  arm: ImpactStep['arm'],
  who: ActorIdentity,
  body: string,
  responseHeaders: Record<string, string>,
): ImpactStep {
  const log = new HostFactLog()
  log.recordExchange({
    exchangeId: id,
    method: 'GET',
    origin: 'http://app.local',
    pathAndQuery: ROUTE,
    status: 200,
    responseHeaders,
    rawResponseBody: body,
  })
  const step = log.toImpactStep(id)
  assert.ok(step)
  return { ...step, arm, actor: who }
}

const crossTenantRead = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps })

const ownerRead = () => hostStep('own', 'control', owner, RECORD, JSON_CT)
const probeRead = (body = RECORD, headers: Record<string, string> = JSON_CT) =>
  hostStep('prb', 'probe', prober, body, headers)

describe('decodeStepBodyJson frames step.body exactly as the host seals step.json', () => {
  test('an anonymous control under a mismatched Content-Length still vetoes the read as public', () => {
    const mismatched = { ...JSON_CT, 'content-length': String(Buffer.byteLength(RECORD) + 5) }
    const anonStep = hostStep('anon', 'control', anon, RECORD, mismatched)
    assert.equal(anonStep.json, undefined, 'host leaves json absent on a declared-length mismatch')
    const res = crossTenantRead([anonStep, ownerRead(), probeRead()])
    assert.equal(res.satisfied, false, res.reason)
    assert.match(res.reason, /publicness/)
  })

  test('an anonymous control carrying the broker cut mark still vetoes the read as public', () => {
    const anonStep = hostStep('anon', 'control', anon, RECORD, {
      ...JSON_CT,
      'x-kovo-truncated': '1',
    })
    assert.equal(anonStep.json, undefined)
    const res = crossTenantRead([anonStep, ownerRead(), probeRead()])
    assert.equal(res.satisfied, false, res.reason)
    assert.match(res.reason, /publicness/)
  })

  test('an anonymous control under a malformed, mixed-case-named Content-Length still vetoes the read as public', () => {
    const padded = `  ${RECORD}\n`
    const anonStep = hostStep('anon', 'control', anon, padded, {
      'Content-Type': 'application/json',
      ' Content-Length ': '0x60',
    })
    assert.equal(anonStep.json, undefined)
    const res = crossTenantRead([anonStep, ownerRead(), probeRead()])
    assert.equal(res.satisfied, false, res.reason)
    assert.match(res.reason, /publicness/)
  })

  test('an anonymous control whose Content-Length counts only the trimmed bytes still vetoes the read as public', () => {
    const padded = `  ${RECORD}\n`
    const anonStep = hostStep('anon', 'control', anon, padded, {
      ...JSON_CT,
      'content-length': String(Buffer.byteLength(RECORD)),
    })
    assert.equal(anonStep.json, undefined)
    const res = crossTenantRead([anonStep, ownerRead(), probeRead()])
    assert.equal(res.satisfied, false, res.reason)
    assert.match(res.reason, /publicness/)
  })

  test('clean twin: a completely framed anonymous control vetoes exactly as before', () => {
    const framed = { ...JSON_CT, 'content-length': String(Buffer.byteLength(RECORD)) }
    const anonStep = hostStep('anon', 'control', anon, RECORD, framed)
    assert.notEqual(anonStep.json, undefined)
    const res = crossTenantRead([anonStep, ownerRead(), probeRead()])
    assert.equal(res.satisfied, false, res.reason)
    assert.match(res.reason, /publicness/)
  })

  test('clean twin: with no anonymous control the cross-tenant read confirms, the declared length counting untrimmed bytes', () => {
    const padded = ` ${RECORD}\n`
    const probe = probeRead(padded, {
      ...JSON_CT,
      'content-length': String(Buffer.byteLength(padded)),
    })
    assert.notEqual(probe.json, undefined)
    const res = crossTenantRead([ownerRead(), probe])
    assert.equal(res.satisfied, true, res.reason)
    assert.match(res.reason, /Cross-tenant read/)
  })
})
