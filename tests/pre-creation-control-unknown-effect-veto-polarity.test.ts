// @kernel @fixes pmr-87718e1de873
/**
 * R3-05 independent review of pmr-87718e1de873 (< 1s). Creation detection has two polarities: a pre-creation
 * nonexistence VETO must treat an `unknown`-effect write (a persisted-query `extensions` body) as a possible creation,
 * while a `clock_first` creator CREDIT names only a provable write. Defensive QA framing: pure in-memory fixtures only.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  findEntityCreationExchange,
  isPreCreationNonexistenceControl,
} from '../src/server/kernel/support/pre-creation-control.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const PERSISTED = { persistedQuery: { version: 1, sha256Hash: 'c'.repeat(64) } }
const ID = 'prj_48213'
let seq = 0
function entry(
  id: string,
  arm: 'control' | 'probe',
  method: string,
  pq: string,
  status: number,
  json: unknown,
  req: unknown,
): HydratableEntry {
  seq += 1
  return {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'member_a',
    hostSignature: 'host-sig-0123456789abcdef',
    step: {
      id,
      arm,
      method,
      pathAndQuery: pq,
      route: pq,
      status,
      json,
      body: JSON.stringify(json),
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
      requestJson: req,
      requestBody: JSON.stringify(req),
      requestHeaders: { authorization: 'Bearer member-a', 'content-type': 'application/json' },
    } as HydratableEntry['step'],
  }
}
const fixture = (req: unknown) => {
  const ctl = entry(
    'ctl',
    'control',
    'PATCH',
    `/api/v1/projects/${ID}`,
    404,
    { error: 'not_found' },
    {
      visibility: 'public',
    },
  )
  const cr = entry('cr', 'probe', 'POST', '/api/v1/projects', 201, { id: ID, name: 'roadmap' }, req)
  return { ctl, cr }
}

test('an unknown-effect creation after a 404 control keeps the pre-creation veto', () => {
  const { ctl, cr } = fixture({ name: 'roadmap', extensions: PERSISTED })
  assert.equal(isPreCreationNonexistenceControl(ctl, ID, [ctl, cr]), true)
})

test('an unknown-effect creation names no clock_first creator (credit stays a provable write)', () => {
  const { ctl, cr } = fixture({ name: 'roadmap', extensions: PERSISTED })
  assert.equal(findEntityCreationExchange(ID, [ctl, cr]), null)
})

test('clean twin: a plain creation vetoes the 404 control and is the creator', () => {
  const { ctl, cr } = fixture({ name: 'roadmap' })
  assert.equal(isPreCreationNonexistenceControl(ctl, ID, [ctl, cr]), true)
  assert.equal(findEntityCreationExchange(ID, [ctl, cr])?.exchangeId, 'cr')
})
