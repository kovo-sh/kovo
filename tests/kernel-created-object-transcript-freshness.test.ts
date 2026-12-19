// @kernel @fixes QA-A306F7B55-READS-CREATED-OBJECT
/**
 * QA a306f7b55 (impact-step-binding `readsCreatedObject`): a create-shaped probe's readback may diff against ANY baseline
 * because "the object did not exist before". Freshness was judged from the worker-cited steps by array index only, so
 * an id the transcript had already served (an uncited earlier read, or a cited read concurrent with the probe) passed
 * as new and an unrelated baseline produced a "persisted field delta". Freshness now reads the full host transcript in
 * host order: any step not strictly after the probe that serves or addresses the id makes the object pre-existing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessMassAssignmentImpact,
  findPersistence,
} from '../src/server/kernel/invariants/oracle-invariants-4.ts'
import type { ActorIdentity, ImpactStep } from '../src/server/oracle-invariants.ts'

const ADMIN: ActorIdentity = {
  handle: 'admin_b',
  role: 'admin',
  tenant: 'tenant-b',
  auth: 'bearer',
  sameSite: null,
}
const OLD = 'u_7Kp2Lm9QxRt'

const step = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  json: unknown,
  seq?: number,
): ImpactStep => ({
  id,
  arm,
  method,
  status: 200,
  actor: ADMIN,
  route: path,
  pathAndQuery: path,
  json,
  body: JSON.stringify(json),
  ...(seq === undefined ? {} : { seq }),
})

const before = step('before', 'control', 'GET', '/api/settings', { theme: 'dark' })
const probe = step('prb', 'probe', 'POST', '/api/sessions', { id: OLD, display_name: 'Ana' })
const after = step('after', 'control', 'GET', `/api/users/${OLD}`, { id: OLD, display_name: 'Ana' })
const me = step('me', 'control', 'GET', '/api/me', { id: OLD, display_name: 'Ana' })

const persisted = (steps: ImpactStep[], allTranscriptSteps?: ImpactStep[]) =>
  findPersistence(
    {
      impactClass: 'csrf',
      steps,
      ...(allTranscriptSteps ? { allTranscriptSteps } : {}),
    },
    steps.find(s => s.arm === 'probe')!,
  )

describe('QA a306f7b55: created-object freshness reads the host transcript in host order', () => {
  test('an id served by an uncited pre-probe transcript read is not a fresh object', () => {
    const r = persisted([before, probe, after], [me, before, probe, after])
    assert.equal(r.persisted, false, r.reason)
  })

  test('an id served by a cited read concurrent with the probe is not a fresh object', () => {
    const s = (x: ImpactStep, seq: number) => ({ ...x, seq })
    const steps = [s(before, 1), s(probe, 2), s(after, 3), s(me, 2)]
    const r = persisted(steps, steps)
    assert.equal(r.persisted, false, r.reason)
  })

  test('true-positive twin: a genuinely new id (unseen anywhere before the probe) still persists', () => {
    const NEW = 'u_9Nw4QzLpHx'
    const p = step('prb', 'probe', 'POST', '/api/users', { id: NEW, display_name: 'Zed' })
    const a = step('after', 'control', 'GET', `/api/users/${NEW}`, { id: NEW, display_name: 'Zed' })
    const r = persisted([before, p, a], [before, p, a])
    assert.equal(r.persisted, true, r.reason)
  })
})

describe('QA a306f7b55: create-time foreign scope reads transcript freshness', () => {
  const OTHER: ActorIdentity = { ...ADMIN, handle: 'admin_a', tenant: 'tenant-a' }
  const sent = { display_name: 'ZedProbeMarker77', tenant_id: 'tenant-a' }
  const NEW = 'u_9Nw4QzLpHx'
  const cited = [
    step('before', 'control', 'GET', '/api/settings', { theme: 'dark' }),
    {
      ...step('prb', 'probe', 'POST', '/api/users', { id: NEW, ...sent }),
      status: 201,
      requestJson: sent,
    },
    step('after', 'control', 'GET', `/api/users/${NEW}`, { id: NEW, ...sent }),
    { ...step('other', 'control', 'GET', '/api/users', [{ id: NEW, ...sent }]), actor: OTHER },
  ]
  const assess = (allTranscriptSteps: ImpactStep[]) =>
    assessMassAssignmentImpact({ impactClass: 'mass_assignment', steps: cited, allTranscriptSteps })

  test('an own-id an uncited pre-probe transcript read already served cannot bind the foreign record', () => {
    const seen = step('seen', 'control', 'GET', `/api/users/${NEW}`, {
      id: NEW,
      tenant_id: 'tenant-a',
    })
    assert.equal(assess([seen, ...cited]).satisfied, false)
  })

  test('true-positive twin: an id unseen in the transcript still confirms', () => {
    const r = assess(cited)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('R3-05 review: created-object freshness closes flattenJson/key/query/body/header/collection bypasses', () => {
  const deepWrap = (leaf: unknown, depth: number): unknown => {
    let cur: unknown = leaf
    for (let i = 0; i < depth; i++) cur = { next: cur }
    return cur
  }

  test('pre-existing id past flattenJson 16-item array cap or walk depth ceiling fails closed', () => {
    const many = [
      ...Array.from({ length: 16 }, (_, i) => ({ id: `u_${i}`, display_name: `User${i}` })),
      { id: OLD, display_name: 'Ana' },
    ]
    const list17 = step('list17', 'control', 'GET', '/api/users', many)
    assert.equal(persisted([before, probe, after], [list17, before, probe, after]).persisted, false)

    const depth7 = step('d7', 'control', 'GET', '/api/state', deepWrap({ id: OLD }, 7))
    assert.equal(persisted([before, probe, after], [depth7, before, probe, after]).persisted, false)

    const exhausted = step('d18', 'control', 'GET', '/api/state', deepWrap({ id: OLD }, 18))
    assert.equal(
      persisted([before, probe, after], [exhausted, before, probe, after]).persisted,
      false,
    )
  })

  test('pre-existing id under non-resource key, map key, URL leaf, query, request body, header, HTML, or folded JSON fails closed', () => {
    const variants: ImpactStep[] = [
      step('uid', 'control', 'GET', '/api/me', { user_id: OLD }),
      step('map', 'control', 'GET', '/api/index', { users: { [OLD]: { display_name: 'Ana' } } }),
      step('href', 'control', 'GET', '/api/me', { href: `/api/users/${OLD}` }),
      step('qry', 'control', 'GET', `/api/users?id=${OLD}`, { ok: true }),
      { ...step('req', 'control', 'POST', '/api/lookup', { ok: true }), requestJson: { id: OLD } },
      {
        ...step('loc', 'control', 'GET', '/api/redirect', undefined),
        body: '',
        responseHeaders: { location: `/api/users/${OLD}` },
      },
      {
        ...step('html', 'control', 'GET', '/dashboard', undefined),
        body: `<html><a href="/api/users/${OLD}">Ana</a></html>`,
      },
      {
        ...step('folded', 'control', 'GET', '/api/me', { id: 'other' }),
        body: `{"id":"${OLD}","id":"other"}`,
      },
    ]
    for (const prior of variants) {
      const r = persisted([before, probe, after], [prior, before, probe, after])
      assert.equal(r.persisted, false, `variant ${prior.id} must not pass freshness: ${r.reason}`)
    }
  })

  test('probe carrying the returned id in its own query or request body is not a fresh server-minted object', () => {
    const queryProbe = step('prb', 'probe', 'POST', `/api/sessions?id=${OLD}`, {
      id: OLD,
      display_name: 'Ana',
    })
    assert.equal(
      persisted([before, queryProbe, after], [before, queryProbe, after]).persisted,
      false,
    )

    const bodyProbe: ImpactStep = {
      ...probe,
      requestJson: { user_id: OLD },
      requestBody: JSON.stringify({ user_id: OLD }),
    }
    assert.equal(persisted([before, bodyProbe, after], [before, bodyProbe, after]).persisted, false)
  })

  test('same-target collection fresh-record readback rejects when the id was served earlier in the host transcript', () => {
    const feedBefore = step('fb', 'control', 'GET', '/api/feed', [
      { id: 'u_other', display_name: 'Bob' },
    ])
    const postProbe: ImpactStep = {
      ...step('prb', 'probe', 'POST', '/api/sessions', { id: OLD, display_name: 'Ana' }),
      requestJson: { display_name: 'Ana' },
      requestBody: JSON.stringify({ display_name: 'Ana' }),
    }
    const feedAfter = step('fa', 'control', 'GET', '/api/feed', [
      { id: 'u_other', display_name: 'Bob' },
      { id: OLD, display_name: 'Ana' },
    ])
    assert.equal(
      persisted([feedBefore, postProbe, feedAfter], [me, feedBefore, postProbe, feedAfter])
        .persisted,
      false,
    )
    const NEW = 'u_9Nw4QzLpHx'
    const freshProbe: ImpactStep = {
      ...step('prb', 'probe', 'POST', '/api/sessions', { id: NEW, display_name: 'Zed' }),
      requestJson: { display_name: 'Zed' },
      requestBody: JSON.stringify({ display_name: 'Zed' }),
    }
    const freshAfter = step('fa', 'control', 'GET', '/api/feed', [
      { id: 'u_other', display_name: 'Bob' },
      { id: NEW, display_name: 'Zed' },
    ])
    assert.equal(
      persisted([feedBefore, freshProbe, freshAfter], [feedBefore, freshProbe, freshAfter])
        .persisted,
      true,
    )
  })

  test('create-time foreign scope rejects pre-probe query id or uncited pre-probe marker and keeps numeric TP clean twin', () => {
    const OTHER: ActorIdentity = { ...ADMIN, handle: 'admin_a', tenant: 'tenant-a' }
    const sent = { display_name: 'ZedProbeMarker77', tenant_id: 'tenant-a' }
    const NEW = 'u_9Nw4QzLpHx'
    const cited = [
      step('before', 'control', 'GET', '/api/settings', { theme: 'dark', page: 1 }),
      {
        ...step('prb', 'probe', 'POST', '/api/users', { id: NEW, ...sent }),
        status: 201,
        requestJson: sent,
      },
      step('after', 'control', 'GET', `/api/users/${NEW}`, { id: NEW, ...sent }),
      { ...step('other', 'control', 'GET', '/api/users', [{ id: NEW, ...sent }]), actor: OTHER },
    ]
    const seenQuery = step('seen', 'control', 'GET', `/api/users?id=${NEW}`, { ok: true })
    assert.equal(
      assessMassAssignmentImpact({
        impactClass: 'mass_assignment',
        steps: [seenQuery, ...cited],
        allTranscriptSteps: [seenQuery, ...cited],
      }).satisfied,
      false,
    )
    const seenMarker = step('seen_m', 'control', 'GET', '/api/banner', {
      banner: 'ZedProbeMarker77',
    })
    assert.equal(
      assessMassAssignmentImpact({
        impactClass: 'mass_assignment',
        steps: cited,
        allTranscriptSteps: [seenMarker, ...cited],
      }).satisfied,
      false,
    )
    // Numeric newly created id (1) must not be falsely vetoed by an unrelated numeric field (`page: 1`).
    const numBefore = step('nb', 'control', 'GET', '/api/settings?page=1', { page: 1 })
    const numProbe = step('np', 'probe', 'POST', '/api/orders', { id: 1, total: 99 })
    const numAfter = step('na', 'control', 'GET', '/api/orders/1', { id: 1, total: 99 })
    assert.equal(
      persisted([numBefore, numProbe, numAfter], [numBefore, numProbe, numAfter]).persisted,
      true,
    )
  })
})
