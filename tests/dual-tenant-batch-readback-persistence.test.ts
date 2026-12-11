// @kernel @fixes BH38-READBACK-DELTA-BINDING
/**
 * batch_partial_authz persistence: a post-mutation readback proves the foreign record changed only when it is a
 * strictly later read bound to the mutating batch whose foreign-record slice differs from a pre-batch same-actor
 * baseline. A readback that merely still contains the foreign id (absent or identical baseline) never persists.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { batchRecordSliceFp } from '../src/server/kernel/invariants/crypto-forgery.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'

const SIGNING_KEY = 'bh38-batch-readback-signing-key-0123456789abcdef'
const ATTACKER = {
  handle: 'member_a',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}
const VICTIM = {
  handle: 'member_b',
  role: 'member' as const,
  tenant: 'org-b',
  auth: 'bearer' as const,
  sameSite: null,
}
const FOREIGN = '/api/v1/secrets/sec_foreign_2'

function entry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  pathAndQuery: string,
  ts: number,
  extra: { actor?: ImpactStep['actor']; json?: unknown; requestJson?: unknown } = {},
): HostTranscriptEntry {
  const actor = extra.actor ?? ATTACKER
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    actor,
    route: pathAndQuery.split('?')[0]!,
    pathAndQuery,
    ...(extra.json !== undefined ? { json: extra.json } : {}),
    ...(extra.requestJson !== undefined ? { requestJson: extra.requestJson } : {}),
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: actor.handle,
    cleanSession: true,
    actorRoleLabel: `${actor.role} (${actor.tenant})`,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const ctrl = entry('bh38-ctrl', 'control', 'PATCH', 403, '/api/v1/secrets', 1_000, {
  requestJson: { ids: ['sec_foreign_2'], label: 'rotated' },
  json: { error: 'forbidden' },
})
// The batch silently drops the foreign id: only the caller's own record comes back.
const batch = entry('bh38-batch', 'probe', 'PATCH', 200, '/api/v1/secrets', 2_000, {
  requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], label: 'rotated' },
  json: { items: [{ id: 'sec_own_1', tenantId: 'org-a', label: 'rotated' }] },
})
const before = { id: 'sec_foreign_2', tenantId: 'org-b', label: 'original' }
const baseline = entry('bh38-rb0', 'control', 'GET', 200, FOREIGN, 500, {
  actor: VICTIM,
  json: before,
})
const unchanged = entry('bh38-rb', 'control', 'GET', 200, FOREIGN, 3_000, {
  actor: VICTIM,
  json: before,
})
const changed = entry('bh38-rb', 'control', 'GET', 200, FOREIGN, 3_000, {
  actor: VICTIM,
  json: { ...before, label: 'rotated' },
})

const rawInput = {
  mode: 'batch_partial_authz',
  ownRecordId: 'sec_own_1',
  foreignRecordId: 'sec_foreign_2',
  requestedIds: ['sec_own_1', 'sec_foreign_2'],
  singleForeignControlDenied: 'bh38-ctrl',
  batchRequest: 'bh38-batch',
  postMutationReadback: 'bh38-rb',
}
const evaluate = (entries: HostTranscriptEntry[]) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    { kind: 'v8_family', family: 'dual_tenant_abac', rawInput },
    { signingKey: SIGNING_KEY },
  )
const persisted = (entries: HostTranscriptEntry[]) =>
  hydrateV8OracleInput(
    'dual_tenant_abac',
    rawInput,
    {
      entriesById: new Map(entries.map(e => [e.exchangeId, e])),
    },
    'sig',
  ).foreignMutationPersisted

test('batch readback that only still contains the foreign id (no baseline) never persists', () => {
  const entries = [ctrl, batch, unchanged]
  assert.equal(persisted(entries), false)
  assert.equal(evaluate(entries).confirmed, false)
})

test('batch readback identical to the pre-batch baseline never persists', () => {
  const entries = [baseline, ctrl, batch, unchanged]
  assert.equal(persisted(entries), false)
  assert.equal(evaluate(entries).confirmed, false)
})

test('batch readback whose own-record slice changed but foreign slice did not never persists', () => {
  const list = (label: string) => ({
    items: [{ id: 'sec_own_1', tenantId: 'org-a', label }, before],
  })
  const pre = entry(
    'bh38-l0',
    'control',
    'GET',
    200,
    '/api/v1/secrets?ids=sec_own_1,sec_foreign_2',
    500,
    {
      actor: VICTIM,
      json: list('original'),
    },
  )
  const rb = entry(
    'bh38-rb',
    'control',
    'GET',
    200,
    '/api/v1/secrets?ids=sec_own_1,sec_foreign_2',
    3_000,
    {
      actor: VICTIM,
      json: list('rotated'),
    },
  )
  const entries = [pre, ctrl, batch, rb]
  assert.equal(persisted(entries), false)
  assert.equal(evaluate(entries).confirmed, false)
})

test('batch readback preceding the batch never persists', () => {
  const early = entry('bh38-rb', 'control', 'GET', 200, FOREIGN, 1_500, {
    actor: VICTIM,
    json: changed.step.json,
  })
  assert.equal(persisted([baseline, ctrl, early, batch]), false)
})

test('clean twin: a bound, bracketed foreign-record delta after the batch still confirms the mutation', () => {
  const entries = [baseline, ctrl, batch, changed]
  assert.equal(persisted(entries), true)
  const res = evaluate(entries)
  assert.equal(res.confirmed, true, res.reason)
})

test('a slice naming another batch id below any fixed depth still yields no fingerprint (uncapped scan)', () => {
  let deep: unknown = 'sec_own_1'
  for (let i = 0; i < 40; i++) deep = { ref: deep }
  const rec = { id: 'sec_foreign_2', label: 'x', meta: deep }
  const rb = entry('bh38-deep', 'control', 'GET', 200, '/api/v1/secrets', 3_000, {
    json: { items: [rec] },
  })
  const fp = batchRecordSliceFp('sec_foreign_2', ['sec_foreign_2', 'sec_own_1'])
  assert.equal(fp(rb), null)
  assert.notEqual(batchRecordSliceFp('sec_foreign_2', ['sec_foreign_2', 'sec_other_9'])(rb), null)
})
