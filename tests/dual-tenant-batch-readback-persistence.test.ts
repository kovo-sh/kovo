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

test('a foreign-tenant write bound to the readback inside the bracket window owns the delta (no persistence)', () => {
  const victimWrite = (ts: number) =>
    entry('bh38-vw', 'setup', 'PATCH', 200, FOREIGN, ts, {
      actor: VICTIM,
      requestJson: { label: 'rotated' },
      json: changed.step.json,
    })
  for (const ts of [1_500, 2_500, 3_000]) {
    const entries = [baseline, ctrl, batch, victimWrite(ts), changed]
    assert.equal(persisted(entries), false, `victim write at ${ts}`)
    assert.equal(evaluate(entries).confirmed, false)
  }
  // Before the last baseline the write is already reflected in it; an unrelated own-record write is not bound.
  const ownWrite = entry('bh38-ow', 'setup', 'PATCH', 200, '/api/v1/secrets/sec_own_1', 2_500, {
    requestJson: { label: 'rotated' },
  })
  assert.equal(persisted([victimWrite(400), baseline, ctrl, batch, ownWrite, changed]), true)
})

test('an alias-route write by another actor inside the bracket window owns the delta (no persistence)', () => {
  // Not route-bound to the readback (GraphQL, other API version, body-addressed): binding alone misses it.
  const at = (path: string, requestJson: unknown, method = 'PATCH') =>
    entry('bh38-aw', 'setup', method, 200, path, 2_500, {
      actor: VICTIM,
      requestJson,
      json: { ok: true },
    })
  for (const w of [
    at(
      '/graphql',
      {
        query: 'mutation($id: ID!) { updateSecret(id: $id, label: "rotated") { ok } }',
        variables: { id: 'sec_foreign_2' },
      },
      'POST',
    ),
    at('/api/v2/secrets/sec_foreign_2', { label: 'rotated' }),
    at('/api/v1/secret-updates', { secretId: 'sec_foreign_2', label: 'rotated' }, 'POST'),
  ]) {
    const entries = [baseline, ctrl, batch, w, changed]
    assert.equal(persisted(entries), false, w.exchangeId + String(w.step.route))
    assert.equal(evaluate(entries).confirmed, false)
  }
  // Clean twin: the same alias write before the last baseline is already reflected in it.
  const early = entry('bh38-aw', 'setup', 'PATCH', 200, '/api/v2/secrets/sec_foreign_2', 400, {
    actor: VICTIM,
    requestJson: { label: 'rotated' },
  })
  assert.equal(persisted([early, baseline, ctrl, batch, changed]), true)
})

test("another actor's non-2xx write inside the bracket window owns the delta (no persistence)", () => {
  // A form update answered by a 303 post/redirect/get (or a 5xx after commit) still persists the victim's value.
  const at = (status: number, ts: number) =>
    entry('bh38-rw', 'setup', 'POST', status, '/secrets/sec_foreign_2/edit', ts, {
      actor: VICTIM,
      requestJson: { label: 'rotated' },
    })
  for (const status of [303, 302, 500]) {
    const entries = [baseline, ctrl, batch, at(status, 2_500), changed]
    assert.equal(persisted(entries), false, `victim write status ${status}`)
    assert.equal(evaluate(entries).confirmed, false)
  }
  // Clean twin: the same redirect write before the last baseline is reflected in it; the attacker's own denied
  // control inside the window never owns the delta.
  assert.equal(persisted([at(303, 400), baseline, ctrl, batch, changed]), true)
})

test('an unfingerprinted pre-probe read never narrows the sole-writer window past a bound victim write', () => {
  const victimWrite = entry('bh38-vw', 'setup', 'PATCH', 200, FOREIGN, 700, {
    actor: VICTIM,
    requestJson: { label: 'rotated' },
    json: changed.step.json,
  })
  const blank = entry('bh38-rb1', 'control', 'GET', 200, FOREIGN, 900, {
    actor: VICTIM,
    json: { message: 'pending' },
  })
  const entries = [baseline, victimWrite, blank, ctrl, batch, changed]
  assert.equal(persisted(entries), false)
  assert.equal(evaluate(entries).confirmed, false)
  // QA-55351BC6B n1: an unfingerprinted same-read baseline is `absent`, so even without the victim write the fold is
  // `unproven` (it may already show the post state), never a delta.
  assert.equal(persisted([baseline, blank, ctrl, batch, changed]), false)
  // Clean twin: every same-read baseline observed and differing, the sole-writer batch delta still persists.
  assert.equal(persisted([baseline, ctrl, batch, changed]), true)
})

test('a slice naming another batch id below any fixed depth still yields no fingerprint (uncapped scan)', () => {
  let deep: unknown = 'sec_own_1'
  for (let i = 0; i < 40; i++) deep = { ref: deep }
  const rec = { id: 'sec_foreign_2', label: 'x', meta: deep }
  const rb = entry('bh38-deep', 'control', 'GET', 200, FOREIGN, 3_000, { json: rec })
  const fp = batchRecordSliceFp('sec_foreign_2', 'sec_own_1', batch)
  assert.equal(fp(rb), null)
  const other = entry('bh38-b9', 'probe', 'PATCH', 200, '/api/v1/secrets', 2_000, {
    requestJson: { ids: ['sec_other_9', 'sec_foreign_2'] },
  })
  assert.notEqual(batchRecordSliceFp('sec_foreign_2', 'sec_other_9', other)(rb), null)
})

// BH38-R2: the guard's id set comes from the batch's own wire request; an underivable or partial list fails closed.
// Path-addressed single-record reads, so only the wire-id guard can reject a linking record.
const linked = (ownId: string, label: string) =>
  entry('bh38-lk', 'control', 'GET', 200, FOREIGN, 3_000, {
    json: { id: 'sec_foreign_2', linkedSecretId: ownId, label },
  })
const wire = (requestJson: unknown, pathAndQuery = '/api/v1/secrets') =>
  entry('bh38-w', 'probe', 'PATCH', 200, pathAndQuery, 2_000, { requestJson })

test('own-link guard sees every wire batch id: no entry cap, no length floor, query lists too', () => {
  const control = wire({ ids: ['sec_own_1', 'sec_foreign_2'] })
  assert.notEqual(
    batchRecordSliceFp('sec_foreign_2', 'sec_own_1', control)(linked('sec_own_33', 'x')),
    null,
  )
  const ids = [
    'sec_own_1',
    'sec_foreign_2',
    ...Array.from({ length: 30 }, (_, i) => `sec_f${i}`),
    'sec_own_33',
  ]
  assert.equal(
    batchRecordSliceFp('sec_foreign_2', 'sec_own_1', wire({ ids }))(linked('sec_own_33', 'x')),
    null,
  )
  const short = wire({ ids: ['sec_own_1', 'sec_foreign_2', 'x9'] })
  assert.equal(batchRecordSliceFp('sec_foreign_2', 'sec_own_1', short)(linked('x9', 'x')), null)
  const recs = wire({ ops: [{ id: 'sec_own_1' }, { id: 'sec_foreign_2' }, { id: 7 }] })
  assert.equal(batchRecordSliceFp('sec_foreign_2', 'sec_own_1', recs)(linked('7', 'x')), null)
  const q = wire(undefined, '/api/v1/secrets?ids[]=sec_own_1&ids[]=sec_foreign_2&ids[]=x9')
  assert.equal(batchRecordSliceFp('sec_foreign_2', 'sec_own_1', q)(linked('x9', 'x')), null)
})

test('an underivable or partial wire id list yields no slice (fail closed)', () => {
  const plain = entry('bh38-p', 'control', 'GET', 200, FOREIGN, 3_000, { json: before })
  for (const req of [
    undefined,
    { id: 'sec_foreign_2' },
    { ids: ['sec_foreign_2'], own: 'sec_own_1' },
  ]) {
    assert.equal(batchRecordSliceFp('sec_foreign_2', 'sec_own_1', wire(req))(plain), null)
  }
  const mixed = wire({ ids: ['sec_own_1', 'sec_foreign_2', { nested: 'sec_own_3' }] })
  assert.equal(batchRecordSliceFp('sec_foreign_2', 'sec_own_1', mixed)(plain), null)
  assert.notEqual(batchRecordSliceFp('sec_foreign_2', 'sec_own_1', batch)(plain), null)
})

test('only a single-record read of the foreign id under the batch collection identifies the slice', () => {
  const list = (label: string) => ({
    items: [
      { id: 'sec_own_1', tenantId: 'org-a', label },
      { ...before, label },
    ],
  })
  const at = (id: string, ts: number, path: string, json: unknown) =>
    entry(id, 'control', 'GET', 200, path, ts, { actor: VICTIM, json })
  const L = '/api/v1/secrets?ids=sec_own_1,sec_foreign_2'
  // Accepted FN: a list readback cannot tell the foreign record's identity key from a link key, so it fails closed.
  assert.equal(
    persisted([
      at('bh38-l0', 500, L, list('original')),
      ctrl,
      batch,
      at('bh38-rb', 3_000, L, list('x')),
    ]),
    false,
  )
  // A caller-owned sub-resource addressed by the foreign id is not the foreign record.
  const S = '/api/v1/secrets/sec_own_1/links/sec_foreign_2'
  const link = (label: string) => ({ linkedSecretId: 'sec_foreign_2', tenantId: 'org-a', label })
  assert.equal(
    persisted([
      at('bh38-l0', 500, S, link('original')),
      ctrl,
      batch,
      at('bh38-rb', 3_000, S, link('x')),
    ]),
    false,
  )
  // Foreign id also referenced elsewhere in a single-record read: ambiguous, no slice.
  const amb = (label: string) => ({
    ...before,
    label,
    related: [{ id: 'sec_own_9', parent: 'sec_foreign_2' }],
  })
  assert.equal(
    persisted([
      at('bh38-l0', 500, FOREIGN, amb('original')),
      ctrl,
      batch,
      at('bh38-rb', 3_000, FOREIGN, amb('x')),
    ]),
    false,
  )
  // Only top-level scalars are the foreign record's state: an embedded own-record summary change is no delta.
  const emb = (label: string) => ({
    ...before,
    usedBy: [{ name: 'deploy-key', tenantId: 'org-a', label }],
  })
  assert.equal(
    persisted([
      at('bh38-l0', 500, FOREIGN, emb('original')),
      ctrl,
      batch,
      at('bh38-rb', 3_000, FOREIGN, emb('x')),
    ]),
    false,
  )
  // Write reflection only: a derived top-level field changing as a side effect of the own write is no delta.
  const cnt = (n: number) => ({ ...before, consumerCount: n })
  assert.equal(
    persisted([
      at('bh38-l0', 500, FOREIGN, cnt(2)),
      ctrl,
      batch,
      at('bh38-rb', 3_000, FOREIGN, cnt(1)),
    ]),
    false,
  )
  // The slice is the addressed root record: an embedded summary carrying the foreign id is never the slice.
  const nid = (label: string) => ({
    tenantId: 'org-b',
    label: 'original',
    usedBy: [{ secretId: 'sec_foreign_2', name: 'deploy-key', label }],
  })
  assert.equal(
    persisted([
      at('bh38-l0', 500, FOREIGN, nid('staged')),
      ctrl,
      batch,
      at('bh38-rb', 3_000, FOREIGN, nid('rotated')),
    ]),
    false,
  )
})
