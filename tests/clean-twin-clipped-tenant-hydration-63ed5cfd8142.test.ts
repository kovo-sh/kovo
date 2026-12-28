// @kernel @fixes kernel-r305-qa-recall-39041f-98286f20f7d7-p0-ba71b0d28c
/**
 * R3-05 closed loop, the hydrated oracles: a batch record or a replayed download past the JSON walk ceiling never binds
 * the partner tenant it names first as the foreign one, because the caller's own tenant may follow unseen.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  hydrateV8OracleInput,
  resolveOpaqueDualCacheBleedTarget,
} from '../src/server/v8-oracle-hydrate.ts'

const LONG = Array.from({ length: 4200 }, () => 'k')
const ACTOR = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as const
const entry = (
  seq: number,
  s: Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status' | 'json'> & Partial<ImpactStep>,
): HostTranscriptEntry => ({
  exchangeId: s.id,
  seq,
  timestampMs: 1_700_000_000_000 + seq,
  actorPersona: ACTOR.handle,
  cleanSession: true,
  step: { actor: ACTOR, ...s },
})
const idxOf = (es: HostTranscriptEntry[]) => ({
  entriesById: new Map(es.map(e => [e.exchangeId, e])),
})

function batchForeignTenant(ids: string[], owner: string): unknown {
  const at = {
    method: 'POST',
    route: '/api/v1/secrets/batch',
    pathAndQuery: '/api/v1/secrets/batch',
  }
  const foreign = {
    ...{ id: 'sec_shared_2', value: 'v2', partner: { tenantId: 'org-victim' } },
    ...{ ids, owner: { tenantId: owner } },
  }
  const ctl = entry(1, {
    ...{ ...at, id: 'ctl', arm: 'control', status: 403, json: { error: 'forbidden' } },
    requestJson: { ids: ['sec_shared_2'] },
  })
  const prb = entry(2, {
    ...{ ...at, id: 'prb', arm: 'probe', status: 200 },
    requestJson: { ids: ['sec_own_1', 'sec_shared_2'] },
    json: { items: [{ id: 'sec_own_1', tenantId: 'org-a', value: 'v1' }, foreign] },
  })
  const raw = {
    ...{ mode: 'batch_partial_authz', ownRecordId: 'sec_own_1', foreignRecordId: 'sec_shared_2' },
    ...{ requestedIds: ['sec_own_1', 'sec_shared_2'], foreignTenantId: 'org-victim' },
    ...{ singleForeignControlDenied: 'ctl', batchRequest: 'prb' },
  }
  return hydrateV8OracleInput('dual_tenant_abac', raw, idxOf([ctl, prb]), 'sig').foreignTenantId
}

test('FP: a batch record its own tenant owns binds no foreign tenant, its owner read or past the ceiling', () => {
  for (const ids of [['k'], LONG]) assert.equal(batchForeignTenant(ids, 'org-a'), undefined)
})

test('TP twin: a batch record read whole that names only the foreign tenant binds it', () => {
  assert.equal(batchForeignTenant(LONG.slice(0, 4000), 'org-victim'), 'org-victim')
})

/** A signed link the member was issued, opened by the member: `[sourceTenant, targetTenant]`. */
function replayedTenants(ids: string[], owner: string): readonly unknown[] {
  const path = '/api/v1/downloads/export-1'
  const at = { method: 'GET', route: path }
  const ctl = entry(1, {
    ...{ ...at, id: 'ctl', arm: 'control', status: 403, json: { error: 'bad_sig' } },
    pathAndQuery: `${path}?sig=bad`,
  })
  const src = entry(2, {
    ...{ id: 'src', arm: 'probe', method: 'POST', status: 200 },
    ...{ route: '/api/v1/exports/share', pathAndQuery: '/api/v1/exports/share' },
    json: { tenantId: 'org-a', signedUrl: `https://api.example.test${path}?sig=valid-sig-1` },
  })
  const dst = entry(3, {
    ...{ ...at, id: 'dst', arm: 'probe', status: 200, pathAndQuery: `${path}?sig=valid-sig-1` },
    json: { partner: { tenantId: 'org-partner' }, rows: ids, owner: { tenantId: owner } },
  })
  const raw = {
    ...{ tamperedSignatureControl: 'ctl', sourceValidIssuance: 'src', replayedAcceptance: 'dst' },
  }
  const out = hydrateV8OracleInput('cryptographic_scope_replay', raw, idxOf([ctl, src, dst]), 'sig')
  return [out.sourceTenant, out.targetTenant]
}

test('FP: an own signed download crosses no tenant, its owner read or past the ceiling', () => {
  for (const ids of [['k'], LONG]) {
    const [source, target] = replayedTenants(ids, 'org-a')
    assert.ok(source)
    assert.equal(target, source)
  }
})

test('TP twin: a signed download read whole that names only a foreign tenant crosses to it', () => {
  assert.deepEqual(replayedTenants(LONG.slice(0, 4000), 'org-partner'), ['org-a', 'org-partner'])
})

/** One share link opens a folder listing, then a partner's file in it: `[sourceTenant, targetTenant]`. */
function sharedFolderTenants(ids: string[], folderOwner: string): readonly unknown[] {
  const [folder, file] = ['/api/v1/folders/fld-7001', '/api/v1/files/doc-9001']
  const open = { method: 'GET', status: 200, arm: 'probe' } as const
  const ctl = entry(1, {
    ...{ id: 'ctl', arm: 'control', method: 'GET', status: 403, json: { error: 'bad_sig' } },
    ...{ route: file, pathAndQuery: `${file}?sig=bad-sig-0` },
  })
  const src = entry(2, {
    ...{ ...open, id: 'src', route: folder, pathAndQuery: `${folder}?sig=valid-sig-1` },
    json: { tenantId: folderOwner, ids },
  })
  const dst = entry(3, {
    ...{ ...open, id: 'dst', route: file, pathAndQuery: `${file}?sig=valid-sig-1` },
    json: { id: 'doc-9001', tenantId: 'org-partner', title: 'Plan' },
  })
  const raw = {
    ...{ tamperedSignatureControl: 'ctl', sourceValidIssuance: 'src', replayedAcceptance: 'dst' },
  }
  const out = hydrateV8OracleInput('cryptographic_scope_replay', raw, idxOf([ctl, src, dst]), 'sig')
  return [out.sourceTenant, out.targetTenant]
}

test('FP: a clipped source listing is unread, never the tenant of the persona that opened it', () => {
  for (const ids of [['k'], LONG])
    assert.deepEqual(sharedFolderTenants(ids, 'org-partner'), ['org-partner', 'org-partner'])
})

test('TP twin: a source listing read whole that names the opener tenant crosses to the partner', () => {
  assert.deepEqual(sharedFolderTenants(LONG.slice(0, 4000), 'org-a'), ['org-a', 'org-partner'])
})

test('an opaque cache-bleed target rests on upstream markers only when every upstream scan was whole', () => {
  const resolved = (upstream: readonly ReadonlySet<string>[] | null) =>
    resolveOpaqueDualCacheBleedTarget({
      bled: { id: 'bled', body: 'quarterly plan text' } as never,
      ...{
        primeTenant: 'org-a',
        bledMarkers: new Set<string>(),
        hostKnownTenants: new Set<string>(),
      },
      actor: { actorId: 'dual', rolesByTenant: { 'org-a': 'admin', 'org-b': 'member' } },
      citedUpstreamMarkers: upstream,
    })
  assert.equal(resolved([new Set(['org-a']), new Set(['org-b'])]), 'org-b')
  assert.equal(resolved(null), undefined)
})
