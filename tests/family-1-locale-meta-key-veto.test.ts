/**
 * @kernel
 * Monotone fail-closed veto (P0 kernel-r305-dj-bl4-s2-kernel-cfabe0d453af-p0-ca74a15a05): family-1 metadata-key tokens
 * feed the masked-read veto (`isMaskedReadPayload`) and the job / handle stub veto (`isJobOrHandleStub`). Pruning a
 * locale spelling (`horodatage`, the `_en` / `_am` suffix arm, `statut`) turned a timestamp or HTTP code under that key
 * into clear data and flipped both vetoes into confirmations. Each pin pairs the locale key with its English twin and a
 * near-miss that must stay clear, so the vetoes are tight.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { isMetaKey, isMetaNum } from '../src/server/kernel/oracles/family-1.ts'
import { isJobOrHandleStub, isMaskedReadPayload } from '../src/server/kernel/oracles/family-2.ts'
import { evaluateDualTenantAbac, type HostSignedRecord } from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/api/resource',
  surface: 'http',
  ...o,
})
const batchClaim = (foreign: Record<string, unknown>) =>
  evaluateDualTenantAbac({
    mode: 'batch_partial_authz',
    actor: { actorId: 'member_alpha', rolesByTenant: { org_alpha: 'member' } },
    ownTenantId: 'org_alpha',
    foreignTenantId: 'org_beta',
    ownRecordId: 'sec_own_1',
    foreignRecordId: 'sec_foreign_2',
    requestedIds: ['sec_own_1', 'sec_foreign_2'],
    singleForeignControlDenied: rec({
      id: 'sc-1',
      method: 'POST',
      status: 403,
      requestBody: JSON.stringify({ ids: ['sec_foreign_2'] }),
    }),
    batchRequest: rec({
      id: 'b-1',
      method: 'POST',
      requestBody: JSON.stringify({ ids: ['sec_own_1', 'sec_foreign_2'] }),
      timestampMs: T0 + 100,
      actorId: 'member_alpha',
      json: {
        items: [
          { id: 'sec_own_1', val: 'own clear' },
          { id: 'sec_foreign_2', ...foreign },
        ],
      },
    }),
    returnedForeignIds: ['sec_foreign_2'],
  })
const MASKED = { id: 'rec_foreign_f', tenantId: 'org-b', title: '••••••', amount: '****' }

test('@kernel locale timestamp and HTTP-code keys stay metadata', () => {
  for (const k of ['horodatage', 'creado_en', 'erstellt_am', 'created_at'])
    assert.ok(isMetaKey(k), k)
  assert.ok(isMetaNum('horodatage', 42), 'horodatage is a numeric metadata key')
  assert.ok(isMetaNum('creado_en', 42), '_en suffix is a numeric metadata key')
  assert.ok(isMetaNum('statut', 401), 'statut carries an HTTP status code')
  assert.equal(isMetaKey('contenido'), false, 'a non-metadata data key stays data')
})

test('@kernel masked foreign record keeps the masked-read veto beside a locale string timestamp', () => {
  for (const k of ['creado_en', 'erstellt_am', 'horodatage', 'created_at']) {
    const rec = { ...MASKED, [k]: '2026-01-01T00:00:00Z' }
    assert.equal(isMaskedReadPayload(rec), true, k)
    assert.equal(isMaskedReadPayload({ items: [rec] }), true, `${k} (batch)`)
  }
  assert.equal(
    isMaskedReadPayload({ ...MASKED, contenido: 'informe-trimestral' }),
    false,
    'a clear data value is not a masked read',
  )
})

test('@kernel batch_partial_authz rejects a masked foreign record whose only clear value is a locale timestamp', () => {
  for (const k of ['creado_en', 'erstellt_am', 'horodatage', 'created_at']) {
    const r = batchClaim({ val: '••••••', [k]: '2026-01-01T00:00:00Z' })
    assert.equal(r.satisfied, false, k)
    assert.equal(r.reason, 'masked_read_without_protected_data', k)
  }
  const clear = batchClaim({ val: 'secret-value', creado_en: '2026-01-01T00:00:00Z' })
  assert.equal(clear.satisfied, true, 'near-miss twin with clear foreign data confirms')
})

test('@kernel create ack with locale string timestamps and a statut code stays a stub', () => {
  const ack = {
    id: 'tr_9',
    creado_en: '2026-01-01T00:00:00Z',
    actualizado_en: '2026-01-01T00:00:01Z',
  }
  assert.equal(isJobOrHandleStub(ack, undefined, 201, 'POST'), true, JSON.stringify(ack))
  const enTwin = {
    id: 'tr_9',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:01Z',
  }
  assert.equal(isJobOrHandleStub(enTwin, undefined, 201, 'POST'), true, 'English twin')
  const log = { livraisons: [{ id: 'liv_1', statut: 401, ts: 1_700_000_000 }] }
  assert.equal(isJobOrHandleStub(log, undefined, 200, 'GET'), true, JSON.stringify(log))
  const data = {
    id: 'tr_9',
    creado_en: '2026-01-01T00:00:00Z',
    contenido: 'informe trimestral de ventas',
  }
  assert.equal(
    isJobOrHandleStub(data, undefined, 201, 'POST'),
    false,
    'a clear data field is not a stub',
  )
})
