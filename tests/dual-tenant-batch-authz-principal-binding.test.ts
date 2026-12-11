// @kernel @fixes BH46-V8-FAMILY-CONTROL-BINDING
/**
 * batch_partial_authz judges the principal that issued the batch. A batch sent by another actor who is legitimately
 * entitled to the foreign record (a member of both tenants) never confirms against the denied single-record control of the judged actor; the
 * same batch issued by the judged actor still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'bh46-batch-principal-signing-key-0123456789abcdef'
const actor = (handle: string, tenant: string) => ({
  handle,
  role: 'member' as const,
  tenant,
  auth: 'bearer' as const,
  sameSite: null,
})
const ACTOR_X = actor('actor_x', 'org-a')
// Y holds memberships in both tenants, so Y is entitled to the foreign record F.
const ACTOR_Y = actor('actor_y', 'org-a')
const LABELS: Record<string, string> = {
  actor_x: 'member (org-a)',
  actor_y: 'member (org-a), member (org-b)',
}

function entry(
  id: string,
  arm: ImpactStep['arm'],
  who: ImpactStep['actor'],
  method: string,
  status: number,
  pathAndQuery: string,
  ts: number,
  extra: { json?: unknown; requestJson?: unknown } = {},
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    actor: who,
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
    actorPersona: who.handle,
    cleanSession: true,
    actorRoleLabel: LABELS[who.handle!]!,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const ctrl = entry('bpa-ctrl', 'control', ACTOR_X, 'POST', 403, '/api/v1/records/batch', 1_000, {
  requestJson: { ids: ['rec_foreign_f'] },
  json: { error: 'forbidden' },
})
const batchBy = (who: ImpactStep['actor'], own: string, ownTenant: string) =>
  entry('bpa-batch', 'probe', who, 'POST', 200, '/api/v1/records/batch', 2_000, {
    requestJson: { ids: [own, 'rec_foreign_f'] },
    json: {
      items: [
        { id: own, tenantId: ownTenant, title: 'own record', amount: 10 },
        { id: 'rec_foreign_f', tenantId: 'org-b', title: 'foreign record', amount: 99 },
      ],
    },
  })
const evaluate = (entries: HostTranscriptEntry[], ownRecordId: string) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId,
        foreignRecordId: 'rec_foreign_f',
        requestedIds: [ownRecordId, 'rec_foreign_f'],
        singleForeignControlDenied: 'bpa-ctrl',
        batchRequest: 'bpa-batch',
      },
    },
    { signingKey: SIGNING_KEY },
  )

test('batch issued by another actor entitled to the foreign tenant never confirms', () => {
  const res = evaluate([ctrl, batchBy(ACTOR_Y, 'rec_own_y', 'org-a')], 'rec_own_y')
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /actor_record_mismatch/)
})

test('batch issued by the judged actor still confirms', () => {
  const res = evaluate([ctrl, batchBy(ACTOR_X, 'rec_own_x', 'org-a')], 'rec_own_x')
  assert.equal(res.confirmed, true, res.reason)
})

test('batch with no recorded actor never confirms for the judged principal', () => {
  const anon = { ...batchBy(ACTOR_X, 'rec_own_x', 'org-a') }
  const unsigned = {
    ...anon,
    actorPersona: null,
    step: { ...anon.step, actor: { ...anon.step.actor, handle: null } },
  }
  const { hostSignature: _sig, ...rest } = unsigned
  const res = evaluate(
    [ctrl, { ...rest, hostSignature: signHostRecord(rest, SIGNING_KEY) }],
    'rec_own_x',
  )
  assert.equal(res.confirmed, false, res.reason)
})

// R3-05 review round 2: a batch sent under a capability handle is issued by the host-recorded actor who minted it.
const mint = (who: ImpactStep['actor']): HostTranscriptEntry => {
  const e = entry('bpa-mint', 'control', who, 'POST', 201, '/api/v1/tokens', 500, {
    json: { token: 'issued' },
  })
  const { hostSignature: _sig, ...rest } = { ...e, emittedCapabilities: ['cap:tok_batch'] }
  return { ...rest, hostSignature: signHostRecord(rest, SIGNING_KEY) }
}
const capBatch = (): HostTranscriptEntry => {
  const b = batchBy(ACTOR_X, 'rec_own_x', 'org-a')
  const { hostSignature: _sig, ...rest } = {
    ...b,
    actorPersona: 'cap:tok_batch',
    step: { ...b.step, actor: { ...b.step.actor, handle: 'cap:tok_batch' } },
  }
  return { ...rest, hostSignature: signHostRecord(rest, SIGNING_KEY) }
}

test('batch sent under a capability handle minted by the judged actor still confirms', () => {
  const res = evaluate([mint(ACTOR_X), ctrl, capBatch()], 'rec_own_x')
  assert.equal(res.confirmed, true, res.reason)
})

test('batch sent under a capability handle minted by another entitled actor never confirms', () => {
  const res = evaluate([mint(ACTOR_Y), ctrl, capBatch()], 'rec_own_x')
  assert.equal(res.confirmed, false, res.reason)
})
