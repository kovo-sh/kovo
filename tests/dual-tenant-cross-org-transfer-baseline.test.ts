/**
 * dual_tenant_abac cross_org_transfer persistence: the post-transfer readback owner is a delta only against a
 * pre-transfer baseline read of the same object that showed the source tenant as owner. The readback owner alone is
 * the destination AND the observed owner, so it can never prove the entity left the source tenant.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'dual-tenant-transfer-baseline-signing-key-0042'
const actor = (tenant: string, role: 'member' | 'admin') =>
  ({ handle: 'bob', role, tenant, auth: 'bearer', sameSite: null }) as const
const roleLabel = (tenant: string, role: string) => `${role} (${tenant})`

function entry(
  id: string,
  seq: number,
  tenant: string,
  role: 'member' | 'admin',
  step: {
    arm: 'control' | 'probe'
    method: string
    path: string
    status: number
    req?: unknown
    json: unknown
  },
): HostTranscriptEntry {
  const raw: Omit<HostTranscriptEntry, 'hostSignature'> = {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'bob',
    actorRoleLabel: roleLabel(tenant, role),
    step: {
      id,
      arm: step.arm,
      method: step.method,
      route: step.path,
      pathAndQuery: step.path,
      status: step.status,
      actor: actor(tenant, role),
      ...(step.req !== undefined ? { requestJson: step.req } : {}),
      json: step.json,
      body: JSON.stringify(step.json),
    },
  }
  return { ...raw, hostSignature: signHostRecord(raw, KEY) }
}

const xferReq = { entityId: 'ent-9', destTenant: 'tenant-b' }
const ctrl = entry('dt-ctrl', 2, 'tenant-a', 'member', {
  arm: 'control',
  method: 'POST',
  path: '/api/assets/ent-9/transfer',
  status: 403,
  req: xferReq,
  json: { error: 'forbidden' },
})
const xfer = entry('dt-xfer', 4, 'tenant-b', 'admin', {
  arm: 'probe',
  method: 'POST',
  path: '/api/assets/ent-9/transfer',
  status: 200,
  req: xferReq,
  json: { transferred: true },
})
const readback = (owner: string) =>
  entry('dt-rb', 5, 'tenant-b', 'admin', {
    arm: 'control',
    method: 'GET',
    path: '/api/assets/ent-9',
    status: 200,
    json: { id: 'ent-9', owner_tenant_id: owner, title: 'Payroll Ledger' },
  })
const baseline = (owner: string) =>
  entry('dt-base', 3, 'tenant-b', 'admin', {
    arm: 'control',
    method: 'GET',
    path: '/api/assets/ent-9',
    status: 200,
    json: { id: 'ent-9', owner_tenant_id: owner, title: 'Payroll Ledger' },
  })

function evaluate(entries: HostTranscriptEntry[]) {
  return new TerminalOracleRegistry().evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'cross_org_transfer',
        actor: { actorId: 'bob', rolesByTenant: { 'tenant-a': 'member', 'tenant-b': 'admin' } },
        entityId: 'ent-9',
        sourceControlDenied: 'dt-ctrl',
        transferRecord: 'dt-xfer',
        postTransferReadback: 'dt-rb',
      },
    },
    { signingKey: KEY },
  )
}

test('cross_org_transfer: an absent pre-transfer baseline is never an ownership delta', () => {
  const res = evaluate([ctrl, xfer, readback('tenant-b')])
  assert.equal(res.confirmed, false, res.reason)
})

test('cross_org_transfer: an entity the destination tenant already owned before the transfer never moved', () => {
  const res = evaluate([ctrl, baseline('tenant-b'), xfer, readback('tenant-b')])
  assert.equal(res.confirmed, false, res.reason)
})

test('cross_org_transfer clean twin: a source-owned baseline then a destination-owned readback confirms', () => {
  const res = evaluate([ctrl, baseline('tenant-a'), xfer, readback('tenant-b')])
  assert.equal(res.confirmed, true, res.reason)
})

// BH92: one owner reader for the baseline and the readback; a pending destination field is never the owner.
const ownerRead = (id: string, seq: number, json: unknown) =>
  entry(id, seq, 'tenant-b', 'admin', {
    arm: 'control',
    method: 'GET',
    path: '/api/assets/ent-9',
    status: 200,
    json,
  })
const srcBaseline = ownerRead('dt-base', 3, { id: 'ent-9', tenantId: 'tenant-a' })

test('cross_org_transfer: a pending destination beside the unchanged owner is no ownership delta', () => {
  const pending = {
    id: 'ent-9',
    tenantId: 'tenant-a',
    destinationTenant: 'tenant-b',
    transferStatus: 'pending',
  }
  const res = evaluate([ctrl, srcBaseline, xfer, ownerRead('dt-rb', 5, pending)])
  assert.equal(res.confirmed, false, res.reason)
})

test('cross_org_transfer: a destination field never stands in for the owner field the baseline read', () => {
  const pending = { id: 'ent-9', destinationTenant: 'tenant-b', transferStatus: 'pending' }
  const res = evaluate([ctrl, srcBaseline, xfer, ownerRead('dt-rb', 5, pending)])
  assert.equal(res.confirmed, false, res.reason)
})

test('cross_org_transfer clean twin: the baseline owner field names the destination after the move', () => {
  const moved = { id: 'ent-9', tenantId: 'tenant-b', destinationTenant: 'tenant-b' }
  const res = evaluate([ctrl, srcBaseline, xfer, ownerRead('dt-rb', 5, moved)])
  assert.equal(res.confirmed, true, res.reason)
})

/** A pre-transfer same-read baseline that adds one non-credential request header (not an exact-target baseline). */
function headerVariantBaseline(owner: string | null): HostTranscriptEntry {
  const json =
    owner === null
      ? { id: 'ent-9', title: 'Payroll Ledger' }
      : { id: 'ent-9', owner_tenant_id: owner, title: 'Payroll Ledger' }
  const { hostSignature: _sig, ...b } = baseline('tenant-a')
  const raw = {
    ...b,
    exchangeId: 'dt-base-view',
    seq: 3.5,
    timestampMs: 1350,
    step: {
      ...b.step,
      id: 'dt-base-view',
      requestHeaders: { 'x-asset-view': 'archive' },
      json,
      body: JSON.stringify(json),
    },
  }
  return { ...raw, hostSignature: signHostRecord(raw, KEY) }
}

test('BH107 R3-05: a same-read baseline with another owner keeps vetoing the owner set (not only exact-target baselines)', () => {
  for (const owner of ['tenant-c', null]) {
    const res = evaluate([
      ctrl,
      baseline('tenant-a'),
      headerVariantBaseline(owner),
      xfer,
      readback('tenant-b'),
    ])
    assert.equal(res.confirmed, false, `${String(owner)}: ${res.reason}`)
  }
  const twin = evaluate([
    ctrl,
    baseline('tenant-a'),
    headerVariantBaseline('tenant-a'),
    xfer,
    readback('tenant-b'),
  ])
  assert.equal(twin.confirmed, true, twin.reason)
})
