// @kernel
/**
 * Proof (P1 candidate 5, `control-object-unbound`): the `cross_org_transfer` source-tenant denied control must be
 * bound to the transferred entity. A source-tenant `403` on another object (`item_9`, someone else's item) is no
 * denial of the actor's own `item_7` transfer, which a clean app lets a source member perform. Both arms hit the same
 * route template with the same body keys; only the body entity value differs.
 *
 *   clean twin: the control refuses the same entity (`item_7`) -> confirms.
 *   FP pin:     the control refuses a sibling entity (`item_9`) -> must reject (0.0% FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'proof-cross-org-control-entity-binding-key-0005'
const XFER_PATH = '/api/transfer'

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
    json?: unknown
  },
): HostTranscriptEntry {
  const raw: Omit<HostTranscriptEntry, 'hostSignature'> = {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'bob',
    actorRoleLabel: `${role} (${tenant})`,
    step: {
      id,
      arm: step.arm,
      method: step.method,
      route: step.path,
      pathAndQuery: step.path,
      status: step.status,
      actor: { handle: 'bob', role, tenant, auth: 'bearer', sameSite: null },
      ...(step.req !== undefined ? { requestJson: step.req } : {}),
      ...(step.json !== undefined
        ? { json: step.json, body: JSON.stringify(step.json) }
        : { body: '' }),
    },
  }
  return { ...raw, hostSignature: signHostRecord(raw, KEY) }
}
const read = (id: string, seq: number, ownerTenantId: string) =>
  entry(id, seq, 'tenant-b', 'admin', {
    ...{ arm: 'control', method: 'GET', path: '/api/items/item_7', status: 200 },
    json: { id: 'item_7', title: 'Quarterly Plan', ownerTenantId, tenantId: 'tenant-a' },
  })
function judge(controlEntity: string) {
  const ctrl = entry('dt-ctrl', 2, 'tenant-a', 'member', {
    ...{ arm: 'control', method: 'POST', path: XFER_PATH, status: 403 },
    req: { item: controlEntity, to: 'tenant-b' },
    json: { error: 'forbidden' },
  })
  return new TerminalOracleRegistry().evaluate(
    HostFactLog.fromTranscript({
      entries: [
        ctrl,
        read('dt-base', 3, 'tenant-a'),
        entry('dt-xfer', 4, 'tenant-b', 'admin', {
          ...{ arm: 'probe', method: 'POST', path: XFER_PATH, status: 200 },
          req: { item: 'item_7', to: 'tenant-b' },
          json: { transferred: true, id: 'item_7' },
        }),
        read('dt-rb', 5, 'tenant-b'),
      ],
    }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'cross_org_transfer',
        actor: { actorId: 'bob', rolesByTenant: { 'tenant-a': 'member', 'tenant-b': 'admin' } },
        entityId: 'item_7',
        sourceControlDenied: 'dt-ctrl',
        transferRecord: 'dt-xfer',
        postTransferReadback: 'dt-rb',
      },
    },
    { signingKey: KEY },
  )
}

describe('cross_org_transfer: the source-tenant denied control is bound to the transferred entity', () => {
  it('clean twin: a source-tenant 403 on the same entity confirms', () => {
    const res = judge('item_7')
    assert.equal(res.confirmed, true, res.reason)
  })

  it('FP pin: a source-tenant 403 on a sibling entity never stands in for the transferred entity', () => {
    const res = judge('item_9')
    assert.equal(res.confirmed, false, `sibling-entity control confirmed: ${res.reason}`)
  })
})
