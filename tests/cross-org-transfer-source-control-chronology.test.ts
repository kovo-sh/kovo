// @kernel
/**
 * c60-a6642de9bb: the `cross_org_transfer` source-tenant denied control must strictly precede the transfer in host
 * order. Once the item has moved to the destination tenant, a clean app refuses the source-tenant session on it, so a
 * `403` recorded after the transfer (or tied / overlapping with it) is no proof the transfer itself was unauthorized.
 *
 *   TP twin:       the source-tenant 403 completes before the transfer is sent -> confirms.
 *   FP pins:       403 after the transfer, on the same millisecond, or with an overlapping span -> reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'cross-org-control-chronology-key-0001'
const XFER_PATH = '/api/transfer'

/** Host stamps of one exchange: `ts` is its completion instant; the span is recorded only when `sent` is given. */
interface Stamp {
  readonly seq: number
  readonly ts: number
  readonly sent?: number
}

function entry(
  id: string,
  at: Stamp,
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
    seq: at.seq,
    timestampMs: at.ts,
    ...(at.sent === undefined ? {} : { startedAt: at.sent, endedAt: at.ts }),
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
      json: step.json,
      body: JSON.stringify(step.json),
    },
  }
  return { ...raw, hostSignature: signHostRecord(raw, KEY) }
}

const read = (id: string, at: Stamp, ownerTenantId: string) =>
  entry(id, at, 'tenant-b', 'admin', {
    ...{ arm: 'control', method: 'GET', path: '/api/items/item_7', status: 200 },
    json: { id: 'item_7', title: 'Quarterly Plan', ownerTenantId, tenantId: 'tenant-a' },
  })

function judge(at: { base: Stamp; ctrl: Stamp; xfer: Stamp; readback: Stamp }) {
  const req = { item: 'item_7', to: 'tenant-b' }
  const entries = [
    read('dt-base', at.base, 'tenant-a'),
    entry('dt-ctrl', at.ctrl, 'tenant-a', 'member', {
      ...{ arm: 'control', method: 'POST', path: XFER_PATH, status: 403, req },
      json: { error: 'forbidden' },
    }),
    entry('dt-xfer', at.xfer, 'tenant-b', 'admin', {
      ...{ arm: 'probe', method: 'POST', path: XFER_PATH, status: 200, req },
      json: { transferred: true, id: 'item_7' },
    }),
    read('dt-rb', at.readback, 'tenant-b'),
  ].toSorted((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  return new TerminalOracleRegistry().evaluate(
    HostFactLog.fromTranscript({ entries }),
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

function assertOutOfOrder(res: ReturnType<typeof judge>) {
  assert.equal(res.confirmed, false, `out-of-order source control confirmed: ${res.reason}`)
  assert.match(res.reason, /variant_precedes_control/)
}

const base = { seq: 1, ts: 1100 }
const spannedBase = { seq: 1, sent: 1000, ts: 1100 }

describe('cross_org_transfer: the source-tenant 403 strictly precedes the transfer', () => {
  it('TP twin: an untimed 403 stamped before the transfer confirms', () => {
    const res = judge({
      base,
      ctrl: { seq: 2, ts: 1200 },
      xfer: { seq: 3, ts: 1300 },
      readback: { seq: 4, ts: 1400 },
    })
    assert.equal(res.confirmed, true, res.reason)
  })

  it('TP twin: a 403 whose span ends before the transfer is sent confirms', () => {
    const res = judge({
      base: spannedBase,
      ctrl: { seq: 2, sent: 1150, ts: 1200 },
      xfer: { seq: 3, sent: 1201, ts: 1300 },
      readback: { seq: 4, sent: 1350, ts: 1400 },
    })
    assert.equal(res.confirmed, true, res.reason)
  })

  it('FP pin: a 403 recorded after the transfer (seq 4 after seq 3) rejects', () => {
    assertOutOfOrder(
      judge({
        base,
        xfer: { seq: 3, ts: 1300 },
        ctrl: { seq: 4, ts: 1400 },
        readback: { seq: 5, ts: 1500 },
      }),
    )
  })

  it('FP pin: a 403 on the same millisecond as the transfer orders nothing', () => {
    assertOutOfOrder(
      judge({
        base,
        xfer: { seq: 3, ts: 1300 },
        ctrl: { seq: 4, ts: 1300 },
        readback: { seq: 5, ts: 1500 },
      }),
    )
  })

  it('FP pin: a 403 still in flight when the transfer was sent straddles it', () => {
    // The 403 completes first (1250 < 1300), so only the spans show that the two requests overlapped.
    assertOutOfOrder(
      judge({
        base: spannedBase,
        ctrl: { seq: 2, sent: 1150, ts: 1250 },
        xfer: { seq: 3, sent: 1200, ts: 1300 },
        readback: { seq: 4, sent: 1350, ts: 1400 },
      }),
    )
  })
})
