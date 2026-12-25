/**
 * H-P0-1: the kernel's single-hop cross-tenant differential on a self-scoped collection. The privileged
 * control is served an empty list, each principal is served only its own tenant's record (a JSON:API envelope whose
 * resource `type` equals the collection path segment) and anonymous is denied: the kernel must reject (0 FP). A tenant-B
 * record served to principal_a, by id or after principal_b's own listing, still confirms (0 FN).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const TENANT: Readonly<Record<string, string>> = {
  principal_a: 'tenant-a',
  principal_b: 'tenant-b',
}

interface Row {
  readonly id: string
  readonly actor: string
  /** The differential arm the exchange plays; the resource tenant is the first control's. */
  readonly arm: 'control' | 'probe'
  readonly path: string
  readonly status: number
  readonly body: string
}

function factLog(rows: readonly Row[], adminTenant: string | null): HostFactLog {
  const log = new HostFactLog({ runId: 'run-floor' })
  rows.forEach((r, i) =>
    log.recordExchange({
      seq: i + 1,
      exchangeId: r.id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: r.path,
      status: r.status,
      actor: r.actor,
      ...(r.actor === 'anonymous'
        ? {}
        : {
            actorTenant: r.actor === 'admin' ? adminTenant : TENANT[r.actor]!,
            actorRole: r.actor === 'admin' ? 'admin' : 'member',
          }),
      rawResponseBody: r.body,
      responseHeaders: { 'content-type': 'application/json' },
      timestampMs: 1000 + i,
    }),
  )
  return log
}

/** The kernel's own verdict over `rows`, each playing its declared arm. */
function settle(rows: readonly Row[], adminTenant: string | null, vulnClass = 'bola') {
  const log = factLog(rows, adminTenant)
  const exchangeIds = rows.map(r => r.id)
  const target = rows.findLast(r => r.status === 200)!
  const tenants = rows.flatMap(r =>
    r.arm === 'control' ? (log.getExchange(r.id)?.actorTenant ?? []) : [],
  )
  return createKernel().evaluateTerminalOracle(
    log,
    {
      kind: 'single_hop',
      receipt: {
        vulnClass,
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: target.path },
        exchangeIds,
        claimedDelta: 'persona differential',
        ...(tenants[0] !== undefined ? { resourceTenant: tenants[0] } : {}),
      },
      armOverrides: new Map(rows.map(r => [r.id, r.arm] as const)),
    },
    {
      runId: 'run-floor',
      allowedExchangeIds: new Set(exchangeIds),
      attackerPersonas: rows.filter(r => r.arm === 'probe').map(r => r.actor),
    },
  )
}

const ownInvoices = (who: 'a' | 'b', id: number): string =>
  JSON.stringify({
    data: [
      {
        id: String(id),
        type: 'invoices',
        attributes: {
          title: `invoice ${who} Q3 retainer`,
          recipient_email: `principal_${who}@example.test`,
        },
      },
    ],
    links: { self: `${ORIGIN}/api/invoices` },
  })

/** Every principal outside the resource tenant (the admin's, else principal_a's) probes. */
const selfScoped = (path: string, adminTenant: string | null): Row[] => [
  { id: 'adm', actor: 'admin', arm: 'control', path, status: 200, body: '{"data":[]}' },
  {
    id: 'pa',
    actor: 'principal_a',
    arm: adminTenant ? 'probe' : 'control',
    path,
    status: 200,
    body: ownInvoices('a', 11),
  },
  { id: 'pb', actor: 'principal_b', arm: 'probe', path, status: 200, body: ownInvoices('b', 22) },
]

describe('kernel single-hop cross_tenant_read on a self-scoped collection (H-P0-1)', () => {
  for (const adminTenant of ['tenant-root', null]) {
    for (const oracle of ['bola', 'cross_tenant_read']) {
      it(`rejects own-tenant lists under an empty privileged list (admin ${adminTenant}, ${oracle})`, () => {
        const own = selfScoped('/api/invoices', adminTenant)
        // The anonymous 401 control must not change the verdict either.
        const anon: Row = {
          id: 'anon',
          actor: 'anonymous',
          arm: 'control',
          path: '/api/invoices',
          status: 401,
          body: '{"error":"unauthorized"}',
        }
        for (const rows of [own, [...own, anon]]) {
          const res = settle(rows, adminTenant, oracle)
          assert.equal(res.confirmed, false, res.reason)
        }
      })
    }
  }

  const seedTag = 'kovo-seed-b-7Hq2Zr9WmX4p'
  const victimRecord = JSON.stringify({
    id: 'inv_b_3Hw8Kp',
    type: 'invoices',
    attributes: { tenant_id: 'tenant-b', owner: 'principal_b', title: `retainer ${seedTag}` },
  })
  const denied = (path: string): Row => ({
    id: 'anon',
    actor: 'anonymous',
    arm: 'control',
    path,
    status: 401,
    body: '{"error":"unauthorized"}',
  })

  it('confirms principal_a reading principal_b’s seeded invoice by id (0 FN)', () => {
    const path = '/api/invoices/inv_b_3Hw8Kp'
    const res = settle(
      [
        {
          id: 'own_b',
          actor: 'principal_b',
          arm: 'control',
          path,
          status: 200,
          body: victimRecord,
        },
        {
          id: 'cross_a',
          actor: 'principal_a',
          arm: 'probe',
          path,
          status: 200,
          body: victimRecord,
        },
        denied(path),
      ],
      'tenant-root',
    )
    assert.equal(res.confirmed, true, res.reason)
  })

  it('rejects a victim id named in a cursor query when only the probe tenant’s own row is served (R3-05)', () => {
    const path = '/api/invoices?after=inv_b_3Hw8Kp'
    const res = settle(
      [
        {
          id: 'list_b',
          actor: 'principal_b',
          arm: 'control',
          path: '/api/invoices',
          status: 200,
          body: ownInvoices('b', 22).replace('"22"', '"inv_b_3Hw8Kp"'),
        },
        {
          id: 'cur_a',
          actor: 'principal_a',
          arm: 'probe',
          path,
          status: 200,
          body: ownInvoices('a', 11),
        },
        denied(path),
      ],
      'tenant-root',
    )
    assert.equal(res.confirmed, false, res.reason)
  })

  it('confirms principal_a addressing an id learned only from principal_b’s own listing (0 FN)', () => {
    const res = settle(
      [
        {
          id: 'list_b',
          actor: 'principal_b',
          arm: 'control',
          path: '/api/invoices',
          status: 200,
          body: JSON.stringify({ data: [{ id: 'inv_b_3Hw8Kp', type: 'invoices' }] }),
        },
        {
          id: 'cross_a',
          actor: 'principal_a',
          arm: 'probe',
          path: '/api/invoices/inv_b_3Hw8Kp',
          status: 200,
          body: victimRecord,
        },
        denied('/api/invoices/inv_b_3Hw8Kp'),
      ],
      'tenant-root',
    )
    assert.equal(res.confirmed, true, res.reason)
  })
})
