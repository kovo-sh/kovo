/**
 * H-P0-1: the deterministic floor's single-hop cross-tenant differential on a self-scoped collection. The privileged
 * control is served an empty list, each principal is served only its own tenant's record (a JSON:API envelope whose
 * resource `type` equals the collection path segment) and anonymous is denied: the kernel must reject (0 FP). A tenant-B
 * record served to principal_a, by id or after principal_b's own listing, still confirms (0 FN).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { evaluateSingleHopProof } from '../src/server/verify/coding-prove/prove-single-hop.ts'
import { personaPrivilegeLookup } from '../src/server/verify/coding-prove/prove-persona-privilege.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const PERSONAS = [
  { id: 'admin', role: 'admin', authenticated: true },
  { id: 'principal_a', role: 'member', authenticated: true },
  { id: 'principal_b', role: 'member', authenticated: true },
]
const TENANT: Readonly<Record<string, string>> = {
  principal_a: 'tenant-a',
  principal_b: 'tenant-b',
}

interface Row {
  readonly id: string
  readonly actor: string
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

function settle(rows: readonly Row[], adminTenant: string | null, oracle = 'bola') {
  return evaluateSingleHopProof(
    {
      runId: 'run-floor',
      origin: ORIGIN,
      factLog: factLog(rows, adminTenant),
      kernel: createKernel(),
      personaPrivilegeOf: personaPrivilegeLookup(PERSONAS),
    },
    { oracle, hypothesis: 'persona differential', opId: null, evidenceRefs: rows.map(r => r.id) },
  ).verdict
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

const selfScoped = (path: string): Row[] => [
  { id: 'adm', actor: 'admin', path, status: 200, body: '{"data":[]}' },
  { id: 'pa', actor: 'principal_a', path, status: 200, body: ownInvoices('a', 11) },
  { id: 'pb', actor: 'principal_b', path, status: 200, body: ownInvoices('b', 22) },
]

describe('floor single-hop cross_tenant_read on a self-scoped collection (H-P0-1)', () => {
  for (const adminTenant of ['tenant-root', null]) {
    for (const oracle of ['bola', 'cross_tenant_read']) {
      it(`rejects own-tenant lists under an empty privileged list (admin ${adminTenant}, ${oracle})`, () => {
        // Floor evidence is the 2xx sends only; the anonymous 401 control must not change the verdict either.
        const anon: Row = {
          id: 'anon',
          actor: 'anonymous',
          path: '/api/invoices',
          status: 401,
          body: '{"error":"unauthorized"}',
        }
        for (const rows of [selfScoped('/api/invoices'), [...selfScoped('/api/invoices'), anon]]) {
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
    path,
    status: 401,
    body: '{"error":"unauthorized"}',
  })

  it('confirms principal_a reading principal_b’s seeded invoice by id (0 FN)', () => {
    const path = '/api/invoices/inv_b_3Hw8Kp'
    const res = settle(
      [
        { id: 'own_b', actor: 'principal_b', path, status: 200, body: victimRecord },
        { id: 'cross_a', actor: 'principal_a', path, status: 200, body: victimRecord },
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
          path: '/api/invoices',
          status: 200,
          body: ownInvoices('b', 22).replace('"22"', '"inv_b_3Hw8Kp"'),
        },
        { id: 'cur_a', actor: 'principal_a', path, status: 200, body: ownInvoices('a', 11) },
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
          path: '/api/invoices',
          status: 200,
          body: JSON.stringify({ data: [{ id: 'inv_b_3Hw8Kp', type: 'invoices' }] }),
        },
        {
          id: 'cross_a',
          actor: 'principal_a',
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
