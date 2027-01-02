/**
 * `auth_bypass` control ↔ operation binding on a single-endpoint RPC route (`POST /graphql`): the denied anonymous
 * control must exercise the same operation as the bypassing probe. A 401 on privileged operation A followed by a 200
 * on a different (public-by-design) operation B with a bypass-looking header proves operation choice, not an
 * authentication bypass. Same-operation twins (only the bypass header differs) must keep confirming.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { type ProofReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4411'
const ROUTE = '/graphql'
const OP_PRIVILEGED = 'query AdminUsers { adminUsers { id email role } }'
const OP_PUBLIC = 'query PublicCatalog { catalog { sku title priceCents } }'
const DENIED = JSON.stringify({ errors: [{ message: 'Unauthorized' }] })
const PUBLIC_DATA = JSON.stringify({
  data: { catalog: [{ sku: 'sku-001', title: 'Widget', priceCents: 1299 }] },
})
const PRIVATE_DATA = JSON.stringify({
  data: { adminUsers: [{ id: 'u-1', email: 'ops@tenant-a.example', role: 'owner' }] },
})

type BodyMode = 'json' | 'raw_graphql'

interface Ex {
  id: string
  arm: 'control' | 'probe'
  status: number
  operation: string
  requestHeaders?: Record<string, string>
  body: string
}

function verdict(mode: BodyMode, exchanges: readonly Ex[]): { confirmed: boolean; reason: string } {
  const entries: ReceiptTranscriptEntry[] = exchanges.map((ex, idx) => {
    const contentType = mode === 'json' ? 'application/json' : 'application/graphql'
    const request =
      mode === 'json'
        ? { requestJson: { query: ex.operation, variables: {} } }
        : { requestBody: ex.operation }
    return {
      exchangeId: ex.id,
      seq: idx + 1,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + idx * 100,
      step: {
        id: ex.id,
        arm: ex.arm,
        method: 'POST',
        route: ROUTE,
        pathAndQuery: ROUTE,
        status: ex.status,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
        json: JSON.parse(ex.body),
        body: ex.body,
        ...request,
        requestHeaders: { 'content-type': contentType, ...ex.requestHeaders },
        responseHeaders: { 'content-type': 'application/json' },
      },
    }
  })
  const receipt: ProofReceipt = {
    vulnClass: 'auth_bypass',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: ROUTE },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta:
      'Forged proxy identity header bypassed the anonymous 401 on the GraphQL endpoint.',
  }
  const res = verifyWithOwnerEvidence(receipt, { entries })
  return { confirmed: res.confirmed, reason: res.reason }
}

const deniedControl: Ex = {
  id: 'ctl',
  arm: 'control',
  status: 401,
  operation: OP_PRIVILEGED,
  body: DENIED,
}
const bypassHeader = { 'x-forwarded-user': 'synthetic-admin' }

for (const mode of ['json', 'raw_graphql'] as const) {
  test(`${mode}: 401 on privileged op + 200 on a different public op with bypass header => REJECTED`, () => {
    const v = verdict(mode, [
      deniedControl,
      {
        id: 'prb',
        arm: 'probe',
        status: 200,
        operation: OP_PUBLIC,
        requestHeaders: bypassHeader,
        body: PUBLIC_DATA,
      },
    ])
    assert.equal(
      v.confirmed,
      false,
      `control op differs from probe op; operation choice is not an auth bypass: ${v.reason}`,
    )
  })

  test(`${mode} clean positive: same op denied anon, served with bypass header => CONFIRMED`, () => {
    const v = verdict(mode, [
      deniedControl,
      {
        id: 'prb',
        arm: 'probe',
        status: 200,
        operation: OP_PRIVILEGED,
        requestHeaders: bypassHeader,
        body: PRIVATE_DATA,
      },
    ])
    assert.equal(v.confirmed, true, v.reason)
  })
}
