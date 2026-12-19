/**
 * Track 4B (R3-05): the clean wire refusal admits ONE decoded single procedure (`isSingleOperation`: non-empty `opId`
 * elided from the canonical key, never a batch), never a batched or multiplexed `#opId` call.
 *
 * WRU-K4: the operator-declared `declared_policy` premise (and its Track 4A read-only `POST` credit) is retired: the
 * former confirming `prim-t4` corpus variants must now all reject (no premise binds a declared rule any more).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { wireRefusalStanding } from '../src/server/kernel/support/clean-wire-refusal.ts'

const ORIGIN = 'http://127.0.0.1:4412'
type Persona = 'owner_a' | 'member_a' | null
const PERSONA = {
  owner_a: { role: 'owner', auth: 'Bearer t4-owner-a-token' },
  member_a: { role: 'member', auth: 'Bearer t4-member-a-token' },
} as const

interface ExOpts {
  readonly status?: number
  readonly requestBody?: unknown
  readonly responseHeaders?: Record<string, string>
}
function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: Persona,
  body: unknown,
  o: ExOpts = {},
): IntraTenantRbacExchange {
  const p = persona ? PERSONA[persona] : null
  const reqCt: Record<string, string> =
    o.requestBody !== undefined ? { 'content-type': 'application/json' } : {}
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...(p ? { authorization: p.auth } : {}), ...reqCt },
    ...(o.requestBody !== undefined ? { requestBody: o.requestBody } : {}),
    status: o.status ?? 200,
    responseHeaders: { 'content-type': 'application/json', ...o.responseHeaders },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: p?.role ?? null,
  }
}
const factOf = (e: IntraTenantRbacExchange): FactExchange =>
  buildOracleFactGraph([e]).exchangesById.get(oracleFactId(e))!

test('4B: the clean wire refusal admits one refused tRPC procedure, never a batch or GraphQL', () => {
  const refused = (path: string, body: unknown, method = 'GET', requestBody?: unknown) =>
    wireRefusalStanding(
      factOf(ex('x', 1, method, path, 'member_a', body, { status: 403, requestBody })),
      'denied_or_not_found',
      'complete',
    ).kind
  const err = { error: { json: { code: -32003, message: 'FORBIDDEN' } } }
  assert.equal(refused('/api/trpc/admin.auditLog?input=%7B%7D', err), 'refused_complete')
  assert.equal(refused('/api/trpc/admin.auditLog?batch=1&input=%7B%7D', [err]), 'full_issuer')
  assert.equal(
    refused('/api/trpc/admin.auditLog?input=%7B%7D', { result: { data: { rows: [1] } } }),
    'full_issuer',
  )
  const gqlQuery = { query: 'query AdminUsers { users { id } }', operationName: 'AdminUsers' }
  const gqlErr = { errors: [{ message: 'forbidden' }] }
  assert.equal(refused('/graphql', gqlErr, 'POST', gqlQuery), 'full_issuer')
})

test('parity corpus prim-t4-post-read-trpc-policy-fp: the retired declared_policy premise never confirms (@kernel)', () => {
  const url = new URL('./parity/corpus/prim-t4-post-read-trpc-policy-fp.json', import.meta.url)
  const c = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly g2Pins: readonly {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly input: IntraTenantRbacInput
    }[]
  }
  assert.deepEqual([c.side, c.expected.confirmed], ['fp', false])
  const retired = c.g2Pins.filter(
    p => (p.input.premise as { kind?: string } | undefined)?.kind === 'declared_policy',
  )
  assert.ok(
    retired.some(p => p.side === 'tp'),
    'the corpus keeps its former confirming declared_policy variants',
  )
  for (const p of retired) {
    const v = evaluateIntraTenantRbac(p.input)
    assert.equal(v.confirmed, false, `${p.id}: ${v.reason}`)
    assert.equal(v.rejectedBy, 'unknown_premise_kind', p.id)
  }
})
