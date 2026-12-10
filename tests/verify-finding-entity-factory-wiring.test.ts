/**
 * C25 W1-A — `RunEntityFactory` + tenant headers wired end to end into `verify_finding` (hermetic loopback twins,
 * defensive control-vs-variant verification; the untouched kernel decides):
 *   1. an attacker-only `verify_finding` trace is auto-seeded per witness round through the live entity factory port
 *      (Plane-1 recipe) and confirms on the vulnerable twin, rejects the clean twin (0 FP), and fails closed without it;
 *   2. `field_scope_rls` binds a GraphQL create mutation that selects `{ id }` only (the sole id is proven against the minted
 *      canary by the privileged read, the kernel decides) and fails closed when the returned id does not carry the canary.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { injectFieldCanary } from '../src/server/verify/compiler/field-canary-inject.ts'
import { choreographMassAssignment } from '../src/server/verify/compiler/non-authz-protocol-choreo.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
const JSON_CT = { 'content-type': 'application/json' }

test('injectFieldCanary: GraphQL variables.data, inline mutation literals, and variable-bound slots carry the canary once', () => {
  const C = 'kovo_tc_inject_1'
  const body = (query: string, variables?: Rec) =>
    JSON.stringify(variables ? { query, variables } : { query })
  const inj = (raw: string, segs = ['salary']) =>
    JSON.parse(injectFieldCanary(raw, segs, C) ?? 'null') as Rec
  const data = inj(
    body('mutation M($data: In!) { createEmployee(data: $data) { id } }', { data: { name: 'a' } }),
  )
  assert.deepEqual(data.variables, { data: { name: 'a', salary: C } })
  const append = inj(
    body('mutation { createEmployee(input: { name: "a, b", tags: ["x"] }) { id } }'),
  )
  assert.equal(
    append.query,
    `mutation { createEmployee(input: { name: "a, b", tags: ["x"], salary: "${C}" }) { id } }`,
  )
  const replaced = inj(
    body('mutation { e: createEmployee(input: { name: "a", salary: "1" }) { id } }', {}),
  )
  assert.equal(
    replaced.query,
    `mutation { e: createEmployee(input: { name: "a", salary: "${C}" }) { id } }`,
  )
  const mixed = inj(
    body('mutation($id: ID!) { u(id: $id, input: { name: "a" }) { id } }', { id: '7' }),
  )
  assert.match(String(mixed.query), /input: \{ name: "a", salary: "kovo_tc_inject_1" \}/)
  assert.deepEqual(
    mixed.variables,
    { id: '7' },
    'an unrelated scalar variable never hosts the field',
  )
  const bound = inj(body('mutation($s: String) { createEmployee(salary: $s) { id } }', {}))
  assert.deepEqual(bound.variables, { s: C })
  assert.equal(
    injectFieldCanary(body(`mutation { c(input: { note: "${C}" }) { id } }`), ['salary'], C),
    null,
    'a canary already on the wire is ambiguous: fail closed',
  )
  assert.equal(injectFieldCanary(body('mutation { c(input: { a: [1] }) { id } }'), ['a'], C), null)
})

test('mass_assignment: a non-2xx benign control write is a structured schema diagnostic, never an opaque kernel reject', async () => {
  const origin = 'http://127.0.0.1:9'
  const log = new HostFactLog()
  const rec = (exchangeId: string, method: string, body: string | null, response: Rec) =>
    log.recordExchange({
      exchangeId,
      origin,
      method,
      pathAndQuery: '/api/profile',
      status: 200,
      requestHeaders: JSON_CT,
      rawRequestBody: body,
      responseHeaders: JSON_CT,
      rawResponseBody: JSON.stringify(response),
      actor: 'org_a_member',
      actorTenant: 'org-a',
      actorPrivilege: 'member',
    })
  const read = rec('ma_read', 'GET', null, { displayName: 'Dana', role: 'member' })
  const write = rec('ma_write', 'PUT', JSON.stringify({ displayName: 'Dee', role: 'admin' }), {
    ok: true,
  })
  const statuses: number[] = []
  // Strict schema twin: every write is a 400 (the control body is rejected before any state change).
  const transport: LiveChoreographTransport = async req => {
    const status = req.method === 'GET' ? 200 : 400
    statuses.push(status)
    const body =
      status === 200 ? { displayName: 'Dana', role: 'member' } : { error: 'invalid_input' }
    return {
      status,
      exchangeId: `ma_${statuses.length}`,
      headers: JSON_CT,
      bodyText: JSON.stringify(body),
    }
  }
  // Host-verified restricted-field premise on the written field, so the fail-closed premise gate passes and the
  // benign control write is actually issued (the diagnostic under test).
  const out = await choreographMassAssignment([read, write], log, transport, [], {
    premises: readOnlyPremises('PUT', '/api/profile', ['role']),
  })
  assert.equal(out.ok, false)
  assert.ok(
    !out.ok && /was rejected \(HTTP 400, input schema validation\)/.test(out.reason),
    JSON.stringify(out),
  )
  assert.ok(!out.ok && /schema-valid/.test(out.hint))
  assert.ok(statuses.includes(400), 'the benign control was actually sent')
})
