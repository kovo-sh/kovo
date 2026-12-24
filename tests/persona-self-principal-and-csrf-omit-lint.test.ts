/**
 * Rung-1 hermetic guard (in-process ledger, no network): a shared persona's own `POST` answered `201` with a new
 * integer-id record refutes the posted collection for that id, so a small-integer resource id the persona created
 * (`/api/project/1/views/1`) never collides with its own principal id `1`, while its own user record stays refused.
 * The broker loopback case drives the real shared-session custody path (not the ledger directly).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import { PersonaSelfPrincipalLedger } from '../src/server/boundary/transport/persona-self-principal.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'

const ORIGIN = 'https://app.self-principal-created.example'
const noTruncation = { event: () => assert.fail('no truncation') }
const json = (value: Record<string, unknown>) => ({
  body: JSON.stringify(value),
  mediaType: 'application/json',
})
const exchange = (handle: string, method: string, pathAndQuery: string, status: number) => ({
  ...{ runKey: 'r', handle, origin: ORIGIN, pathAndQuery, method, status },
})
const deny = (ledger: PersonaSelfPrincipalLedger, method: string, path: string) =>
  ledger.ownPrincipalMutationDenial('r', 'owner', method, path)
const created = (
  ledger: PersonaSelfPrincipalLedger,
  handle: string,
  path: string,
  body: Record<string, unknown>,
  status = 201,
) => ledger.observe(exchange(handle, 'POST', path, status), json(body), noTruncation)

/** Owner (id 1) and member (id 2) read the caller-relative identity route. */
function attest(ledger = new PersonaSelfPrincipalLedger()): PersonaSelfPrincipalLedger {
  for (const [handle, id] of [
    ['owner', 1],
    ['member', 2],
  ] as const) {
    const identity = { id, username: handle, email: `${handle}@example.test` }
    ledger.observe(exchange(handle, 'GET', '/api/user', 200), json(identity), noTruncation)
  }
  return ledger
}

const OWN = /OWN principal \(principal id 1/

test('own POST 201 after attestation: the created row of the posted collection is admitted', () => {
  const ledger = attest()
  assert.match(deny(ledger, 'DELETE', '/api/project/9/views/1') ?? '', OWN)
  created(ledger, 'owner', '/api/project/9/views', { id: 1, title: 'board', project_id: 9 })
  for (const method of ['PUT', 'PATCH', 'DELETE'])
    assert.equal(deny(ledger, method, '/api/project/9/views/1'), null, method)
  // Distinct collections keep their own evidence: an un-created collection naming id 1 stays refused.
  assert.match(deny(ledger, 'DELETE', '/api/project/9/templates/1') ?? '', OWN)
  assert.match(deny(ledger, 'PUT', '/api/users/1') ?? '', OWN)
  // A path naming id 1 in a created AND an un-created collection stays refused (any match refuses).
  assert.match(deny(ledger, 'PUT', '/api/project/9/views/1/users/1') ?? '', OWN)
  ledger.disposeRun('r')
})

test('own POST 201 before attestation is held and applied when the id is learned', () => {
  const ledger = new PersonaSelfPrincipalLedger()
  created(ledger, 'owner', '/api/project/9/keys', { id: 1, name: 'deploy' })
  attest(ledger)
  assert.equal(deny(ledger, 'DELETE', '/api/project/9/keys/1'), null)
  assert.match(deny(ledger, 'DELETE', '/api/project/9/inventory/1') ?? '', OWN)
  ledger.disposeRun('r')
  // Run disposal drops held creations: a fresh attestation is unscoped again.
  attest(ledger)
  assert.match(deny(ledger, 'DELETE', '/api/project/9/keys/1') ?? '', OWN)
  ledger.disposeRun('r')
})

test('creation evidence is fail-closed: only a new integer row of the persona itself refutes', () => {
  const ledger = attest()
  const path = '/api/project/9/views'
  // A peer persona's creation, a 200 POST, a non-integer id and a 4xx teach nothing about the owner.
  created(ledger, 'member', path, { id: 1, title: 'peer' })
  created(ledger, 'owner', path, { id: 1, title: 'upsert' }, 200)
  created(ledger, 'owner', path, { id: 'v-1', title: 'opaque' })
  created(ledger, 'owner', path, { id: 1, title: 'denied' }, 403)
  assert.match(deny(ledger, 'DELETE', `${path}/1`) ?? '', OWN)
  // A 201 echoing the identity record (a session / profile creation) is the principal, never a new row.
  created(ledger, 'owner', '/api/session', {
    id: 1,
    username: 'owner',
    email: 'owner@example.test',
  })
  assert.match(deny(ledger, 'DELETE', '/api/session/1') ?? '', OWN)
  // A record the request itself names is a parent echo, not a new row of the posted collection.
  created(ledger, 'owner', '/api/members?team=1', { id: 1, title: 'team' })
  assert.match(deny(ledger, 'DELETE', '/api/members/1') ?? '', OWN)
  // The persona's own genuine creation then refutes the posted collection.
  created(ledger, 'owner', path, { id: 1, title: 'board' })
  assert.equal(deny(ledger, 'DELETE', `${path}/1`), null)
  ledger.disposeRun('r')
})

test('creation memory is budgeted and emits truncation telemetry', () => {
  const ledger = new PersonaSelfPrincipalLedger()
  const events: string[] = []
  const host = { event: (kind: string) => void events.push(kind) }
  const limit = PERSONA_SESSION_KEEPER_LIMITS.maxTemplates
  for (let i = 0; i <= limit; i += 1)
    ledger.observe(exchange('owner', 'POST', `/api/c${i}`, 201), json({ id: 1, n: i }), host)
  assert.deepEqual(events, ['broker.persona_self_principal_truncated'])
  ledger.disposeRun('r')
  ledger.observe(
    exchange('owner', 'POST', '/api/after-dispose', 201),
    json({ id: 1 }),
    noTruncation,
  )
})

test('broker loopback: the shared persona own POST 201 row reaches the app; its own user record is refused', async t => {
  const runId = `run-${randomUUID()}`
  const userOf: Readonly<Record<string, number>> = { owner_tok_aaaa: 1, member_tok_cccc: 2 }
  const persona = (handle: string, secret: string): ResolvedPersona => ({
    ...{ id: `persona-${handle}`, handle, roleLabel: handle, originAllowlist: [ORIGIN] },
    ...{ authKind: 'bearer', headerName: null, secret, canaryMarkers: [] },
  })
  const grant: Grant = {
    ...{ origin: ORIGIN, tier: 3, allowLocalLab: false, maxRpsPerOrigin: 50 },
    canRead: o => o === ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([
      ['owner', persona('owner', 'owner_tok_aaaa')],
      ['member', persona('member', 'member_tok_cccc')],
    ]),
  }
  const wire: string[] = []
  const public4: PublicAddress = { address: '93.184.216.34', family: 4 }
  const broker = new RequestBroker({
    storage: {
      insertSecondOrderCanary: () => assert.fail('no canary'),
      event: () => {},
    } as unknown as SecondOrderStore,
    resolve: async () => [public4],
    mintIsolatedSession: async () => assert.fail('no isolated session'),
    transport: async (url, _address, _signal, options) => {
      const token = /^Bearer (\S+)$/.exec(options?.headers?.Authorization ?? '')?.[1] ?? ''
      const method = options?.method ?? 'GET'
      wire.push(`${method} ${url.pathname}`)
      const headers = { 'content-type': 'application/json' }
      const id = userOf[token]
      if (id === undefined) return { status: 401, headers, body: '{"detail":"unauthenticated"}' }
      if (url.pathname === '/api/user') {
        const body = { id, username: `user${id}`, email: `user${id}@example.test` }
        return { status: 200, headers, body: JSON.stringify(body) }
      }
      if (method === 'POST' && url.pathname === '/api/project/9/views')
        return { status: 201, headers, body: JSON.stringify({ id: 1, title: 'board' }) }
      return { status: 200, headers, body: '{"ok":true}' }
    },
  })
  t.after(() => broker.disposeRun(runId))
  const send = (p: string, method: 'GET' | 'POST' | 'PUT', pathAndQuery: string) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: ORIGIN,
        persona: p,
        runId,
        assignmentId: 'a1',
        method,
        pathAndQuery,
      },
      grant,
      AbortSignal.timeout(2_000),
    )
  for (const p of ['owner', 'member']) assert.equal((await send(p, 'GET', '/api/user')).status, 200)
  // Before the creation, the attested integer id 1 refuses row 1 of every unrefuted collection pre-wire.
  await assert.rejects(send('owner', 'PUT', '/api/project/9/views/1'), BrokerDenied)
  assert.equal((await send('owner', 'POST', '/api/project/9/views')).status, 201)
  wire.length = 0
  assert.equal((await send('owner', 'PUT', '/api/project/9/views/1')).status, 200)
  await assert.rejects(
    send('owner', 'PUT', '/api/users/1'),
    (e: unknown) => e instanceof BrokerDenied && OWN.test(e.message),
  )
  assert.deepEqual(wire, ['PUT /api/project/9/views/1'], 'only the created row reached the app')
})
