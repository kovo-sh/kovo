/**
 * Rung-1 hermetic guard (in-process ledger + broker, fake transport, no network): an integer own-principal id is a
 * per-table sequence value, so once a read-back of the same record attests the principal's own record collection,
 * the shared persona's id `2` no longer refuses mutations of row `2` in unrelated collections (`/api/dcim/devices/2/`),
 * while mutating its own record (or any linked collection) stays refused pre-wire. A self link alone never narrows.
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

const ORIGIN = 'https://app.collection-scope.example'
const noTruncation = { event: () => assert.fail('no truncation') }
const json = (value: Record<string, unknown>) => ({
  body: JSON.stringify(value),
  mediaType: 'application/json',
})
const get = (handle: string, pathAndQuery: string) => ({
  ...{ runKey: 'r', handle, origin: ORIGIN, pathAndQuery, method: 'GET', status: 200 },
})
const deny = (ledger: PersonaSelfPrincipalLedger, method: string, path: string) =>
  ledger.ownPrincipalMutationDenial('r', 'owner', method, path)

/** Owner (id 2) and member (id 3) read a caller-relative identity route; `extra` adds per-id record fields. */
function attest(
  path: string,
  extra: (id: number) => Record<string, unknown>,
): PersonaSelfPrincipalLedger {
  const ledger = new PersonaSelfPrincipalLedger()
  for (const [handle, id] of [
    ['owner', 2],
    ['member', 3],
  ] as const)
    ledger.observe(get(handle, path), json({ id, username: handle, ...extra(id) }), noTruncation)
  return ledger
}

test('self link + read-back: integer id 2 mutating row 2 of an unrelated collection is admitted', () => {
  const ledger = attest('/api/authentication-check/', id => ({
    url: `http://app.internal/api/users/users/${id}/`,
  }))
  // A link alone is not narrowing evidence (a related row can carry the same integer).
  assert.match(deny(ledger, 'PATCH', '/api/dcim/devices/2/') ?? '', /principal id 2/)
  const record = {
    id: 2,
    username: 'owner',
    url: 'http://app.internal/api/users/users/2/',
    is_staff: false,
  }
  ledger.observe(get('member', '/api/users/users/2/'), json(record), noTruncation)
  for (const method of ['PATCH', 'PUT', 'DELETE'])
    assert.equal(deny(ledger, method, '/api/dcim/devices/2/'), null, method)
  assert.equal(deny(ledger, 'POST', '/api/ipam/prefixes/2/available-ips/'), null)
  // The principal's own record collection (attested by its self link) stays refused.
  for (const path of ['/api/users/users/2/', '/api/users/users/2/tokens'])
    assert.match(deny(ledger, 'PATCH', path) ?? '', /OWN principal \(principal id 2/, path)
  // Another principal's record stays admitted (IDOR / BFLA evidence).
  assert.equal(deny(ledger, 'PATCH', '/api/users/users/3/'), null)
  ledger.disposeRun('r')
})

test('read-back: the same record under a collection scopes the id; a lookalike row does not', () => {
  const ledger = attest('/api/me', id => ({ email: `u${id}@example.test` }))
  // No record evidence yet: the integer id still matches anywhere (shared session stays protected).
  assert.match(deny(ledger, 'PATCH', '/api/dcim/devices/2/') ?? '', /principal id 2/)
  // A different row with the same integer id never attests a collection.
  ledger.observe(get('owner', '/api/dcim/devices/2/'), json({ id: 2, name: 'sw1' }), noTruncation)
  assert.match(deny(ledger, 'PATCH', '/api/dcim/devices/2/') ?? '', /principal id 2/)
  // A peer reading the owner's record (a superset of the identity read) attests the collection.
  const record = { id: 2, username: 'owner', email: 'u2@example.test', is_active: true }
  ledger.observe(get('member', '/api/users/2'), json(record), noTruncation)
  assert.equal(deny(ledger, 'PATCH', '/api/dcim/devices/2/'), null)
  for (const path of ['/api/users/2', '/api/users/2/password'])
    assert.match(deny(ledger, 'PUT', path) ?? '', /OWN principal \(principal id 2/, path)
  assert.equal(deny(ledger, 'PUT', '/api/users/3/password'), null)
  ledger.disposeRun('r')
})

test('self-read parent family stays refused once scoped; non-integer ids match in any collection', () => {
  const scoped = attest('/api/users/me', id => ({ self: `/api/accounts/${id}` }))
  assert.match(deny(scoped, 'DELETE', '/api/devices/2') ?? '', /principal id 2/)
  const record = { id: 2, username: 'owner', self: '/api/accounts/2', email: 'o@example.test' }
  scoped.observe(get('owner', '/api/accounts/2'), json(record), noTruncation)
  assert.match(deny(scoped, 'DELETE', '/api/users/2') ?? '', /principal id 2/)
  assert.match(deny(scoped, 'POST', '/api/accounts/2/api-key') ?? '', /principal id 2/)
  assert.equal(deny(scoped, 'DELETE', '/api/devices/2'), null)
  const opaque = new PersonaSelfPrincipalLedger()
  for (const [handle, id] of [
    ['owner', 'u-2'],
    ['member', 'u-3'],
  ] as const)
    opaque.observe(get(handle, '/api/session'), json({ id, url: `/api/users/${id}` }), noTruncation)
  assert.match(
    opaque.ownPrincipalMutationDenial('r', 'owner', 'PUT', '/other/u-2/secret') ?? '',
    /u-2/,
  )
})

test('broker loopback: device 2 reaches the app, the persona own user record 2 is refused pre-wire', async t => {
  const runId = `run-${randomUUID()}`
  const userOf: Readonly<Record<string, number>> = { owner_tok_aaaa: 2, member_tok_cccc: 3 }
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
      wire.push(`${options?.method ?? 'GET'} ${url.pathname}`)
      const headers = { 'content-type': 'application/json' }
      const id = userOf[token]
      if (id === undefined) return { status: 401, headers, body: '{"detail":"unauthenticated"}' }
      if (url.pathname === '/api/authentication-check/') {
        const body = { id, url: `${ORIGIN}/api/users/users/${id}/`, display: `user${id}` }
        return { status: 200, headers, body: JSON.stringify(body) }
      }
      if (url.pathname === '/api/users/users/2/') {
        const body = {
          id: 2,
          url: `${ORIGIN}/api/users/users/2/`,
          display: 'user2',
          is_active: true,
        }
        return { status: 200, headers, body: JSON.stringify(body) }
      }
      return { status: 200, headers, body: '{"ok":true}' }
    },
  })
  t.after(() => broker.disposeRun(runId))
  const send = (p: string, method: 'GET' | 'PATCH', pathAndQuery: string) =>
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
  for (const p of ['owner', 'member'])
    assert.equal((await send(p, 'GET', '/api/authentication-check/')).status, 200)
  // Before the read-back, the self link alone keeps the integer id refused everywhere.
  await assert.rejects(send('owner', 'PATCH', '/api/dcim/devices/2/'), BrokerDenied)
  assert.equal((await send('member', 'GET', '/api/users/users/2/')).status, 200)
  wire.length = 0
  assert.equal((await send('owner', 'PATCH', '/api/dcim/devices/2/')).status, 200)
  await assert.rejects(
    send('owner', 'PATCH', '/api/users/users/2/'),
    (e: unknown) => e instanceof BrokerDenied && /OWN principal \(principal id 2/.test(e.message),
  )
  assert.deepEqual(wire, ['PATCH /api/dcim/devices/2/'], 'only the unrelated row reached the app')
})
