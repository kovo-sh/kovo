/**
 * Rung-1 hermetic guard (in-process ledger, no network): a small integer own-principal id is a per-table sequence
 * value, so the persona's own read of row `1` returning another table's record (contradicting a persona-distinguishing
 * identity value, agreeing on none) admits writes there — persona `1` may write `/api/project/1/keys` — while its own
 * `/api/users/1` record, links and self-read parents stay refused and a peer's (possibly masked) view refutes nothing.
 * A current-identity read carrying extra computed fields still attributes `/api/users/:id` by shared-key agreement,
 * and the seam refusal surfaces the own-principal diagnostic instead of a bare `BROKER_DENIED: <origin>`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { PersonaSelfPrincipalLedger } from '../src/server/boundary/transport/persona-self-principal.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'

const ORIGIN = 'https://app.self-principal-collections.example'
const noTruncation = { event: () => assert.fail('no truncation') }
const json = (value: Record<string, unknown>) => ({
  body: JSON.stringify(value),
  mediaType: 'application/json',
})
const get = (handle: string, pathAndQuery: string) => ({
  ...{ runKey: 'r', handle, origin: ORIGIN, pathAndQuery, method: 'GET', status: 200 },
})
const OWN = /OWN principal \(principal id 1/

/** `admin` (id 1) and `owner` (id 2) read a caller-relative identity route returning `extra` fields. */
function attest(path: string, extra: (id: number) => Record<string, unknown>) {
  const ledger = new PersonaSelfPrincipalLedger()
  for (const [handle, id] of [
    ['admin', 1],
    ['owner', 2],
  ] as const)
    ledger.observe(get(handle, path), json({ id, username: handle, ...extra(id) }), noTruncation)
  const deny = (method: string, path: string) =>
    ledger.ownPrincipalMutationDenial('r', 'admin', method, path)
  return { ledger, deny }
}

test('integer id 1: the persona own read of another table row 1 admits that collection, nothing else', () => {
  const { ledger, deny } = attest('/api/users/me', id => ({ name: id === 1 ? 'Admin' : 'Owner' }))
  // No evidence yet: the integer id matches in every collection (the shared session stays protected).
  assert.match(deny('POST', '/api/project/1/keys') ?? '', OWN)
  const project = { id: 1, name: 'Demo project', alert: false }
  // A peer's view of row 1 refutes nothing (it may be a masked view of the persona's own record).
  ledger.observe(get('owner', '/api/project/1'), json(project), noTruncation)
  assert.match(deny('POST', '/api/project/1/keys') ?? '', OWN)
  ledger.observe(get('admin', '/api/project/1'), json(project), noTruncation)
  ledger.observe(get('admin', '/perms/1'), json({ id: 1, name: 'read-only' }), noTruncation)
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'])
    assert.equal(deny(method, '/api/project/1/keys'), null, method)
  assert.equal(deny('PUT', '/perms/1'), null)
  // An unrefuted collection naming the id elsewhere in the path keeps the whole request refused.
  assert.match(deny('PATCH', '/api/project/1/views/1') ?? '', OWN)
  assert.match(deny('PATCH', '/views/1') ?? '', OWN)
  // The self-read parent family (the persona's own users collection) stays refused.
  for (const path of ['/api/users/1', '/api/users/1/password'])
    assert.match(deny('PATCH', path) ?? '', OWN, path)
  ledger.disposeRun('r')
})

test('a linked collection naming the own id stays refused while unrelated rows are admitted', () => {
  const { ledger, deny } = attest('/api/session', id => ({ self: `/api/accounts/${id}` }))
  const project = { id: 1, self: '/api/project/1', name: 'p' }
  ledger.observe(get('admin', '/api/project/1'), json(project), noTruncation)
  assert.match(deny('POST', '/api/accounts/1/api-key') ?? '', OWN)
  assert.equal(deny('POST', '/api/project/1/keys'), null)
  // A linked collection is never refuted, even by a contradicting row read there.
  ledger.observe(get('admin', '/api/accounts/1'), json(project), noTruncation)
  assert.match(deny('POST', '/api/accounts/1/api-key') ?? '', OWN)
  // Another principal's record stays admitted (IDOR / BFLA evidence).
  assert.equal(deny('POST', '/api/accounts/2/api-key'), null)
  ledger.disposeRun('r')
})

test('read-back with extra computed identity fields still attributes the users collection', () => {
  const { ledger, deny } = attest('/api/user', id => ({
    email: `u${id}@example.test`,
    unread_notifications: id * 7,
    avatar_initials: id === 1 ? 'AD' : 'OW',
  }))
  // Before the read-back the integer id matches every collection, `/api/users` included.
  assert.match(deny('PATCH', '/api/users/1') ?? '', OWN)
  // `/api/users/1` lacks the computed fields but agrees on every shared key, one of them distinguishing.
  const record = { id: 1, username: 'admin', email: 'u1@example.test', is_active: true }
  ledger.observe(get('owner', '/api/users/1'), json(record), noTruncation)
  for (const path of ['/api/users/1', '/api/users/1/password'])
    assert.match(deny('PUT', path) ?? '', OWN, path)
  assert.equal(deny('POST', '/api/project/1/keys'), null)
  assert.equal(deny('PUT', '/api/users/2/password'), null)
  ledger.disposeRun('r')
})

test('clean twin: a read-back disagreeing on a shared key or sharing only common values never attributes', () => {
  const { ledger, deny } = attest('/api/user', id => ({ email: `u${id}@example.test` }))
  // Same integer row of another table: shares the username key but with another value (refuted, admitted).
  ledger.observe(get('admin', '/api/teams/1'), json({ id: 1, username: 'team-one' }), noTruncation)
  // Shares no persona-distinguishing key at all: neither attests nor refutes (stays refused).
  ledger.observe(get('admin', '/api/orgs/1'), json({ id: 1, name: 'org-one' }), noTruncation)
  // Agrees on one distinguishing key, contradicts another (a stale / masked own record): never refuted.
  const stale = { id: 1, username: 'admin', email: 'old@example.test' }
  ledger.observe(get('admin', '/api/accounts/1'), json(stale), noTruncation)
  assert.equal(deny('PATCH', '/api/teams/1'), null)
  assert.match(deny('PATCH', '/api/orgs/1') ?? '', OWN)
  assert.match(deny('PATCH', '/api/accounts/1') ?? '', OWN)
  // Neither read attested a record collection, so the id is not narrowed off unrelated rows either.
  assert.match(deny('PATCH', '/api/users/1') ?? '', OWN)
  ledger.disposeRun('r')
})

test('seam refusal surfaces the own-principal diagnostic; other denials stay terse; explicit detail wins', () => {
  const { ledger, deny } = attest('/api/users/me', () => ({}))
  const reason = deny('PUT', '/api/users/1/password')
  assert.ok(reason)
  const own = new BrokerDenied(reason, 'own_principal_mutation')
  const refusal = new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, 'own_principal_mutation', own)
  assert.equal(refusal.message, `BROKER_DENIED (own_principal_mutation): ${ORIGIN} — ${reason}`)
  assert.doesNotMatch(refusal.message, /Bearer|tok_/)
  const coded = new BrokerDenied('Invalid multipart part name.', 'malformed_body')
  const withCode = new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, 'malformed_body', coded)
  assert.equal(withCode.message, `BROKER_DENIED (malformed_body): ${ORIGIN}`)
  const other = new BrokerDenied('Unclassified.', 'broker_denied')
  const terse = new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, 'broker_denied', other)
  assert.equal(terse.message, `BROKER_DENIED (broker_denied): ${ORIGIN}`)
  const explicit = new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, null, coded, 'explicit')
  assert.equal(explicit.message, `BROKER_DENIED: ${ORIGIN} — explicit`)
  // A non-broker cause keeps the bare code (no foreign error text is forwarded).
  const foreign = new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, null, new Error('raw internal'))
  assert.equal(foreign.message, `BROKER_DENIED: ${ORIGIN}`)
  ledger.disposeRun('r')
})
