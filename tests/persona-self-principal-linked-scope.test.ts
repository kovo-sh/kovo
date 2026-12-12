/**
 * Rung-1 hermetic guard (in-process ledger, no network): a top-level link or a lookalike row that merely NAMES the
 * persona's integer own id (its org `2`, team `2`) never narrows the own-principal mutation guard away from the
 * persona's real record collection. Only a read-back that returns the full caller-relative identity record (with a
 * persona-distinguishing value) attests the record collection; linked collections and self-read parents stay covered.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { PersonaSelfPrincipalLedger } from '../src/server/boundary/transport/persona-self-principal.ts'

const ORIGIN = 'https://app.linked-scope.example'
const noTruncation = { event: () => assert.fail('no truncation') }
const json = (value: Record<string, unknown>) => ({
  body: JSON.stringify(value),
  mediaType: 'application/json',
})
const get = (handle: string, pathAndQuery: string) => ({
  ...{ runKey: 'r', handle, origin: ORIGIN, pathAndQuery, method: 'GET', status: 200 },
})
const OWN = /OWN principal \(principal id 2/

/** Personas A (id 2) and B (id 3) read `/api/me`; each identity read links an org whose id equals the user id. */
function attestWithOrgLink(): PersonaSelfPrincipalLedger {
  const ledger = new PersonaSelfPrincipalLedger()
  for (const [handle, id] of [
    ['a', 2],
    ['b', 3],
  ] as const) {
    const me = { id, username: handle, active: true, org_url: `/api/orgs/${id}` }
    ledger.observe(get(handle, '/api/me'), json(me), noTruncation)
  }
  return ledger
}

test('an unrelated link naming the integer own id never narrows the guard off the users collection', () => {
  const ledger = attestWithOrgLink()
  for (const method of ['PATCH', 'PUT', 'DELETE'])
    assert.match(
      ledger.ownPrincipalMutationDenial('r', 'a', method, '/api/users/2') ?? '',
      OWN,
      method,
    )
  // The linked collection itself stays covered.
  assert.match(ledger.ownPrincipalMutationDenial('r', 'a', 'PATCH', '/api/orgs/2') ?? '', OWN)
  // Another principal stays admitted (IDOR / BFLA evidence).
  assert.equal(ledger.ownPrincipalMutationDenial('r', 'a', 'PATCH', '/api/users/3'), null)
  ledger.disposeRun('r')
})

test('a lookalike row sharing one non-id scalar never attests a record collection', () => {
  const ledger = attestWithOrgLink()
  ledger.observe(get('a', '/api/teams/2'), json({ id: 2, active: true }), noTruncation)
  ledger.observe(
    get('b', '/api/orgs/2'),
    json({ id: 2, active: true, name: 'org-two' }),
    noTruncation,
  )
  assert.match(ledger.ownPrincipalMutationDenial('r', 'a', 'PATCH', '/api/users/2') ?? '', OWN)
  assert.match(ledger.ownPrincipalMutationDenial('r', 'a', 'DELETE', '/api/teams/2') ?? '', OWN)
  ledger.disposeRun('r')
})

test('a shared-value identity (no persona-distinguishing scalar) never attests a record collection', () => {
  const ledger = new PersonaSelfPrincipalLedger()
  for (const [handle, id] of [
    ['a', 2],
    ['b', 3],
  ] as const)
    ledger.observe(get(handle, '/api/me'), json({ id, active: true }), noTruncation)
  ledger.observe(get('a', '/api/teams/2'), json({ id: 2, active: true }), noTruncation)
  assert.match(ledger.ownPrincipalMutationDenial('r', 'a', 'PATCH', '/api/users/2') ?? '', OWN)
  ledger.disposeRun('r')
})

test('clean twin: a full read-back scopes the id; links and the self-read parent stay covered', () => {
  const ledger = attestWithOrgLink()
  const record = {
    id: 2,
    username: 'a',
    active: true,
    org_url: '/api/orgs/2',
    email: 'a@example.test',
  }
  ledger.observe(get('b', '/api/users/2'), json(record), noTruncation)
  // Row 2 of an unrelated collection now reaches the app.
  assert.equal(ledger.ownPrincipalMutationDenial('r', 'a', 'PATCH', '/api/teams/2'), null)
  for (const path of ['/api/users/2', '/api/users/2/password', '/api/orgs/2', '/api/2'])
    assert.match(ledger.ownPrincipalMutationDenial('r', 'a', 'PATCH', path) ?? '', OWN, path)
  assert.equal(ledger.ownPrincipalMutationDenial('r', 'a', 'PATCH', '/api/users/3'), null)
  ledger.disposeRun('r')
})
