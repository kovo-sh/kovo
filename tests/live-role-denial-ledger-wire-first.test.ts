/**
 * Rung-1 (<5s) wire-first ledger contract: custody-anchored 2-read HTML `memberAlive` (differential vs a peer read,
 * stable across two self reads of one generation; nonce-only / echoed / shared-chrome / single-read pages never
 * anchor), batched GraphQL exchanges never witness, re-witness rounds never leak a later round's `memberAlive` into an
 * earlier round, unproven soft-200 candidates stay out of the denial witness count, and the persona-order planner names
 * the uncovered operations that keep an undeclared side unordered.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  createPersonaRankPort,
  isDenialWitness,
  type PersonaDenialWitness,
} from '../src/server/core/auth/persona-rank.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'

const ORIGIN = 'http://app.local'
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
let n = 0
const ex = (over: Partial<SequentialDenialExchange>): SequentialDenialExchange => ({
  exchangeId: `wf_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/admin/reports',
  status: 200,
  credKey: 'owner',
  tenant: 'acme',
  requestHeaders: { accept: 'application/json' },
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ reports: [{ id: 1, title: 'q1' }] }),
  ...over,
})
const denial = (over: Partial<SequentialDenialExchange> = {}): SequentialDenialExchange =>
  ex({
    credKey: 'member',
    status: 403,
    responseBody: JSON.stringify({ error: 'forbidden' }),
    ...over,
  })
const page = (credKey: string, inner: string, path = '/settings'): SequentialDenialExchange =>
  ex({
    credKey,
    pathAndQuery: path,
    requestHeaders: { accept: 'text/html' },
    responseHeaders: HTML_HDR,
    responseBody: `<html><head><meta name="csrf-token" content="${(n += 1)}-nonce"></head><body>${inner}</body></html>`,
  })
const CUSTODY: Record<string, readonly string[]> = {
  owner: ['owner@x.test'],
  member: ['m@x.test'],
}
const newLedger = (): LiveRoleDenialLedger =>
  new LiveRoleDenialLedger({ custodyOf: k => CUSTODY[k] ?? [] })
const pairedLedger = (): LiveRoleDenialLedger => {
  const ledger = newLedger()
  recordSequential(ledger, ex({}))
  recordSequential(ledger, denial())
  assert.equal(ledger.pairsRecorded, 1)
  return ledger
}
const aliveId = (l: LiveRoleDenialLedger): string | null => l.pairs()[0]!.memberAliveExchangeId

test('2-read custody-anchored HTML self read (differential vs a peer) becomes the memberAlive', () => {
  const ledger = pairedLedger()
  recordSequential(ledger, page('owner', '<span class="who">owner@x.test</span>'))
  const first = page('member', '<span class="who">m@x.test</span>')
  recordSequential(ledger, first)
  // One read is never stable evidence.
  assert.equal(aliveId(ledger), null)
  recordSequential(ledger, page('member', '<span class="who">m@x.test</span>'))
  // The first post-denial read of the generation window is admitted once its anchor proved stable.
  assert.equal(aliveId(ledger), first.exchangeId)
  assert.equal(ledger.aliveProbeTarget('member', ORIGIN), '/settings')
})

test('nonce-only diffs, missing peers, shared chrome and echoed custody never anchor an HTML memberAlive', () => {
  // Nonce-only: two member reads differ only in the CSRF nonce; no custody leaf anywhere.
  const nonce = pairedLedger()
  recordSequential(nonce, page('owner', '<p>Welcome</p>'))
  recordSequential(nonce, page('member', '<p>Welcome</p>'))
  recordSequential(nonce, page('member', '<p>Welcome</p>'))
  assert.equal(aliveId(nonce), null)
  // No distinct principal read the page: the anchor is not differential.
  const lonely = pairedLedger()
  recordSequential(lonely, page('member', '<b>m@x.test</b>'))
  recordSequential(lonely, page('member', '<b>m@x.test</b>'))
  assert.equal(aliveId(lonely), null)
  // Shared roster: the peer's page shows the member's anchor too (not principal-specific).
  const roster = pairedLedger()
  const list = '<li>owner@x.test</li><li>m@x.test</li>'
  recordSequential(roster, page('owner', list, '/team'))
  recordSequential(roster, page('member', list, '/team'))
  recordSequential(roster, page('member', list, '/team'))
  assert.equal(aliveId(roster), null)
  // Echo: the request itself carries the custody value; the page rendering it proves nothing.
  const echo = pairedLedger()
  const path = '/lookup?email=m%40x.test'
  recordSequential(echo, page('owner', '<i>nobody</i>', path))
  recordSequential(echo, page('member', '<i>m@x.test</i>', path))
  recordSequential(echo, page('member', '<i>m@x.test</i>', path))
  assert.equal(aliveId(echo), null)
})

test('a later peer read back-fills two earlier stable member reads', () => {
  const ledger = pairedLedger()
  const first = page('member', '<div>m@x.test</div>')
  recordSequential(ledger, first)
  recordSequential(ledger, page('member', '<div>m@x.test</div>'))
  assert.equal(aliveId(ledger), null)
  recordSequential(ledger, page('owner', '<div>owner@x.test</div>'))
  assert.equal(aliveId(ledger), first.exchangeId)
})

test('batched GraphQL exchanges never witness; the single-operation twin pairs', () => {
  const gql = (credKey: string, status: number, body: string, resp: string) =>
    ex({
      credKey,
      status,
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: body,
      responseBody: resp,
    })
  const batch = JSON.stringify([{ query: 'query A { a }' }, { query: 'query B { b }' }])
  const batched = newLedger()
  recordSequential(batched, gql('owner', 200, batch, '[{"data":{"a":1}},{"data":{"b":2}}]'))
  recordSequential(batched, gql('member', 403, batch, '{"error":"forbidden"}'))
  assert.equal(batched.pairsRecorded, 0)
  assert.equal(batched.witnesses().length, 0)
  const single = JSON.stringify({ query: 'query A { a }' })
  const one = newLedger()
  recordSequential(one, gql('owner', 200, single, '{"data":{"a":1}}'))
  recordSequential(one, gql('member', 403, single, '{"error":"forbidden"}'))
  assert.equal(one.pairsRecorded, 1)
  // pmr-ce4bc4bb989b (R1): pairs() exposes no field its seam-surface consumer drops (no hollow operationKey/roundId).
  assert.deepEqual(Object.keys(one.pairs()[0]!).sort(), [
    'kind',
    'memberAliveExchangeId',
    'memberCredKey',
    'memberExchangeId',
    'memberStatus',
    'method',
    'origin',
    'ownerCredKey',
    'ownerExchangeId',
    'pathAndQuery',
    'tenant',
  ])
})

test('re-witness rounds are stamped and a later round never back-fills an earlier one', () => {
  const ledger = newLedger()
  recordSequential(ledger, ex({}))
  recordSequential(ledger, denial())
  recordSequential(ledger, ex({}))
  recordSequential(ledger, denial())
  const alive = ex({
    credKey: 'member',
    pathAndQuery: '/api/me',
    responseBody: JSON.stringify({ user: { contact: 'm@x.test' } }),
  })
  recordSequential(ledger, alive)
  const ws = ledger.witnesses()
  assert.ok(ws.length >= 2, 'every re-witness round stays recorded')
  assert.deepEqual(
    ws.map(w => w.memberAliveExchange?.exchangeId ?? null),
    [...ws.slice(0, -1).map(() => null), alive.exchangeId],
  )
  const [latest] = ledger.pairs()
  assert.equal(latest!.memberAliveExchangeId, alive.exchangeId)
  assert.match(latest!.pathAndQuery, /^\/api\/admin\/reports/)
})

test('unproven soft-200 candidates are quarantined out of the denial witness count', () => {
  const ledger = newLedger()
  for (const id of [1, 2]) {
    const path = `/api/docs/${id}`
    recordSequential(
      ledger,
      ex({ pathAndQuery: path, responseBody: JSON.stringify({ doc: { id, title: 't' } }) }),
    )
    recordSequential(
      ledger,
      ex({ credKey: 'member', pathAndQuery: path, responseBody: '{"notice":"unavailable"}' }),
    )
  }
  const soft = ledger.witnesses()
  assert.ok(soft.length > 0 && soft.every(w => w.softCorroboration !== undefined))
  assert.equal(soft.filter(isDenialWitness).length, 0)
  recordSequential(ledger, ex({}))
  recordSequential(ledger, denial())
  assert.equal(ledger.witnesses().filter(isDenialWitness).length, 1)
})

test('PersonaRankPort exposes only outranks; rule-4 coverage gap keeps an undeclared side unordered', () => {
  // pmr-1e5bc5482a1d: a planner-facing coverage-gap method had no production reader (hollow wiring); the port's
  // surface is exactly what the settlement reads.
  const roles: Record<string, string> = {
    guest: 'guest',
    viewer: 'viewer',
    rev: 'clinical_reviewer',
  }
  const real = (owner: string, member: string, path: string): PersonaDenialWitness => ({
    tenant: 'acme',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: path,
    ownerExchange: { persona: owner },
    memberExchange: { persona: member },
  })
  const base = [real('rev', 'guest', '/api/a'), real('guest', 'viewer', '/api/b')]
  const port = createPersonaRankPort({
    rawRoleOf: () => null,
    roleOf: p => roles[p] ?? null,
    witnesses: base,
    verifiedSoftWitnesses: [],
  })
  assert.deepEqual(Object.keys(port), ['outranks'])
  assert.equal(port.outranks('rev', 'guest', 'acme'), false)
  assert.equal(port.outranks('rev', 'rev', 'acme'), false)
  const probed = createPersonaRankPort({
    rawRoleOf: () => null,
    verifiedSoftWitnesses: [],
    roleOf: p => roles[p] ?? null,
    witnesses: [...base, real('rev', 'viewer', '/api/b')],
  })
  assert.equal(probed.outranks('rev', 'guest', 'acme'), true)
})
