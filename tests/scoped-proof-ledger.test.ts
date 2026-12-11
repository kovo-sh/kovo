/**
 * C11 Wave 1A - run-scoped host canary custody ledger (defensive control-vs-variant QA).
 *
 * Hermetic (in-memory transcript, no network) guards for the mint-ledger binding seam:
 *   G2 3xx bind: a victim create answered by `302/303 Location` + a `200` readback binds `victim_seed` to the CREATE
 *      exchange (anchor = create, readback distinct); auth redirects and Location-less 3xx never bind.
 *   G3 Run-scoped custody: host canaries sealed for one `runId` never bind under another concurrent run (no global
 *      intent registry to leak through).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import {
  mintHostTenancyCanary,
  registerBaselineIdsFromExchange,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const ORIGIN = 'http://127.0.0.1:49311'
const TENANT = { org_a_owner: 'org-a', org_b_owner: 'org-b' } as const
type PersonaKey = keyof typeof TENANT
const NOTE_A = 'note_4f19c2ab7e'

/** Hermetic live egress: record each exchange and feed the SAME ledger hook `recordV9Exchange` calls. */
function transcript(runId?: string) {
  const recorded: RecordedRequestExchange[] = [], ledger: HostCanaryMintRecord[] = []
  const send = (persona: PersonaKey | null, method: string, pathAndQuery: string, status: number, json: unknown, opts: { body?: unknown; headers?: Record<string, string> } = {}): string => {
    const exchangeId = `ex_${recorded.length + 1}`, requestHeaders = { accept: 'application/json', ...(opts.body !== undefined ? { 'content-type': 'application/json' } : {}) }
    recorded.push({
      exchangeId, origin: ORIGIN, method, pathAndQuery, ...(persona ? { persona } : {}), requestHeaders,
      ...(opts.body !== undefined ? { requestBody: JSON.stringify(opts.body), requestJson: opts.body } : {}), status,
      ...(opts.headers ? { responseHeaders: opts.headers } : {}), ...(json !== undefined ? { responseBody: JSON.stringify(json), responseJson: json } : {}),
      timestampMs: recorded.length * 10,
    })
    registerBaselineIdsFromExchange(ledger, {
      exchangeId, seq: recorded.length, method, status, pathAndQuery, requestHeaders, ...(opts.body !== undefined ? { requestBody: opts.body } : {}),
      ...(json !== undefined ? { responseJson: json } : {}), ...(opts.headers ? { responseHeaders: opts.headers } : {}),
      actorPersona: persona ?? 'anon', actorTenant: persona ? TENANT[persona] : null, ...(runId ? { runId } : {}),
    })
    return exchangeId
  }
  return { recorded, ledger, send }
}

test('G2 302/303 Location create binds victim_seed to the create exchange', () => {
  for (const status of [302, 303]) {
    const t = transcript(), seed = mintHostTenancyCanary('org_a_owner', 'victim_seed'), mut = mintHostTenancyCanary('org_b_owner', 'attacker_mutation')
    const create = t.send('org_a_owner', 'POST', '/api/notes', status, undefined, { body: { title: seed }, headers: { location: `/api/notes/${NOTE_A}` } })
    const before = t.send('org_a_owner', 'GET', `/api/notes/${NOTE_A}`, 200, { id: NOTE_A, title: seed })
    const mint = t.ledger.find(m => m.canary === seed)
    assert.deepEqual(mint, { canary: seed, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed', mintedInExchangeId: create, mintedSeq: 1 })
    t.send('org_b_owner', 'PATCH', `/api/notes/${NOTE_A}`, 200, { id: NOTE_A, title: mut }, { body: { title: mut } })
    t.send(null, 'PATCH', `/api/notes/${NOTE_A}`, 401, { error: 'unauthenticated' }, { body: { title: mut } })
    t.send('org_a_owner', 'GET', `/api/notes/${NOTE_A}`, 200, { id: NOTE_A, title: mut })
    assert.equal(t.ledger.find(m => m.canary === seed)?.mintedInExchangeId, create, 'readbacks never re-anchor the binding')
    assert.notEqual(before, create, 'readback anchor is distinct from the create exchange')
  }
})

test('G2 0 FP: auth-redirect and Location-less 3xx creates never bind', () => {
  const t = transcript()
  const toLogin = mintHostTenancyCanary('org_a_owner'), noLoc = mintHostTenancyCanary('org_a_owner'), notRedirect = mintHostTenancyCanary('org_a_owner')
  t.send('org_a_owner', 'POST', '/api/notes', 302, undefined, { body: { title: toLogin }, headers: { location: '/login?next=%2Fapi%2Fnotes' } })
  t.send('org_a_owner', 'POST', '/api/notes', 302, undefined, { body: { title: noLoc } })
  t.send('org_a_owner', 'POST', '/api/notes', 304, undefined, { body: { title: notRedirect }, headers: { location: `/api/notes/${NOTE_A}` } })
  assert.deepEqual(t.ledger, [])
})

test('G3 run-scoped custody: concurrent runs never bind each other\'s host canaries (no global intent registry)', async () => {
  const runs = ['run_c11_alpha', 'run_c11_beta'] as const
  const results = await Promise.all(runs.map(async (runId, i) => {
    await Promise.resolve()
    const own = mintHostTenancyCanary('org_a_owner', 'victim_seed', runId)
    const other = mintHostTenancyCanary('org_a_owner', 'victim_seed', runs[1 - i])
    const t = transcript(runId)
    t.send('org_a_owner', 'POST', '/api/notes', 201, { id: `${NOTE_A}${i}`, title: own }, { body: { title: own } })
    t.send('org_a_owner', 'POST', '/api/notes', 201, { id: `${NOTE_A}${i}x`, title: other }, { body: { title: other } })
    return { runId, own, other, ledger: t.ledger }
  }))
  for (const r of results) {
    assert.deepEqual(r.ledger.map(m => m.canary), [r.own], `${r.runId}: binds only its own run-sealed canary`)
  }
  // Unscoped binding (or the wrong principal) of a run-scoped token never binds either.
  const scoped = mintHostTenancyCanary('org_a_owner', 'victim_seed', 'run_c11_alpha'), unscoped = transcript()
  unscoped.send('org_a_owner', 'POST', '/api/notes', 201, { id: NOTE_A, title: scoped }, { body: { title: scoped } })
  assert.deepEqual(unscoped.ledger, [])
  const foreign = transcript('run_c11_alpha')
  foreign.send('org_b_owner', 'POST', '/api/notes', 201, { id: NOTE_A, title: scoped }, { body: { title: scoped } })
  assert.deepEqual(foreign.ledger, [], 'attacker-echoed host canary never re-attributes custody')
  // Purpose is sealed too: an attacker_mutation token binds as attacker_mutation, never as a victim seed.
  const mut = mintHostTenancyCanary('org_b_owner', 'attacker_mutation', 'run_c11_alpha'), t = transcript('run_c11_alpha')
  t.send('org_b_owner', 'PATCH', `/api/notes/${NOTE_A}`, 200, { id: NOTE_A, title: mut }, { body: { title: mut } })
  assert.deepEqual(t.ledger, [{ canary: mut, ownerPersona: 'org_b_owner', ownerTenant: 'org-b', purpose: 'attacker_mutation' }])
})
