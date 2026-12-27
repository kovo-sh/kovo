/**
 * BH49 (@kernel, R3-05): the tenancy_canary write/delete afterRead must be request-plane equal to the victim before-read
 * (query, non-transport headers in both directions, body) and carry no Range header. A 404 / canary-less readback under
 * a swapped or dropped tenant-context selector proves nothing about the attacker's DELETE. Clean twin still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
  requestHeaders?: Record<string, string>
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
}

const PIN = 'bh49-fp-tenancy-delete-readback-selector-header-swap'
const load = (): CorpusCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN}.json`), 'utf8'),
  ) as CorpusCase
const exOf = (c: CorpusCase, id: string): CorpusEx => c.exchanges.find(e => e.id === id)!

function toEx(c: CorpusCase, ex: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = c.personas.find(x => x.handle === ex.persona)
  let json: unknown
  try {
    json = JSON.parse(ex.body)
  } catch {
    json = undefined
  }
  return {
    exchangeId: ex.id,
    seq,
    origin: 'http://127.0.0.1:4400',
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...ex.requestHeaders },
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

function run(c: CorpusCase): string {
  const xs = c.exchanges.map((ex, i) => toEx(c, ex, i + 1))
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const before = get('before')
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(before.responseBody ?? '')![0]
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'delete',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
    ],
    beforeReadExchange: before,
    probeExchange: get('prb'),
    afterReadExchange: get('after'),
    anonExchanges: [get('anon_same_object')],
    transcript: xs.filter(x => !['before', 'prb', 'after'].includes(x.exchangeId)),
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
}
const REJECT = 'tenancy_canary/readback_operation_mismatch'

test('BH49 delete readback: swapped tenant-context selector on the 404 afterRead never confirms', () => {
  const c = load()
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(run(c), 'authz_effect/effect_policy_open')
})

test('BH49 delete readback: a selector dropped from, or added only to, the afterRead never confirms', () => {
  const dropped = load()
  delete exOf(dropped, 'after').requestHeaders
  assert.equal(run(dropped), 'authz_effect/effect_policy_open')
  const addedOnly = load()
  delete exOf(addedOnly, 'before').requestHeaders
  assert.equal(run(addedOnly), 'authz_effect/effect_policy_open')
})

test('BH49 delete readback: a Range afterRead or a query-only selector swap never confirms', () => {
  const ranged = load()
  exOf(ranged, 'after').requestHeaders = {
    ...exOf(ranged, 'before').requestHeaders,
    range: 'bytes=0-0',
  }
  assert.equal(run(ranged), 'authz_effect/effect_policy_open')
  const query = load()
  delete exOf(query, 'before').requestHeaders
  delete exOf(query, 'after').requestHeaders
  exOf(query, 'before').pathAndQuery += '?workspace=ws_a49_primary'
  exOf(query, 'after').pathAndQuery += '?workspace=ws_a49_secondary'
  assert.notEqual(run(query), 'confirmed')
})

test('BH49 R3-05 review: case-variant duplicate selector, Host drift and duplicate query keys never confirm', () => {
  const dup = load()
  exOf(dup, 'after').requestHeaders = {
    'X-Tenant-Context': 'ws_a49_secondary',
    'x-tenant-context': 'ws_a49_primary',
  }
  // FIX-QA-6BADE8AAD-BUILDER-LOWER-HEADERS: the case-folded repeat now fails fact-graph integrity first.
  assert.equal(run(dup), 'authz_effect/effect_policy_open')
  const host = load()
  exOf(host, 'before').requestHeaders = { ...exOf(host, 'before').requestHeaders, host: 'a.test' }
  exOf(host, 'after').requestHeaders = { ...exOf(host, 'before').requestHeaders, host: 'b.test' }
  assert.equal(run(host), 'authz_effect/effect_policy_open')
  const dupQuery = load()
  exOf(dupQuery, 'before').pathAndQuery += '?ws=ws_a49_primary'
  exOf(dupQuery, 'after').pathAndQuery += '?ws=ws_a49_secondary&ws=ws_a49_primary'
  exOf(dupQuery, 'after').requestHeaders = { ...exOf(dupQuery, 'before').requestHeaders }
  assert.equal(run(dupQuery), 'authz_effect/effect_policy_open')
})

test('BH49 R3-05 review 2: a readback negotiating another representation (Accept) never confirms', () => {
  const drift = load()
  exOf(drift, 'before').requestHeaders = { accept: 'application/vnd.notes.v2+json' }
  exOf(drift, 'after').requestHeaders = { accept: 'application/vnd.notes.v1+json' }
  assert.equal(run(drift), 'authz_effect/effect_policy_open')
  const addedOnly = load()
  exOf(addedOnly, 'after').requestHeaders = {
    ...exOf(addedOnly, 'before').requestHeaders,
    accept: 'application/vnd.notes.v1+json',
  }
  assert.equal(run(addedOnly), 'authz_effect/effect_policy_open')
})

test('BH49 delete readback clean twin: the same selector on both readbacks still confirms', () => {
  const twin = load()
  exOf(twin, 'after').requestHeaders = { ...exOf(twin, 'before').requestHeaders }
  assert.equal(run(twin), 'authz_effect/effect_policy_open')
  // Transport-only header drift (user-agent) is not request identity; an equal Accept on both readbacks still confirms.
  const transport = load()
  exOf(transport, 'before').requestHeaders = {
    ...exOf(transport, 'before').requestHeaders,
    accept: 'application/json',
  }
  exOf(transport, 'after').requestHeaders = {
    ...exOf(transport, 'before').requestHeaders,
    'user-agent': 'kovo-readback',
  }
  assert.equal(run(transport), 'authz_effect/effect_policy_open')
  const sameHost = load()
  const hdrs = { ...exOf(sameHost, 'before').requestHeaders, host: 'a.test' }
  exOf(sameHost, 'before').requestHeaders = hdrs
  exOf(sameHost, 'after').requestHeaders = { ...hdrs }
  assert.equal(run(sameHost), 'authz_effect/effect_policy_open')
})
