/**
 * One request anti-reflection input for every caller (pmr-8150c50c03f7, after pmr-bdb79e9e654a): `reflectedRequestTokensOf`
 * reads parser readings + raw wire text + decoded wire leaves, and reports `unreadable` when no complete set exists.
 * `extractHostTargetMarkers` and `collectServerMintedEntityIds` used to read the parser readings only, so the middle
 * copy of a thrice-repeated JSON key and JSON inside a percent-encoded form field passed as host-observed markers.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { reflectedRequestTokensOf } from '../src/server/kernel/support/hydrate-4.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  collectServerMintedEntityIds,
  extractHostTargetMarkers,
  type HostTargetMarkers,
} from '../src/server/v8-oracle-hydrate.ts'

const KEY = 'hydrate-4-shared-request-reflection-key-0123456789abcdef'
const ACTOR = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as const
const KNOWN: ReadonlySet<string> = new Set(['org-a', 'org-victim'])
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const JSON_CT = { 'content-type': 'application/json' }

function entry(
  requestBody: string,
  requestHeaders: Record<string, string>,
  json: unknown,
  method = 'GET',
  path = '/api/v1/exports/full',
): HostTranscriptEntry {
  const step: ImpactStep = {
    id: 'prb',
    arm: 'probe',
    method,
    status: 200,
    actor: ACTOR,
    route: path,
    pathAndQuery: path,
    requestHeaders,
    requestBody,
    json,
    body: JSON.stringify(json),
  }
  const base: HostTranscriptEntry = {
    exchangeId: 'prb',
    step,
    seq: 1,
    timestampMs: 1_700_000_000_000,
    actorPersona: ACTOR.handle,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

const formJson = (tenant: string): string =>
  `format=csv&meta=${encodeURIComponent(JSON.stringify({ scope: tenant }))}`
const dup3 = (v: string): string => `{"q":"first","q":"${v}","q":"last"}`
const markerList = (m: HostTargetMarkers): string[] =>
  m.kind === 'markers'
    ? [...m.markers]
    : [`<${m.kind}>`, ...(m.kind === 'clipped' ? m.seenMarkers : m.pathMarkers)]
const markers = (e: HostTranscriptEntry): string[] => markerList(extractHostTargetMarkers(e, KNOWN))

test('@kernel host target markers: a tenant echoed from the middle copy of a thrice-repeated JSON key is reflection', () => {
  const resp = { tenantId: 'org-victim' }
  assert.deepEqual(markers(entry(dup3('org-other'), JSON_CT, resp)), ['org-victim'], 'clean twin')
  assert.deepEqual(markers(entry(dup3('org-victim'), JSON_CT, resp)), [])
})

test('@kernel host target markers: a tenant echoed from percent-encoded JSON in a form field is reflection', () => {
  const resp = { tenantId: 'org-victim' }
  assert.deepEqual(markers(entry(formJson('org-other'), FORM, resp)), ['org-victim'], 'clean twin')
  assert.deepEqual(markers(entry(formJson('org-victim'), FORM, resp)), [])
})

test('@kernel host target markers: a k=v tenant past 4096 chars stays reflection (pmr-bdb79e9e654a)', () => {
  const resp = { tenantId: 'org-victim' }
  const long = (t: string) => JSON.stringify({ note: `${'n'.repeat(4200)} scope=${t}` })
  assert.deepEqual(markers(entry(long('org-other'), JSON_CT, resp)), ['org-victim'], 'clean twin')
  assert.deepEqual(markers(entry(long('org-victim'), JSON_CT, resp)), [])
})

test('@kernel server-minted ids: an id echoed from a repeated JSON key or a form-encoded JSON field is not minted', () => {
  const resp = { id: 'ent_7731a', status: 'ok' }
  const minted = (body: string, h: Record<string, string>) => [
    ...collectServerMintedEntityIds([entry(body, h, resp, 'POST', '/api/v1/items')]),
  ]
  assert.deepEqual(minted(dup3('ent_other'), JSON_CT), ['ent_7731a'], 'clean twin')
  assert.deepEqual(minted(dup3('ent_7731a'), JSON_CT), [])
  assert.deepEqual(minted(formJson('ent_other'), FORM), ['ent_7731a'], 'form clean twin')
  assert.deepEqual(minted(formJson('ent_7731a'), FORM), [])
})

test('@kernel server-minted ids: an unreadable (truncated) request body mints nothing, even for an id it may echo', () => {
  const resp = { id: 'ent_7731a', status: 'ok' }
  const big = JSON.stringify({
    id: 'ent_7731a',
    ids: Array.from({ length: 5000 }, (_, i) => `x${i}`),
  })
  const cut = entry(big, JSON_CT, resp, 'POST', '/api/v1/items')
  assert.equal(reflectedRequestTokensOf(cut).kind, 'unreadable')
  assert.deepEqual([...collectServerMintedEntityIds([cut])], [], 'unreadable request: fail closed')
  const twin = entry(JSON.stringify({ name: 'n' }), JSON_CT, resp, 'POST', '/api/v1/items')
  assert.deepEqual(
    [...collectServerMintedEntityIds([twin])],
    ['ent_7731a'],
    'readable clean twin still mints',
  )
})

test('@kernel reflected request tokens: an unreadable body is a typed unreadable branch (never an empty marker set) even when path has a tenant', () => {
  const big = JSON.stringify({ ids: Array.from({ length: 5000 }, (_, i) => `x${i}`) })
  const e = entry(big, JSON_CT, { tenantId: 'org-victim' })
  assert.equal(reflectedRequestTokensOf(e).kind, 'unreadable')
  assert.deepEqual(
    markers(e),
    ['<unreadable>'],
    'no complete anti-reflection set: admits no response marker',
  )
  const onPath = entry(big, JSON_CT, { tenantId: 'org-victim' }, 'GET', '/api/v1/orgs/org-a/x')
  assert.deepEqual(
    markers(onPath),
    ['<unreadable>', 'org-a'],
    'QA-7D9F4030B: unreadable keeps path org-a typed as unreadable, never a readable marker set of path org-a alone',
  )
  const dtd = entry(
    '<!DOCTYPE x [<!ENTITY a "b">]><x/>',
    { 'content-type': 'application/xml' },
    { rows: [{ tenantId: 'org-a' }, { tenantId: 'org-victim' }] },
    'GET',
    '/api/v1/orgs/org-a/x',
  )
  assert.equal(reflectedRequestTokensOf(dtd).kind, 'unreadable')
  assert.deepEqual(
    markers(dtd),
    ['<unreadable>', 'org-a'],
    'DTD-refused XML body stays typed unreadable',
  )
  const ok = reflectedRequestTokensOf(entry(formJson('org-q'), FORM, {}))
  assert.equal(ok.kind, 'complete')
  assert.ok(ok.kind === 'complete' && ok.tokens.has('org-q'))
})

test('@kernel R3-05 review: trailing-& form JSON, opaque text, request headers, and dup3 array/unicode copies stay reflected', () => {
  const resp = { tenantId: 'org-victim' }
  // Trailing '&' makes wire-leaves decodeForm fall back to opaque; loose k=v + decode still strips the echo.
  assert.deepEqual(markers(entry(`${formJson('org-other')}&`, FORM, resp)), ['org-victim'])
  assert.deepEqual(markers(entry(`${formJson('org-victim')}&`, FORM, resp)), [])
  // Middle duplicate JSON key carrying an array or JSON unicode escape.
  const dupArr = (v: string) => `{"q":"first","q":["x","${v}"],"q":"last"}`
  assert.deepEqual(markers(entry(dupArr('org-other'), JSON_CT, resp)), ['org-victim'])
  assert.deepEqual(markers(entry(dupArr('org-victim'), JSON_CT, resp)), [])
  assert.deepEqual(
    markers(entry('{"q":"first","q":"org\\u002dvictim","q":"last"}', JSON_CT, resp)),
    [],
  )
  // Nested duplicate-key JSON inside a percent-encoded form field.
  const formDup = `meta=${encodeURIComponent('{"q":"first","q":"org\\u002dvictim","q":"last"}')}`
  assert.deepEqual(markers(entry(formDup, FORM, resp)), [])
  // Opaque plain-text body and request header echo.
  assert.deepEqual(
    markers(entry('export org-other please', { 'content-type': 'text/plain' }, resp)),
    ['org-victim'],
  )
  assert.deepEqual(
    markers(entry('export org-victim please', { 'content-type': 'text/plain' }, resp)),
    [],
  )
  assert.deepEqual(markers(entry('', { 'x-scope': 'org-other' }, resp)), ['org-victim'])
  assert.deepEqual(markers(entry('', { 'x-scope': 'org-victim' }, resp)), [])
})
