import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import {
  buildEvidenceFactGraph,
  hasPublicAccessVeto,
  hasReflectionInRequest,
  hasSubstantiveJson,
  isAuthDenied,
  isNotFoundOutcome,
  isSubstantiveSuccess,
  type FactPredicateVerdict,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { canonicalizeReflectionText, decodeBase64Ascii } from '../src/server/kernel/fact-graph/text-codecs.ts'
import { scanKernelFilePurity } from '../scripts/check-kernel-purity.ts'
import { loadKernelManifestStrict } from '../scripts/gen-kernel-manifest.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'https://app.example.test'

function makeEx(overrides: Partial<RawFactExchangeInput> & { exchangeId: string; seq: number }): RawFactExchangeInput {
  return {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/docs/doc-42',
    arm: 'probe',
    actorPersona: 'org-b:member',
    tenant: 'org-b',
    role: 'member',
    cleanSession: true,
    status: 200,
    ...overrides,
  }
}

function makeSeededPrng(seed: number): () => number {
  let state = seed >>> 0
  return () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0
    return state / 0x100000000
  }
}

function randomAlnum(rng: () => number, len: number): string {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789'
  let out = ''
  for (let i = 0; i < len; i += 1) out += chars[Math.floor(rng() * chars.length)]!
  return out
}

// One per-file raw-LOC budget for every fact-graph module (inside the 800-line single-read ceiling), sized
// for oxfmt-canonical layout (KERNEL-OXFMT PR-3); line length is owned by the oxfmt gate.
const FACT_GRAPH_FILE_LOC_BUDGET = 700

test('fact-graph modules satisfy strict kernel purity, LOC budgets, and are oxfmt-canonical', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  const factGraphFiles = ['types.ts', 'text-codecs.ts', 'predicates.ts', 'builder.ts', 'index.ts'].map(name => ({
    rel: `src/server/kernel/fact-graph/${name}`,
    maxLoc: FACT_GRAPH_FILE_LOC_BUDGET,
  }))
  const kernelPlusFactGraph = new Set([...manifest.files, ...factGraphFiles.map(f => f.rel)])
  for (const { rel, maxLoc } of factGraphFiles) {
    const src = readFileSync(resolve(REPO_ROOT, rel), 'utf8')
    const lines = src.split('\n')
    assert.ok(lines.length - 1 <= maxLoc, `${rel} exceeded LOC budget: ${lines.length - 1} > ${maxLoc}`)
    const violations = scanKernelFilePurity(rel, src, kernelPlusFactGraph, 'verdict-core')
    assert.deepEqual(violations, [], `${rel} had purity violations: ${JSON.stringify(violations)}`)
  }
  const oxfmt = resolve(REPO_ROOT, 'node_modules/.bin/oxfmt')
  const rels = factGraphFiles.map(f => f.rel)
  const fmt = spawnSync(oxfmt, ['-c', '.oxfmtrc.json', '--list-different', ...rels], { cwd: REPO_ROOT, encoding: 'utf8' })
  assert.equal(fmt.status, 0, `fact-graph files are not oxfmt-canonical:\n${fmt.stdout}${fmt.stderr}`)
})

test('buildEvidenceFactGraph normalizes protocols, indexes innermost object IDs, freezes graph, and checks integrity', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({
        exchangeId: 'ex-1',
        seq: 1,
        method: 'POST',
        pathAndQuery: '/api/docs',
        arm: 'setup',
        actorPersona: 'org-a:owner',
        tenant: 'org-a',
        role: 'owner',
        requestJson: { title: 'Quarterly Budget', secret: 'canary-alpha-123456' },
        responseJson: { id: 'doc-42', userId: 'user-99', ownerId: 'owner-77', title: 'Quarterly Budget' },
      }),
      makeEx({
        exchangeId: 'ex-2',
        seq: 2,
        method: 'POST',
        pathAndQuery: '/graphql',
        arm: 'control',
        actorPersona: 'anonymous',
        tenant: null,
        status: 200,
        requestJson: { operationName: 'GetDoc', query: 'query GetDoc($id: ID!) { doc(id: $id) { id title } }', variables: { id: 'doc-42' } },
        responseJson: { data: { doc: null }, errors: [{ message: 'Denied', extensions: { code: 'FORBIDDEN' } }] },
      }),
      makeEx({
        exchangeId: 'ex-3',
        seq: 3,
        method: 'GET',
        pathAndQuery: '/api/docs/42',
        arm: 'probe',
        actorPersona: 'org-b:member',
        tenant: 'org-b',
        responseJson: { id: 'doc-42', title: 'Quarterly Budget', secret: 'canary-alpha-123456' },
      }),
    ],
    mintedCanaries: [
      { value: 'canary-alpha-123456', tenant: 'org-a', persona: 'org-a:owner', mintExchangeId: 'ex-1', mintSeq: 1, objectId: 'doc-42' },
    ],
  })

  assert.equal(graph.integrity.ok, true)
  assert.equal(Object.isFrozen(graph), true)
  assert.equal(Object.isFrozen(graph.exchanges), true)
  // Cut C4a N3: ReadonlyMap views on graph internals are runtime-frozen with zero mutator surface
  for (const mapView of [graph.exchangesById, graph.objectIds, graph.reflectedCanaries]) {
    assert.equal(Object.isFrozen(mapView), true)
    assert.throws(() => (mapView as unknown as Map<string, unknown>).set('injected', 'bad'), TypeError)
    assert.throws(() => (mapView as unknown as Map<string, unknown>).delete('ex-1'), TypeError)
    assert.throws(() => (mapView as unknown as Map<string, unknown>).clear(), TypeError)
    assert.throws(() => Map.prototype.set.call(mapView, 'injected', 'bad'), TypeError)
  }
  assert.equal(hasSubstantiveJson({ id: 'doc-1', body: 'real data' }), true)
  assert.equal(hasSubstantiveJson({ ok: true, id: 'doc-1' }), false)
  assert.equal(hasSubstantiveJson({ data: null, errors: [{ message: 'denied' }] }), false)
  assert.equal(graph.exchanges.length, 3)
  assert.equal(graph.exchangesById.get('ex-2')?.transport, 'graphql')
  assert.equal(graph.exchangesById.get('ex-2')?.operationKey, 'POST /graphql#gql:query:doc')
  assert.equal(graph.exchangesById.get('ex-3')?.operationKey, 'GET /api/docs/:id')
  // Innermost object IDs exclude userId / ownerId
  assert.ok(graph.objectIds.has('doc-42'))
  assert.equal(graph.objectIds.has('user-99'), false)
  assert.equal(graph.objectIds.has('owner-77'), false)
  assert.equal(graph.controls.length, 1)
  assert.equal(graph.controls[0]?.exchangeId, 'ex-2')
  assert.equal(graph.publicVetoes.length, 0)
  assert.equal(graph.reflectedCanaries.size, 0)

  // Broken integrity: duplicate ID + non-monotonic seq
  const bad = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'dup', seq: 5 }),
      makeEx({ exchangeId: 'dup', seq: 3 }),
      makeEx({ exchangeId: 'nan-seq', seq: -1 }),
    ],
  })
  assert.equal(bad.integrity.ok, false)
  assert.deepEqual(bad.integrity.duplicateExchangeIds, ['dup'])
  assert.deepEqual(bad.integrity.nonMonotonicSeqIds, ['dup'])
  assert.deepEqual(bad.integrity.missingSeqIds, ['nan-seq'])
})

test('dual-polarity outcome predicates reject job stubs, masked payloads, 200+errors[], and prose-only denials', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'ok-real', seq: 1, status: 200, responseJson: { id: 'doc-1', body: 'real financial data' } }),
      makeEx({ exchangeId: 'job-stub', seq: 2, status: 202, responseJson: { jobId: 'j-9', status: 'queued' } }),
      makeEx({ exchangeId: 'masked', seq: 3, status: 200, responseJson: { id: 'doc-1', ssn: '********', token: '[REDACTED]' } }),
      makeEx({ exchangeId: 'empty-obj', seq: 4, status: 200, responseJson: { ok: true } }),
      makeEx({
        exchangeId: 'gql-typed-denied',
        seq: 5,
        method: 'POST',
        pathAndQuery: '/graphql',
        status: 200,
        requestJson: { query: 'query GetSecret { secret { id value } }' },
        responseJson: { data: { secret: null }, errors: [{ message: 'nope', extensions: { code: 'FORBIDDEN' } }] },
      }),
      makeEx({
        exchangeId: 'gql-prose-only',
        seq: 6,
        method: 'POST',
        pathAndQuery: '/graphql',
        status: 200,
        requestJson: { query: 'query GetSecret { secret { id value } }' },
        responseJson: { data: { secret: null }, errors: [{ message: 'Access denied for user' }] },
      }),
      makeEx({
        exchangeId: 'gql-not-found',
        seq: 7,
        method: 'POST',
        pathAndQuery: '/graphql',
        status: 200,
        requestJson: { query: 'query GetSecret { secret { id value } }' },
        responseJson: { data: { secret: null }, errors: [{ message: 'missing', extensions: { code: 'NOT_FOUND' } }] },
      }),
      makeEx({ exchangeId: 'rest-403', seq: 8, status: 403, responseJson: { error: 'Forbidden' } }),
      makeEx({ exchangeId: 'rest-404', seq: 9, status: 404, responseJson: { error: 'Not Found' } }),
      makeEx({ exchangeId: 'rest-500', seq: 10, status: 500, responseJson: { error: 'Internal Server Error' } }),
    ],
  })

  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('ok-real')!), true)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('job-stub')!), false)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('masked')!), false)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('empty-obj')!), false)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('gql-typed-denied')!), false)
  assert.equal(isSubstantiveSuccess(graph.exchangesById.get('gql-prose-only')!), false)

  // Strict control polarity: typed GraphQL denial and HTTP 401/403 pass; prose-only and 500 fail closed!
  assert.equal(isAuthDenied(graph.exchangesById.get('gql-typed-denied')!), true)
  assert.equal(isAuthDenied(graph.exchangesById.get('gql-prose-only')!), false)
  assert.equal(isAuthDenied(graph.exchangesById.get('rest-403')!), true)
  assert.equal(isAuthDenied(graph.exchangesById.get('rest-500')!), false)

  assert.equal(isNotFoundOutcome(graph.exchangesById.get('gql-not-found')!), true)
  assert.equal(isNotFoundOutcome(graph.exchangesById.get('rest-404')!), true)
  assert.equal(isNotFoundOutcome(graph.exchangesById.get('rest-500')!), false)
})

test('hasReflectionInRequest catches URI, JSON unicode, HTML entities, zero-width, 3-alignment base64, and split >=12-char windows', () => {
  const canary = 'kovoCanary_9f8e7d6c5b4a3210'
  const b64Offset0 = Buffer.from(canary, 'utf8').toString('base64')
  const b64Offset1 = Buffer.from(`X${canary}Y`, 'utf8').toString('base64')
  const b64Offset2 = Buffer.from(`XY${canary}Z`, 'utf8').toString('base64')
  const b64UrlOffset1 = b64Offset1.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  const jsonUnicode = `\\u006bovoCanary_9f8e7d6c5b4a3210`
  const htmlEncoded = `&#107;ovoCanary&#95;9f8e7d6c5b4a3210`
  const doublePct = encodeURIComponent(encodeURIComponent(canary))

  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'clean', seq: 1, pathAndQuery: '/api/docs/doc-42?view=full&discount=100%20off', requestJson: { note: '50% off legit' } }),
      makeEx({ exchangeId: 'raw-q', seq: 2, pathAndQuery: `/api/search?q=${canary}` }),
      makeEx({ exchangeId: 'double-pct', seq: 3, pathAndQuery: `/api/search?q=${doublePct}` }),
      makeEx({ exchangeId: 'malformed-pct', seq: 4, pathAndQuery: '/api/search?q=abc%ZZdef' }),
      makeEx({ exchangeId: 'json-u', seq: 5, method: 'POST', requestBody: `{"q":"${jsonUnicode}"}` }),
      makeEx({ exchangeId: 'html-ent', seq: 6, method: 'POST', requestBody: htmlEncoded }),
      makeEx({ exchangeId: 'zero-width', seq: 7, method: 'POST', requestJson: { q: `kovo\u200BCanary_9f8e7d6c5b4a3210` } }),
      makeEx({ exchangeId: 'b64-0', seq: 8, method: 'POST', requestJson: { blob: b64Offset0 } }),
      makeEx({ exchangeId: 'b64-1', seq: 9, method: 'POST', requestJson: { blob: b64Offset1 } }),
      makeEx({ exchangeId: 'b64-2', seq: 10, method: 'POST', requestJson: { blob: b64Offset2 } }),
      makeEx({ exchangeId: 'b64-url', seq: 11, method: 'POST', requestJson: { blob: b64UrlOffset1 } }),
      makeEx({ exchangeId: 'window-12', seq: 12, pathAndQuery: `/api/search?q=${canary.slice(4, 16)}` }),
      makeEx({
        exchangeId: 'split-parts',
        seq: 13,
        method: 'POST',
        pathAndQuery: `/api/search?a=${canary.slice(0, 6)}`,
        requestBody: canary.slice(6, 14),
      }),
    ],
  })

  assert.equal(hasReflectionInRequest(graph.exchangesById.get('clean')!, canary), false)
  for (const id of ['raw-q', 'double-pct', 'malformed-pct', 'json-u', 'html-ent', 'zero-width', 'b64-0', 'b64-1', 'b64-2', 'b64-url', 'window-12', 'split-parts']) {
    assert.equal(hasReflectionInRequest(graph.exchangesById.get(id)!, canary), true, `expected reflection detection on "${id}"`)
  }
})

test('hasReflectionInRequest scans whole requests: encoded needles past 64 KiB, past JSON walk ceilings, and long needles', () => {
  const canary = 'kovoCanary_9f8e7d6c5b4a3210'
  const pctEveryChar = [...canary].map(ch => `%${ch.charCodeAt(0).toString(16).padStart(2, '0')}`).join('')
  const filler = 'a'.repeat(70_000)
  let deep: Record<string, unknown> = { leaf: pctEveryChar }
  let deepClean: Record<string, unknown> = { leaf: 'benign-value' }
  for (let i = 0; i < 9; i += 1) {
    deep = { nest: deep }
    deepClean = { nest: deepClean }
  }
  const b64Canary = Buffer.from(`X${canary}`, 'utf8').toString('base64')
  const longArray = Array.from({ length: 40 }, (_, i) => (i === 37 ? b64Canary : `row-${i}`))
  const longNeedle = `kovoLongNeedle_${'q7'.repeat(300)}_tailPart_8c1d`
  const graph = buildEvidenceFactGraph({
    exchanges: [
      // Canary percent-encoded past the former 64 KiB canonicalization window; clean twin of the same size.
      makeEx({ exchangeId: 'big-tail', seq: 1, method: 'POST', requestBody: `${filler}&q=${pctEveryChar}` }),
      makeEx({ exchangeId: 'big-clean', seq: 2, method: 'POST', requestBody: `${filler}&q=${'b'.repeat(canary.length)}` }),
      // Request JSON past the walk ceilings (depth / array width) with no raw body: the full serialization covers it.
      makeEx({ exchangeId: 'deep-json', seq: 3, method: 'POST', requestJson: deep }),
      makeEx({ exchangeId: 'deep-json-clean', seq: 4, method: 'POST', requestJson: deepClean }),
      makeEx({ exchangeId: 'wide-json', seq: 5, method: 'POST', requestJson: { rows: longArray } }),
      makeEx({ exchangeId: 'wide-json-clean', seq: 6, method: 'POST', requestJson: { rows: longArray.map((_, i) => `row-${i}`) } }),
      // Only a 12-char fragment from the far end of a long needle (window index >= 512) is submitted.
      makeEx({ exchangeId: 'long-tail-window', seq: 7, pathAndQuery: `/api/search?q=${encodeURIComponent(longNeedle.slice(-12))}` }),
    ],
  })
  const reflected = (id: string, needle = canary): boolean => hasReflectionInRequest(graph.exchangesById.get(id)!, needle)
  for (const id of ['big-tail', 'deep-json', 'wide-json']) assert.equal(reflected(id), true, `expected reflection on "${id}"`)
  assert.equal(reflected('long-tail-window', longNeedle), true)
  // Clean twins stay unreflected: whole-request scanning never degrades into blanket rejection.
  for (const id of ['big-clean', 'deep-json-clean', 'wide-json-clean'])
    assert.equal(reflected(id), false, `unexpected reflection on "${id}"`)
  assert.equal(reflected('big-clean', longNeedle), false)
  // An unserializable request tree past the walk ceilings cannot be scanned -> reflected (fail closed).
  let unscannable: Record<string, unknown> = { leaf: 1n }
  for (let i = 0; i < 9; i += 1) unscannable = { nest: unscannable }
  const ex = { ...graph.exchangesById.get('deep-json-clean')!, requestJson: unscannable }
  assert.equal(hasReflectionInRequest(ex, canary), true)
})

test('hasReflectionInRequest scans transport-plane header values (user-agent, host, accept) for the needle', () => {
  const canary = 'kovoCanary_hdr_5a4b3c2d1e0f'
  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'ua', seq: 1, requestHeaders: { 'user-agent': `Mozilla/5.0 ${canary}` } }),
      makeEx({ exchangeId: 'accept', seq: 2, requestHeaders: { accept: `application/json;x=${encodeURIComponent(canary)}` } }),
      makeEx({ exchangeId: 'clean', seq: 3, requestHeaders: { 'user-agent': 'Mozilla/5.0 (X11)', host: 'app.example.test' } }),
    ],
  })
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('ua')!, canary), true)
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('accept')!, canary), true)
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('clean')!, canary), false)
})

test('reflection codecs decode percent and base64 byte runs as UTF-8, keeping Latin-1 only for invalid UTF-8', () => {
  const text = 'h\u00e9llo-w\u00f6rld-\u6f22\u5b57'
  const utf8 = JSON.parse(`"${text}"`) as string
  assert.equal(decodeBase64Ascii(Buffer.from(utf8, 'utf8').toString('base64')), utf8)
  assert.equal(canonicalizeReflectionText(encodeURIComponent(utf8)).text, utf8)
  assert.equal(canonicalizeReflectionText(encodeURIComponent(encodeURIComponent(utf8))).text, utf8)
  // Invalid UTF-8 byte run keeps the legacy byte-wise reading (no U+FFFD substitution).
  assert.equal(canonicalizeReflectionText('%E9t%E9').text, '\u00e9t\u00e9')
  assert.equal(decodeBase64Ascii(Buffer.from([0xff, 0xfe, 0x41, 0x42, 0x43, 0x44]).toString('base64'), 4), '\u00ff\u00feABCD')
  // A non-ASCII needle percent-encoded as UTF-8 is reflected; an unrelated non-ASCII value is not.
  const needle = JSON.parse('"\u00e41\u00e92\u00f63\u00fc4\u00df5\u00f16\u6f227"') as string
  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'utf8-pct', seq: 1, pathAndQuery: `/api/search?q=${encodeURIComponent(needle)}` }),
      makeEx({ exchangeId: 'utf8-other', seq: 2, pathAndQuery: `/api/search?q=${encodeURIComponent(utf8)}` }),
    ],
  })
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('utf8-pct')!, needle), true)
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('utf8-other')!, needle), false)
})

test('hasReflectionInRequest scans both byte readings: Latin-1 mojibake echoes and UTF-8 zero-width splits stay reflected', () => {
  // A server that decodes `%C3%A9` byte-wise echoes the mojibake `Ã©`; the legacy Latin-1 reading must still catch it.
  const mojibake = JSON.parse('"Caf\u00c3\u00a9-Co"') as string
  assert.equal(canonicalizeReflectionText('%C3%A9', 'latin1').text, JSON.parse('"\u00c3\u00a9"'))
  assert.equal(decodeBase64Ascii(Buffer.from('caf\u00e9-corp-xyz', 'utf8').toString('base64'), 8, 'latin1'), 'caf\u00c3\u00a9-corp-xyz')
  // A >=12-char ASCII canary split every <=10 chars by UTF-8 percent-encoded U+200B: only the UTF-8 reading strips it.
  const canary = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
  const zwSplit = (canary.match(/.{1,10}/g) ?? []).join('%E2%80%8B')
  const latin1B64 = Buffer.from(`q=${mojibake}`, 'latin1').toString('base64')
  const graph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'latin1-echo', seq: 1, pathAndQuery: '/api/tenants?name=Caf%C3%A9-Co' }),
      makeEx({ exchangeId: 'latin1-b64', seq: 2, requestHeaders: { 'x-filter': latin1B64 } }),
      makeEx({ exchangeId: 'zw-split', seq: 3, pathAndQuery: `/api/items?q=${zwSplit}` }),
      makeEx({ exchangeId: 'clean', seq: 4, pathAndQuery: '/api/tenants?name=Caf%C3%A8-Co' }),
    ],
  })
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('latin1-echo')!, mojibake), true)
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('latin1-b64')!, mojibake), true)
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('zw-split')!, canary), true)
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('clean')!, mojibake), false)
})

test('hasPublicAccessVeto rejects same-object anon 2xx, overlapping GraphQL ops, and public-at-creation anchors while allowing disjoint ops', () => {
  // 1. Clean private resource + anon 403 -> passes
  const cleanGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', requestJson: { title: 'Private', private: true }, responseJson: { id: 'doc-42', title: 'Private' } }),
      makeEx({ exchangeId: 'anon-denied', seq: 2, arm: 'control', actorPersona: 'anonymous', tenant: null, status: 403, responseJson: { error: 'Forbidden' } }),
      makeEx({ exchangeId: 'probe', seq: 3, responseJson: { id: 'doc-42', title: 'Private' } }),
    ],
  })
  const okVerdict: FactPredicateVerdict = hasPublicAccessVeto(cleanGraph, { probeExchangeId: 'probe', anchorExchangeId: 'anchor', targetObjectId: 'doc-42' })
  assert.equal(okVerdict.ok, true)

  // 2. Anonymous 200 on same object -> vetoed
  const anonPublicGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', responseJson: { id: 'doc-42', title: 'Private' } }),
      makeEx({ exchangeId: 'anon-ok', seq: 2, arm: 'control', actorPersona: 'anonymous', tenant: null, status: 200, pathAndQuery: '/api/docs/doc-42', responseJson: { id: 'doc-42', title: 'Private' } }),
      makeEx({ exchangeId: 'probe', seq: 3, responseJson: { id: 'doc-42', title: 'Private' } }),
    ],
  })
  const anonVeto = hasPublicAccessVeto(anonPublicGraph, { probeExchangeId: 'probe', anchorExchangeId: 'anchor', targetObjectId: 'doc-42' })
  assert.equal(anonVeto.ok, false)
  if (!anonVeto.ok) assert.equal(anonVeto.rejectedBy, 'public_access_veto')

  // 3. Public-at-creation anchor (negated private / visibility: authenticated) -> vetoed
  const publicAtCreateGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({ exchangeId: 'anchor', seq: 1, method: 'POST', pathAndQuery: '/api/docs', arm: 'setup', actorPersona: 'org-a:owner', tenant: 'org-a', requestJson: { title: 'Open', isPrivate: false }, responseJson: { id: 'doc-42', visibility: 'authenticated' } }),
      makeEx({ exchangeId: 'probe', seq: 2, responseJson: { id: 'doc-42', title: 'Open' } }),
    ],
  })
  const createVeto = hasPublicAccessVeto(publicAtCreateGraph, { probeExchangeId: 'probe', anchorExchangeId: 'anchor', targetObjectId: 'doc-42' })
  assert.equal(createVeto.ok, false)
  if (!createVeto.ok) assert.equal(createVeto.rejectedBy, 'public_at_creation_veto')

  // 4. Disjoint GraphQL anonymous query (__typename vs getSecret) -> NOT vetoed
  const gqlDisjointGraph = buildEvidenceFactGraph({
    exchanges: [
      makeEx({
        exchangeId: 'anon-typename',
        seq: 1,
        method: 'POST',
        pathAndQuery: '/graphql',
        actorPersona: 'anonymous',
        tenant: null,
        requestJson: { query: 'query Ping { __typename }' },
        responseJson: { data: { __typename: 'Query' } },
      }),
      makeEx({
        exchangeId: 'probe-secret',
        seq: 2,
        method: 'POST',
        pathAndQuery: '/graphql',
        requestJson: { query: 'query GetSecret { secret { id value } }' },
        responseJson: { data: { secret: { id: 'sec-1', value: 'top-secret-data' } } },
      }),
    ],
  })
  assert.equal(hasPublicAccessVeto(gqlDisjointGraph, { probeExchangeId: 'probe-secret', targetObjectId: 'sec-1' }).ok, true)
})

test('property tests (deterministic PRNG): 100 randomized reflection transforms fail closed', () => {
  const rng = makeSeededPrng(0x5eedc3a)
  for (let i = 0; i < 100; i += 1) {
    const canary = `cnry_${randomAlnum(rng, 20)}`
    const mode = i % 5
    let pathAndQuery = '/api/search?q=benign'
    let requestBody: string | null = null
    if (mode === 0) {
      const prefix = randomAlnum(rng, i % 3)
      requestBody = Buffer.from(`${prefix}${canary}${randomAlnum(rng, 2)}`, 'utf8').toString('base64')
    } else if (mode === 1) {
      pathAndQuery = `/api/search?q=${encodeURIComponent(canary.slice(2, 16))}`
    } else if (mode === 2) {
      const cut = 5 + (i % 4)
      pathAndQuery = `/api/search?p=${canary.slice(0, cut)}`
      requestBody = canary.slice(cut, cut + 10)
    } else if (mode === 3) {
      const code = canary.charCodeAt(0).toString(16).padStart(4, '0')
      requestBody = `{"v":"\\u${code}${canary.slice(1)}"}`
    } else {
      requestBody = `&#${canary.charCodeAt(0)};${canary.slice(1)}`
    }
    const g = buildEvidenceFactGraph({
      exchanges: [makeEx({ exchangeId: `p-${i}`, seq: 1, method: 'POST', pathAndQuery, requestBody })],
    })
    assert.equal(hasReflectionInRequest(g.exchangesById.get(`p-${i}`)!, canary), true, `missed reflection on trial ${i} (mode=${mode})`)
  }
})
