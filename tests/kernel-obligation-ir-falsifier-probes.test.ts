/**
 * Kernel obligation-IR falsifier probes against HEAD: deterministic, `$0`, tests-only characterizations of five kernel
 * readings an obligation IR would have to preserve. Each probe prints one `[falsifier:Fn]` summary line and fails only
 * when a structural invariant it relies on breaks.
 *
 * - F3  `seqOrderValid` unsequenced-pair leniency: does it drive any confirmed tenancy-canary corpus verdict?
 * - F4  lossy `''` folds: custody-view `responseText` and intra-tenant-RBAC `serializedState`.
 * - F5  `isReadbackOfAnchor` vs `EvidenceView.bind(['object'])` differential.
 * - F6  window-quiet differential: `isBetweenSeq` / `creditsBetweenSeq` vs custody-view `mayLieIn`.
 * - F9  oracle fact adapter: are pre-parsed request bodies reconstructed into wire text?
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { type TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { sealFactTranscript } from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4410'

const log = (probe: string, msg: string): void => console.log(`[falsifier:${probe}] ${msg}`)

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusExchange {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusExchange[]
}

const loadCorpus = (): CorpusCase[] =>
  readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusCase)

/** Minimal synthetic oracle exchange. */
function ex(id: string, o: Partial<TenancyCanaryExchange> = {}): TenancyCanaryExchange {
  return {
    exchangeId: id,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/items/item_a1',
    requestHeaders: { authorization: 'Bearer probe-owner-a-token' },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"item_a1"}',
    actorPersona: 'owner_a',
    actorTenant: 'tenant-a',
    actorRole: 'owner',
    ...o,
  }
}
/** The adapter-built fact of each exchange (one graph, so seq / host order are shared). */
function factsOf(xs: readonly TenancyCanaryExchange[]): FactExchange[] {
  const g = buildOracleFactGraph(xs)
  return xs.map(x => {
    const f = g.exchangesById.get(oracleFactId(x))
    assert.ok(f, `fact ${x.exchangeId} built`)
    return f
  })
}

test('F9: oracle fact adapter reconstructs wire text from pre-parsed request objects', () => {
  const wire = '{"b":1,  "a":2}'
  const parsed = JSON.parse(wire) as unknown
  const dupWire = '{"id":"item_a1","id":"item_b1"}'
  const dupParsed = JSON.parse(dupWire) as unknown
  const xs = [
    ex('wireText', { seq: 1, method: 'POST', requestBody: wire }),
    ex('preParsed', { seq: 2, method: 'POST', requestBody: parsed }),
    ex('dupWire', { seq: 3, method: 'POST', requestBody: dupWire }),
    ex('dupPreParsed', { seq: 4, method: 'POST', requestBody: dupParsed }),
  ]
  const facts = factsOf(xs)
  const view = sealFactCustodyView(facts)
  assert.ok(view, 'custody view seals')
  const rows = facts.map((f, i) => {
    const p = view.requestPayload(f)
    const sealed = sealFactTranscript([f])
    const r = sealed?.ref(f.exchangeId)
    const op = sealed && r && !('kind' in r) ? sealed.decodedOperation(r) : null
    return {
      id: xs[i]!.exchangeId,
      factRequestBody: f.requestBody,
      payloadKind: p.kind,
      decode: op === null ? 'unsealed' : op.ok ? 'ok' : `${op.source}:${op.reason}`,
    }
  })
  log('F9', `rows ${JSON.stringify(rows)}`)
  const row = (id: string) => rows.find(r => r.id === id)!
  const reconstructed =
    row('preParsed').payloadKind === 'wire' && row('preParsed').factRequestBody !== wire
  const dupHidden = row('dupWire').decode !== row('dupPreParsed').decode
  const corpusPreParsed = loadCorpus().reduce(
    (n, c) => n + c.exchanges.filter(e => e.requestJson !== undefined).length,
    0,
  )
  log(
    'F9',
    `adapter re-serializes pre-parsed bodies as wire=${reconstructed} (Whole<A> sees adapter text, not wire);` +
      ` duplicate-key contradiction lost via pre-parse=${dupHidden}; corpus exchanges with pre-parsed` +
      ` requestJson=${corpusPreParsed}`,
  )
  assert.equal(row('wireText').factRequestBody, wire, 'raw wire text is kept byte-for-byte')
  assert.equal(row('wireText').payloadKind, 'wire')
  assert.deepEqual(
    JSON.parse(row('preParsed').factRequestBody ?? 'null'),
    parsed,
    'any reconstruction is at least value-faithful',
  )
})
