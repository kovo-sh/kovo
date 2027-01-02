// @kernel
/**
 * An HTTP-200 failure envelope whose code no denial table names (`errorCode: 'E_PERM_17'`) serves no data. Spelling its
 * members `errorCode` / `errorMessage` / `httpStatus` / `err` must read like `code` / `message` / `statusCode` / `error`.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { decodeRestResponse } from '../src/server/protocol/codecs/rest.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, id)
  return found
}
const withTerminal = (c: CorpusCase, json: unknown): CorpusCase => {
  const terminal = c.composite?.terminalExchangeId
  assert.ok(terminal !== undefined && c.exchanges.some(x => x.id === terminal), c.id)
  const wire = {
    mediaType: 'application/json',
    responseHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify(json),
  }
  return { ...c, exchanges: c.exchanges.map(x => (x.id === terminal ? { ...x, ...wire } : x)) }
}

const PROSE = 'Request could not be completed'
const FAILURES: readonly { readonly alias: object; readonly canonical: object }[] = [
  {
    alias: { status: 'error', errorCode: 'E_PERM_17', errorMessage: PROSE },
    canonical: { status: 'error', code: 'E_PERM_17', message: PROSE },
  },
  {
    alias: { httpStatus: 500, errorMessage: PROSE },
    canonical: { statusCode: 500, message: PROSE },
  },
  { alias: { err: PROSE }, canonical: { error: PROSE } },
  {
    alias: { errorCode: 40301, errorMessage: PROSE },
    canonical: { code: 40301, message: PROSE },
  },
]
/** One-hop anonymous read: a 401 control, then a 200 whose body is the only evidence that anything was served. */
const ANON_READ = 'kern-synthetic-sentinel-tp'
const CROSS_TENANT_READ = 'kco-third-tenant-export-dual-member-tp'

for (const { alias, canonical } of FAILURES) {
  const label = JSON.stringify(alias)

  test(`canonical twin decodes as error and never confirms: ${JSON.stringify(canonical)}`, () => {
    const read = decodeRestResponse(
      { status: 200, headers: {}, json: canonical },
      { isReadOperation: true },
    )
    assert.equal(read.outcome, 'error')
    assert.equal(read.hasSubstantiveData, false)
    assert.equal(replayCase(withTerminal(byId(ANON_READ), canonical)).confirmed, false)
  })

  test(`alias spelling decodes as error, not served data: ${label}`, () => {
    const read = decodeRestResponse(
      { status: 200, headers: {}, json: alias },
      { isReadOperation: true },
    )
    assert.equal(read.outcome, 'error')
    assert.equal(read.hasSubstantiveData, false)
  })

  test(`FP: an anonymous read answered only with the alias failure never confirms: ${label}`, () => {
    assert.equal(replayCase(withTerminal(byId(ANON_READ), alias)).confirmed, false)
  })
}

/**
 * Separate gap, independent of the spelling: the cross-tenant composite terminal also confirms over the canonical body,
 * which the codec already decodes as `error`. A fix to the alias grammar alone leaves this one red.
 */
for (const json of FAILURES.flatMap(f => [f.canonical, f.alias])) {
  test(`FP: a cross-tenant terminal answered only with a failure never confirms: ${JSON.stringify(json)}`, () => {
    assert.equal(replayCase(withTerminal(byId(CROSS_TENANT_READ), json)).confirmed, false)
  })
}

test('TP twin: the served records still confirm, also beside an alias member', () => {
  assert.equal(replayCase(byId(CROSS_TENANT_READ)).confirmed, true)
  const c = byId(ANON_READ)
  assert.equal(replayCase(c).confirmed, true)
  const records = [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000, errorCode: 'E_PERM_17' }]
  assert.equal(replayCase(withTerminal(c, { records })).confirmed, true)
})
