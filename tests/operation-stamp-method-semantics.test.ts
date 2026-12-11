/**
 * C42-W1-09 pre-kernel hygiene pins (fast, loopback-only):
 *   1. ONE canonical method table (`core/http/method-semantics.ts`); kernel + host copies are deleted (static guard).
 *   2. `HostFactLog.recordExchange` stamps the canonical `OperationStamp` exactly once per exchange; it matches the
 *      Operation IR decode of the kernel request plane and can never be supplied by the caller.
 *   3. The composite RPC claim CWE is typed-only (never scraped from prose `claimedImpact` / `summary`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  canonicalMethod,
  isBodilessReadMethod,
  isReplaySafeReadMethod,
  isSafeMethod,
  isStateChangingMethod,
} from '../src/server/core/http/method-semantics.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4010'

test('method semantics: one fail-closed table (replay-safe read ⊂ safe; unknown / non-string is never a read)', () => {
  const rows: Array<[unknown, boolean, boolean, boolean]> = [
    // method, replaySafeRead, bodilessRead, safe
    ['GET', true, true, true],
    [' get ', true, true, true],
    ['HEAD', true, true, true],
    ['OPTIONS', true, false, true],
    ['TRACE', false, false, true],
    ['QUERY', false, false, true],
    ['POST', false, false, false],
    ['PATCH', false, false, false],
    ['DELETE', false, false, false],
    ['ALL', false, false, false],
    ['', false, false, false],
    [undefined, false, false, false],
    [42, false, false, false],
  ]
  for (const [m, read, bodiless, safe] of rows) {
    assert.equal(isReplaySafeReadMethod(m), read, `replay-safe read ${String(m)}`)
    assert.equal(isBodilessReadMethod(m), bodiless, `bodiless read ${String(m)}`)
    assert.equal(isSafeMethod(m), safe, `safe ${String(m)}`)
    assert.equal(isStateChangingMethod(m), !safe, `state-changing ${String(m)}`)
  }
  assert.equal(canonicalMethod(' post '), 'POST')
})

test('static guard: kernel oracles carry no private READ_METHODS / SAFE_READ_METHODS table copies', () => {
  const files = [
    'src/server/oracle-invariants.ts',
    'src/server/kernel/wire-leaves.ts',
    'src/server/kernel/oracles/flow-canary.ts',
    'src/server/kernel/oracles/tenancy-visibility.ts',
    'src/server/kernel/oracles/effect-typing.ts',
    'src/server/kernel/oracles/header-contract.ts',
    'src/server/proof-kernel/publicness.ts',
    'src/server/protocol/codecs/rest.ts',
  ]
  const tableCopy =
    /new Set\(\[\s*'GET',\s*'HEAD'(?:,\s*'OPTIONS')?\s*\]\)|\(\?:GET\|HEAD\|OPTIONS\)\$/
  for (const f of files)
    assert.doesNotMatch(
      readFileSync(join(ROOT, f), 'utf8'),
      tableCopy,
      `${f} re-types the read-method table`,
    )
})

const base = (over: Partial<HostExchangeFactInput>): HostExchangeFactInput => ({
  exchangeId: 'ex_1',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/items/7',
  status: 200,
  requestHeaders: {},
  rawRequestBody: null,
  responseHeaders: { 'content-type': 'application/json' },
  rawResponseBody: '{"id":7}',
  ...over,
})

test('OperationStamp: stamped once per exchange, equal to the Operation IR decode, frozen', () => {
  const log = new HostFactLog()
  const inputs: HostExchangeFactInput[] = [
    base({ exchangeId: 'ex_get' }),
    base({
      exchangeId: 'ex_post',
      method: 'post',
      pathAndQuery: '/api/items',
      rawRequestBody: '{"name":"a"}',
      requestHeaders: { 'content-type': 'application/json' },
    }),
    base({
      exchangeId: 'ex_gql_q',
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ query: 'query Item { item(id: 7) { id } }' }),
    }),
    base({
      exchangeId: 'ex_gql_m',
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ query: 'mutation Rm { deleteItem(id: 7) { id } }' }),
    }),
    base({
      exchangeId: 'ex_malformed',
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: '{"query": ',
    }),
  ]
  for (const input of inputs) {
    const fact = log.recordExchange(input)
    const dec = decodeProtocolRequest({
      origin: fact.origin,
      method: fact.method,
      path: fact.pathAndQuery,
      headers: fact.requestHeaders,
      ...(fact.rawRequestBody !== null ? { body: fact.rawRequestBody } : {}),
    })
    assert.deepEqual(
      { ...fact.operation },
      {
        safeRead: isReplaySafeReadMethod(fact.method),
        transport: dec.transport,
        operationKey: dec.operationKey,
        isReadOperation: dec.isReadOperation,
      },
      input.exchangeId,
    )
    assert.ok(Object.isFrozen(fact.operation), `${input.exchangeId} stamp is frozen`)
    assert.equal(
      log.getExchange(fact.exchangeId)?.operation,
      fact.operation,
      'one stamp per exchange (no re-derivation)',
    )
  }
  const [get, post, q, m] = ['ex_get', 'ex_post', 'ex_gql_q', 'ex_gql_m'].map(
    id => log.getExchange(id)!.operation,
  )
  assert.equal(get!.safeRead, true)
  assert.equal(post!.safeRead, false)
  assert.equal(q!.transport, 'graphql')
  assert.equal(
    q!.safeRead,
    false,
    'a POST GraphQL query is a protocol read, never a replay-safe read method',
  )
  assert.equal(q!.isReadOperation, true)
  assert.equal(m!.isReadOperation, false)
  assert.notEqual(q!.operationKey, m!.operationKey, 'multiplexed ops never collapse onto one key')
})

test('OperationStamp: a caller-supplied stamp is ignored (host-derived only, fail closed)', () => {
  const log = new HostFactLog()
  const forged = {
    safeRead: true,
    transport: 'rest',
    operationKey: 'GET /api/items',
    isReadOperation: true,
  }
  const fact = log.recordExchange({
    ...base({ exchangeId: 'ex_forge', method: 'DELETE', pathAndQuery: '/api/items/7' }),
    operation: forged,
  } as HostExchangeFactInput)
  assert.equal(fact.operation.safeRead, false)
  assert.equal(fact.operation.isReadOperation, false)
  assert.equal(fact.operation.operationKey, 'DELETE /api/items/:id')
})
