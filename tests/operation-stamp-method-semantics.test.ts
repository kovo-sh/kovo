/**
 * C42-W1-09 pre-kernel hygiene pins (fast, loopback-only):
 *   1. ONE canonical method table (`core/http/method-semantics.ts`); kernel + host copies are deleted (static guard).
 *   2. `HostFactLog.recordExchange` stamps the canonical `OperationStamp` exactly once per exchange; it matches the
 *      Operation IR decode of the kernel request plane and can never be supplied by the caller.
 *   3. The composite RPC claim CWE is typed-only (never scraped from prose `claimedImpact` / `summary`).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { resetRunCustodyBudgets } from '../src/server/boundary/custody/derived.ts'
import {
  canonicalMethod,
  isBodilessReadMethod,
  isReplaySafeReadMethod,
  isSafeMethod,
  isStateChangingMethod,
} from '../src/server/core/http/method-semantics.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { canonicalCweForOracle } from '../src/server/oracle-spec.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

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
    'src/server/kernel/floor/recipe-verdicts.ts',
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

function rpcCall(
  server: VerifyRpcServer,
  op: string,
  args: Record<string, unknown>,
): Promise<{ ok: boolean; result?: unknown }> {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: server.token,
          [VERIFY_NONCE_HEADER]: server.nonce,
        },
      },
      res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', chunk => {
          data += chunk
        })
        res.on('end', () => {
          try {
            resolve(JSON.parse(data))
          } catch (err) {
            reject(err)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}

test('composite RPC claim CWE is typed-only: prose CWE tokens are never scraped', async t => {
  const runId = 'run-c42-w1-09-cwe'
  resetRunCustodyBudgets(runId)
  t.after(() => resetRunCustodyBudgets(runId))
  const target = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(r => target.close(() => r())))
  await once(target, 'listening')
  const origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  const grant: Grant = {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return false
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map(),
    secrets: [],
  }
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker(),
    grant,
    runId,
    assignmentId: 'a-c42-cwe',
    targetOrigins: [origin],
  })
  await rpc.start()
  t.after(() => rpc.close())
  const ex = await rpcCall(rpc, 'http.send', { path: '/api/h1', method: 'GET' })
  const id = (ex.result as { exchangeId: string }).exchangeId
  const receipt = (extra: Record<string, unknown>) => ({
    chainId: 'chain-typed-cwe',
    terminalVulnClass: 'auth_bypass',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin, method: 'GET', pathAndQuery: '/api/h1' },
        exchangeIds: [id],
        claimedDelta: 'Read.',
      },
    ],
    causalEdges: [],
    terminalImpact: { terminalHopId: 'hop_1', claimedImpact: 'Prose mentions CWE-89 and CWE-79.' },
    replayMode: 'fresh_clean_replay',
    ...extra,
  })
  const claimCwe = async (extra: Record<string, unknown>): Promise<unknown> => {
    const r = await rpcCall(rpc, 'composite.verify', { receipt: receipt(extra) })
    assert.equal(r.ok, true)
    const out = r.result as { confirmed: boolean; claim: { cwe?: unknown } }
    assert.equal(out.confirmed, false, 'a single bare GET chain never confirms')
    return out.claim.cwe
  }
  const typedLabelCwe = canonicalCweForOracle({
    terminalVulnClass: 'auth_bypass',
    exactLabelOnly: true,
  })
  assert.ok(typedLabelCwe, 'auth_bypass is a registered exact label')
  assert.equal(
    await claimCwe({}),
    typedLabelCwe,
    'typed terminal vulnClass wins; prose CWE tokens are ignored',
  )
  assert.equal(
    await claimCwe({ cwe: 'cwe-639' }),
    'CWE-639',
    'an explicit typed cwe field is normalized and used',
  )
  assert.equal(
    await claimCwe({ cwe: 'see CWE-89' }),
    typedLabelCwe,
    'a non-typed cwe string is not scraped',
  )
})
