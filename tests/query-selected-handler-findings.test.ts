/**
 * An app may pick its handler by a parameter (`/index.php?action=a`). Two such handlers proven vulnerable are two
 * findings a person can tell apart; one handler asked with other data stays one. Real run, prove host, kernel, surface
 * ledger and store over a loopback app; each proof is a two-round `query_differential`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { DatabaseSync } from 'node:sqlite'
import test, { type TestContext } from 'node:test'
import type { Finding } from '../src/domain.ts'
import { account, realSwarmRuntime } from './helpers/real-swarm-runtime.ts'

/** Every path answers from the one query its `above` input is spliced into, in the query or a JSON body. */
async function startShop(t: TestContext): Promise<string> {
  const db = new DatabaseSync(':memory:')
  db.exec('CREATE TABLE items (name TEXT, price INT)')
  db.exec("INSERT INTO items VALUES ('pen', 50), ('book', 150), ('lamp', 250)")
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += chunk))
    req.on('end', () => {
      res.setHeader('content-type', 'application/json')
      try {
        const sent = new URL(req.url ?? '/', 'http://app.test').searchParams.get('above')
        const above = sent ?? JSON.parse(raw).above
        const rows = db.prepare(`SELECT name, price FROM items WHERE price > ${above}`).all()
        res.end(JSON.stringify({ items: rows }))
      } catch {
        res.statusCode = 400
        res.end('{"error":"bad request"}')
      }
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
    db.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function shopRun(t: TestContext, declared: readonly string[] = []) {
  const origin = await startShop(t)
  const { rt, store, runId } = await realSwarmRuntime(t, {
    target: origin,
    personas: { alice: account('t1') },
  })
  for (const path of declared) {
    const route = { origin, method: 'POST', path, source: 'source_attested' } as const
    assert.equal(rt.surfaceLedger.recordDiscovery(route).kind, 'recorded')
  }
  /** `request`: the script's `fetch` arguments, with `v` for the minted value. Returns the finding its receipt names. */
  const proveWith = async (request: string, hypothesis?: string): Promise<string> => {
    const out = await rt.kernel.runProofScript({
      ...{ oracle: 'query_differential', mode: 'sqli_boolean' },
      ...(hypothesis === undefined ? {} : { hypothesis }),
      script: `const bp = kovo.mint('booleanPair', { baseValue: '100', style: 'numeric' })
const send = v => kovo.user('alice').fetch(${request})
await kovo.control('baseline', () => send(bp.base))
await send(bp.trueArm)
await send(bp.falseArm)`,
    })
    assert.equal(out.confirmed, true, `${request}: ${out.reasonCode}`)
    assert.ok(out.receiptId)
    return out.receiptId
  }
  const post = (path: string, fields = '', hypothesis?: string) =>
    proveWith(`'${path}', { method: 'POST', json: { above: v${fields} } }`, hypothesis)
  const findings = () => store.queryFindings(runId)
  const finding = (id: string): Finding & { readonly endpoint?: string } =>
    findings().find(f => f.id === id)!
  /** The key of a finding on `endpoint`, as stored before a handler was part of it. */
  const formerHash = (endpoint: string) =>
    createHash('sha256')
      .update(`${origin}|${endpoint}|POST|mutated:param:above|CWE-89`)
      .digest('hex')
  return { proveWith, post, findings, finding, formerHash }
}

test('two actions of one script are two findings with their own title and route; a repeat is one', async t => {
  const run = await shopRun(t)
  const a = await run.post('/index.php?action=a')
  const b = await run.post('/index.php?action=b')
  assert.notEqual(a, b)
  assert.equal(await run.post('/index.php?action=b'), b)
  assert.equal(run.findings().length, 2)
  for (const [id, route] of [
    [a, '/index.php?action=a'],
    [b, '/index.php?action=b'],
  ] as const) {
    assert.ok(run.finding(id).title.endsWith(`POST ${route}`), run.finding(id).title)
    assert.equal(run.finding(id).endpoint, route)
  }
})

test('the changed input never names a handler, and a worker title still names the one proven', async t => {
  const run = await shopRun(t)
  const get = (action: string) =>
    run.proveWith(`'/index.php?action=${action}&above=' + encodeURIComponent(v)`, 'Price filter')
  const [a, b] = [await get('a'), await get('b')]
  assert.equal(await get('a'), a)
  assert.deepEqual(
    [a, b].map(id => run.finding(id).title),
    ['Price filter (/index.php?action=a)', 'Price filter (/index.php?action=b)'],
  )
})

test('one action with other ids, pages, tokens, search phrases or parameter order is one finding', async t => {
  const run = await shopRun(t)
  const a = await run.post('/index.php?action=a&module=shop')
  for (const query of [
    'module=shop&action=a',
    'action=a&module=shop&id=7&page=2',
    'action=a&module=shop&id=8&page=3',
    'action=a&module=shop&id=3f2b8c1e-5d4a-4f6b-9c7d-0a1b2c3d4e5f',
    'action=a&module=shop&state=9fA2kLm07QxZ81bTn4',
    'action=a&module=shop&q=blue%20pens',
  ])
    assert.equal(await run.post(`/index.php?${query}`), a, query)
  assert.notEqual(await run.post('/index.php?action=b&module=shop'), a)
  assert.equal(run.findings().length, 2)
})

test('where source declares the actions, no other word splits one: search, sort order or tracking', async t => {
  const run = await shopRun(t, ['/index.php?action=a', '/index.php?action=b'])
  const a = await run.post('/index.php?action=a')
  for (const extra of ['q=pen', 'q=book', 'sort=asc', 'sort=desc', 'utm_source=mail'])
    assert.equal(await run.post(`/index.php?${extra}&action=a`), a, extra)
  assert.notEqual(await run.post('/index.php?action=b&sort=asc'), a)
  assert.equal(run.findings().length, 2)
})

test('a declared action sent in the body is its own finding too', async t => {
  const run = await shopRun(t, ['/index.php?action=a', '/index.php?action=b'])
  const a = await run.post('/index.php', `, action: 'a'`)
  const b = await run.post('/index.php', `, action: 'b'`)
  assert.notEqual(a, b)
  assert.equal(await run.post('/index.php', `, action: 'a', note: 'pen'`), a)
  assert.equal(run.finding(b).endpoint, '/index.php?action=b')
})

test('a finding no parameter names a handler of keeps its former hash, beside one that has its own', async t => {
  const run = await shopRun(t, ['/orders?command=approve'])
  const plain = await run.post('/index.php')
  const sorted = await run.post('/orders?sort=asc')
  assert.equal(await run.post('/orders?sort=desc'), sorted)
  const approve = await run.post('/orders?command=approve')
  const hashOf = (id: string) => run.finding(id).fingerprintHash
  assert.equal(hashOf(plain), run.formerHash('/index.php'))
  assert.equal(hashOf(sorted), run.formerHash('/orders'))
  assert.notEqual(approve, sorted)
  assert.notEqual(hashOf(approve), run.formerHash('/orders'))
  assert.equal(run.findings().length, 3)
})
