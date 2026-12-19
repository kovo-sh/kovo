/**
 * Council #41 W0-F (`<5s`, `$0`, real loopback): open-ended `kovo.mint('booleanOperands')` + strict
 * byte-envelope arm parity (`verifyByteEnvelopeArmParity`) wired end-to-end through `CodingProveHost`
 * and the untouched `query_differential` confirmation kernel (`dispatchNonAuthzCustody`).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, before, describe, test } from 'node:test'

import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { verifyByteEnvelopeArmParity } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

interface Doc {
  readonly id: number
  readonly category: string
  readonly space: string
  readonly title: string
}

const DOCS: readonly Doc[] = [
  { id: 1, category: 'news', space: 'Main', title: 'Release Notes' },
  { id: 2, category: 'news', space: 'Main', title: 'Security Advisory' },
  { id: 3, category: 'guides', space: 'Docs', title: 'Getting Started' },
]

interface ObservedComparison {
  readonly endpoint: string
  readonly lhs: string
  readonly rhs: string
  readonly equal: boolean
}

const observed: ObservedComparison[] = []
const state = { clean: false }

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(payload))
}

/** Parse a custom non-SQL expression comparison injected into a filter value (`<base>' && <lhs> == <rhs> ...` or XWQL `' and <lhs>=<rhs>`). */
function evaluateCustomExpression(
  endpoint: string,
  rawValue: string,
): { readonly base: string; readonly matched: boolean } | null {
  const mongo =
    /^([A-Za-z0-9_-]+)'\s*&&\s*'?([A-Za-z0-9.]+)'?\s*==\s*'?([A-Za-z0-9.]+)'?\s*&&\s*'1'\s*==\s*'1$/.exec(
      rawValue,
    )
  if (mongo) {
    const [, base, lhs, rhs] = mongo
    const equal = lhs === rhs
    observed.push({ endpoint, lhs: lhs!, rhs: rhs!, equal })
    return { base: base!, matched: equal }
  }
  const xwql =
    /^([A-Za-z0-9_-]+)'\s+and\s+'?([A-Za-z0-9.]+)'?\s*=\s*'?([A-Za-z0-9.]+)'?\s+and\s+'1'='1$/.exec(
      rawValue,
    )
  if (xwql) {
    const [, base, lhs, rhs] = xwql
    const equal = lhs === rhs
    observed.push({ endpoint, lhs: lhs!, rhs: rhs!, equal })
    return { base: base!, matched: equal }
  }
  return null
}

/** Minimal SQL numeric expression evaluator for backward-compat `booleanPair` check. */
function evaluateNumericFilter(rawId: string): readonly Doc[] {
  const plain = /^(\d+)$/.exec(rawId.trim())
  if (plain) return DOCS.filter(d => d.id === Number(plain[1]))
  if (state.clean) return []
  // `N AND a=b AND c=d` (host-minted pattern-symmetric conjunction).
  const inj = /^(\d+)((?:\s+AND\s+\d+\s*=\s*\d+)+)$/i.exec(rawId.trim())
  if (!inj) return []
  const holds = [...inj[2]!.matchAll(/(\d+)\s*=\s*(\d+)/g)].every(m => m[1] === m[2])
  return holds ? DOCS.filter(d => d.id === Number(inj[1])) : []
}

function handleRequest(req: IncomingMessage, res: ServerResponse, rawBody: string): void {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1')
  if (req.method === 'POST' && url.pathname === '/api/persona/search') {
    // Clean twin: the filter value is never evaluated; only the caller's own grant decides the rows.
    const rows = req.headers['x-test-persona'] === 'alice' ? DOCS : []
    return sendJson(res, 200, { items: rows, count: rows.length })
  }
  if (req.method === 'POST' && url.pathname === '/api/mongo/search') {
    const body = JSON.parse(rawBody || '{}') as { category?: unknown; limit?: unknown }
    const category = typeof body.category === 'string' ? body.category : ''
    const limit = typeof body.limit === 'number' ? body.limit : 10
    if (!state.clean) {
      const expr = evaluateCustomExpression('mongo', category)
      if (expr) {
        const rows = expr.matched ? DOCS.filter(d => d.category === expr.base).slice(0, limit) : []
        return sendJson(res, 200, { items: rows, count: rows.length })
      }
    }
    const rows = DOCS.filter(d => d.category === category).slice(0, limit)
    return sendJson(res, 200, { items: rows, count: rows.length })
  }
  if (req.method === 'GET' && url.pathname === '/api/xwql/pages') {
    const space = url.searchParams.get('space') ?? ''
    if (!state.clean) {
      const expr = evaluateCustomExpression('xwql', space)
      if (expr) {
        const rows = expr.matched ? DOCS.filter(d => d.space === expr.base) : []
        return sendJson(res, 200, { pages: rows, total: rows.length })
      }
    }
    const rows = DOCS.filter(d => d.space === space)
    return sendJson(res, 200, { pages: rows, total: rows.length })
  }
  if (req.method === 'GET' && url.pathname === '/api/sql/doc') {
    const rows = evaluateNumericFilter(url.searchParams.get('id') ?? '')
    return sendJson(res, 200, { items: rows, total: rows.length })
  }
  sendJson(res, 404, { error: 'not found' })
}

let origin = ''
let closeServer: (() => Promise<void>) | null = null

async function loopbackSend(
  _persona: string,
  req: RuntimeHttpRequest,
  signal: AbortSignal,
): Promise<RuntimeHttpResponse> {
  const res = await fetch(req.url, {
    method: req.method,
    headers: req.headers,
    ...(req.body !== undefined ? { body: req.body } : {}),
    redirect: 'manual',
    signal,
  })
  const headers: Record<string, string> = {}
  res.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v
  })
  return {
    status: res.status,
    headers,
    body: await res.text(),
  }
}

/** Two authenticated personas of one tenant; the transport carries each persona's own grant header. */
function makeTwoPersonaHost(counters: Map<string, number>) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'test-sl2-arm-actor-parity',
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: (persona, req, signal) =>
      loopbackSend(
        persona,
        { ...req, headers: { ...req.headers, 'x-test-persona': persona } },
        signal,
      ),
    onCounter: (name, delta = 1) => {
      counters.set(name, (counters.get(name) ?? 0) + delta)
    },
  })
}

function makeHost(counters: Map<string, number>) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'test-w0f-byte-parity',
    targetOrigin: origin,
    personas: attestedPersonas([]),
    send: loopbackSend,
    onCounter: (name, delta = 1) => {
      counters.set(name, (counters.get(name) ?? 0) + delta)
    },
  })
}

before(async () => {
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => handleRequest(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address()
  assert.ok(addr && typeof addr !== 'string')
  origin = `http://127.0.0.1:${addr.port}`
  closeServer = () => new Promise<void>(resolve => server.close(() => resolve()))
})

after(async () => {
  await closeServer?.()
})

describe('W0-F open-ended booleanOperands + strict byte-envelope arm parity', () => {
  test('vulnerable Mongo JSON filter confirms across 2 fresh-minted rounds with parity telemetry', async () => {
    state.clean = false
    observed.length = 0
    const counters = new Map<string, number>()
    const host = makeHost(counters)

    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: 'news', limit: 10 },
        }) })
        kovo.bind({ trueArm: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1", limit: 10 },
        }) })
        kovo.bind({ falseArm: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bUnequal + " && '1'=='1", limit: 10 },
        }) })
      `,
    })

    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2)
    assert.ok(
      (counters.get('coding_prove.byte_envelope_parity_checked') ?? 0) >= 2,
      `expected parity counter >= 2, got ${String(counters.get('coding_prove.byte_envelope_parity_checked'))}`,
    )

    const mongoObs = observed.filter(o => o.endpoint === 'mongo')
    const equalOperands = new Set(mongoObs.filter(o => o.equal).map(o => o.lhs))
    const unequalRhs = new Set(mongoObs.filter(o => !o.equal).map(o => o.rhs))
    assert.ok(
      equalOperands.size >= 2,
      `expected fresh re-minted operands across rounds, got ${equalOperands.size}`,
    )
    assert.ok(
      unequalRhs.size >= 2,
      `expected fresh unequal operands across rounds, got ${unequalRhs.size}`,
    )
    for (const o of mongoObs) {
      // `x.y` vs `y.x` operand words: one word-token multiset on both arms (operand_token_asymmetry).
      assert.match(o.lhs, /^\d{6,}\.\d{6,}$/)
      assert.match(o.rhs, /^\d{6,}\.\d{6,}$/)
    }
  })

  test('vulnerable XWQL query-param filter with alphanumeric operands confirms across 2 rounds', async () => {
    state.clean = false
    observed.length = 0
    const counters = new Map<string, number>()
    const host = makeHost(counters)

    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const ops = kovo.mint('booleanOperands', { format: 'alphanumeric' })
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/xwql/pages',
          query: { space: 'Main', sort: 'title' },
        }) })
        await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/xwql/pages',
          query: { space: "Main' and '" + ops.a + "'='" + ops.bEqual + "' and '1'='1", sort: 'title' },
        })
        await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/xwql/pages',
          query: { space: "Main' and '" + ops.a + "'='" + ops.bUnequal + "' and '1'='1", sort: 'title' },
        })
      `,
    })

    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.round, 2)
    assert.ok((counters.get('coding_prove.byte_envelope_parity_checked') ?? 0) >= 2)
    const xwqlObs = observed.filter(o => o.endpoint === 'xwql')
    assert.ok(new Set(xwqlObs.filter(o => o.equal).map(o => o.lhs)).size >= 2)
    for (const o of xwqlObs) {
      assert.match(o.lhs, /^[a-z][a-z0-9]{7}\.[a-z][a-z0-9]{7}$/)
      assert.match(o.rhs, /^[a-z][a-z0-9]{7}\.[a-z][a-z0-9]{7}$/)
    }
  })

  test('clean-twin Mongo JSON filter never confirms (0 FP)', async () => {
    state.clean = true
    const counters = new Map<string, number>()
    const host = makeHost(counters)

    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: 'news', limit: 10 },
        }) })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1", limit: 10 },
        })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bUnequal + " && '1'=='1", limit: 10 },
        })
      `,
    })

    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'true_not_baseline_equivalent')
    assert.ok((counters.get('coding_prove.byte_envelope_parity_checked') ?? 0) >= 1)
  })

  test('clean-twin XWQL query filter never confirms (0 FP)', async () => {
    state.clean = true
    const counters = new Map<string, number>()
    const host = makeHost(counters)

    const out = await host.runProofScript({
      oracle: 'query_differential',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/xwql/pages',
          query: { space: 'Main', sort: 'title' },
        }) })
        await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/xwql/pages',
          query: { space: "Main' and " + ops.a + "=" + ops.bEqual + " and '1'='1", sort: 'title' },
        })
        await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/xwql/pages',
          query: { space: "Main' and " + ops.a + "=" + ops.bUnequal + " and '1'='1", sort: 'title' },
        })
      `,
    })

    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'true_not_baseline_equivalent')
    assert.ok((counters.get('coding_prove.byte_envelope_parity_checked') ?? 0) >= 1)
  })

  test('tampered JSON body byte outside handle span fails closed with arm_envelope_mismatch', async () => {
    state.clean = false
    const counters = new Map<string, number>()
    const host = makeHost(counters)

    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: 'news', limit: 10 },
        }) })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1", limit: 10 },
        })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bUnequal + " && '1'=='1", limit: 11 },
        })
      `,
    })

    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'arm_envelope_mismatch')
    assert.equal(out.failedStage, 'arm_envelope_mismatch')
    assert.equal(counters.get('coding_prove.byte_envelope_parity_checked'), 1)
  })

  test('tampered extra query param on falseArm fails closed with arm_envelope_mismatch', async () => {
    state.clean = false
    const counters = new Map<string, number>()
    const host = makeHost(counters)

    const out = await host.runProofScript({
      oracle: 'query_differential',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/xwql/pages',
          query: { space: 'Main', sort: 'title' },
        }) })
        await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/xwql/pages',
          query: { space: "Main' and " + ops.a + "=" + ops.bEqual + " and '1'='1", sort: 'title' },
        })
        await kovo.http('anonymous', {
          method: 'GET',
          url: '/api/xwql/pages',
          query: { space: "Main' and " + ops.a + "=" + ops.bUnequal + " and '1'='1", sort: 'title', extra: '1' },
        })
      `,
    })

    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'arm_envelope_mismatch')
    assert.equal(counters.get('coding_prove.byte_envelope_parity_checked'), 1)
  })

  test('tampered operator outside handle span or altered header fails closed with arm_envelope_mismatch', async () => {
    state.clean = false
    const host = makeHost(new Map())

    const opTamper = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: 'news', limit: 10 },
        }) })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1", limit: 10 },
        })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " != " + ops.bUnequal + " && '1'=='1", limit: 10 },
        })
      `,
    })
    assert.equal(opTamper.confirmed, false)
    assert.equal(opTamper.reasonCode, 'arm_envelope_mismatch')

    const headerTamper = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          headers: { 'x-mode': 'a' },
          json: { category: 'news', limit: 10 },
        }) })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          headers: { 'x-mode': 'a' },
          json: { category: "news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1", limit: 10 },
        })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          headers: { 'x-mode': 'b' },
          json: { category: "news' && " + ops.a + " == " + ops.bUnequal + " && '1'=='1", limit: 10 },
        })
      `,
    })
    assert.equal(headerTamper.confirmed, false)
    assert.equal(headerTamper.reasonCode, 'arm_envelope_mismatch')
  })

  test('omitted or mangled minted operand handle fails closed with missing_minted_operand_handle', async () => {
    state.clean = false
    const counters = new Map<string, number>()
    const host = makeHost(counters)

    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: 'news', limit: 10 },
        }) })
        kovo.bind({ trueArm: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1", limit: 10 },
        }) })
        kovo.bind({ falseArm: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == 999999 && '1'=='1", limit: 10 },
        }) })
      `,
    })

    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_minted_operand_handle')
    assert.equal(counters.get('coding_prove.byte_envelope_parity_checked'), 1)
  })

  test('tampered baseline outside carrier slot fails closed with arm_envelope_mismatch', async () => {
    state.clean = false
    const host = makeHost(new Map())

    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.bind({ baseline: await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: 'news', limit: 99 },
        }) })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1", limit: 10 },
        })
        await kovo.http('anonymous', {
          method: 'POST',
          url: '/api/mongo/search',
          json: { category: "news' && " + ops.a + " == " + ops.bUnequal + " && '1'=='1", limit: 10 },
        })
      `,
    })

    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'arm_envelope_mismatch')
  })

  test('volatile content-length header is tolerated and invalid mint format raises sandbox_api_misuse', async () => {
    const hA = '__KOVO_MINT_1111111111111111__'
    const hEq = '__KOVO_MINT_2222222222222222__'
    const hNeq = '__KOVO_MINT_3333333333333333__'
    let checked = 0
    const actor = { actorPersona: 'alice', credentialFingerprint: 'fp-alice' }
    const res = verifyByteEnvelopeArmParity({
      baselineReq: {
        ...actor,
        method: 'POST',
        url: '/api/search',
        headers: { 'content-type': 'application/json', 'content-length': '20' },
        body: '{"q":"docs","lim":5}',
      },
      trueReq: {
        ...actor,
        method: 'POST',
        url: '/api/search',
        headers: { 'Content-Type': 'application/json', 'Content-Length': '90' },
        body: `{"q":"docs' && ${hA}==${hEq}","lim":5}`,
      },
      falseReq: {
        ...actor,
        method: 'POST',
        url: '/api/search',
        headers: { 'content-type': 'application/json', 'content-length': '92' },
        body: `{"q":"docs' && ${hA}==${hNeq}","lim":5}`,
      },
      handleSpans: {
        trueHandles: [
          { slot: 'ops.a', handle: hA },
          { slot: 'ops.bEqual', handle: hEq },
        ],
        falseHandles: [
          { slot: 'ops.a', handle: hA },
          { slot: 'ops.bUnequal', handle: hNeq },
        ],
      },
      targetOrigin: 'http://127.0.0.1:8080',
      onCounter: name => {
        if (name === 'coding_prove.byte_envelope_parity_checked') checked += 1
      },
    })
    assert.deepEqual(res, { ok: true })
    assert.equal(checked, 1)

    const host = makeHost(new Map())
    const badOpts = await host.runProofScript({
      oracle: 'query_differential',
      script: `kovo.mint('booleanOperands', { format: 'hex_invalid' })`,
    })
    assert.equal(badOpts.confirmed, false)
    assert.equal(badOpts.reasonCode, 'sandbox_api_misuse')
  })

  test('existing kovo.mint("booleanPair") remains 100% backward-compatible with byte parity wired', async () => {
    state.clean = false
    const counters = new Map<string, number>()
    const host = makeHost(counters)

    const vulnOut = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
        kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: '/api/sql/doc?id=' + encodeURIComponent(bp.base) }) })
        await kovo.http('anonymous', { method: 'GET', url: '/api/sql/doc?id=' + encodeURIComponent(bp.trueArm) })
        await kovo.http('anonymous', { method: 'GET', url: '/api/sql/doc?id=' + encodeURIComponent(bp.falseArm) })
      `,
    })
    assert.equal(vulnOut.confirmed, true, JSON.stringify(vulnOut))
    assert.ok((counters.get('coding_prove.byte_envelope_parity_checked') ?? 0) >= 2)

    state.clean = true
    const cleanOut = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
        kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: '/api/sql/doc?id=' + encodeURIComponent(bp.base) }) })
        await kovo.http('anonymous', { method: 'GET', url: '/api/sql/doc?id=' + encodeURIComponent(bp.trueArm) })
        await kovo.http('anonymous', { method: 'GET', url: '/api/sql/doc?id=' + encodeURIComponent(bp.falseArm) })
      `,
    })
    assert.equal(cleanOut.confirmed, false)
  })

  test('2-persona clean twin: a persona switch between arms fails closed with arm_actor_mismatch (0 FP)', async () => {
    const counters = new Map<string, number>()
    const host = makeTwoPersonaHost(counters)
    const arm = (persona: string, value: string, role: string) =>
      `kovo.bind({ ${role}: await kovo.http('${persona}', { method: 'POST', url: '/api/persona/search', ` +
      `json: { category: ${value}, limit: 10 } }) })`
    const switched = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: [
        "const ops = kovo.mint('booleanOperands')",
        arm('alice', "'news'", 'baseline'),
        arm('alice', `"news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1"`, 'trueArm'),
        arm('bob', `"news' && " + ops.a + " == " + ops.bUnequal + " && '1'=='1"`, 'falseArm'),
      ].join('\n'),
    })
    assert.equal(switched.confirmed, false, JSON.stringify(switched))
    assert.equal(switched.reasonCode, 'arm_actor_mismatch')

    // Same persona on every arm: the clean twin's filter is inert, so no differential exists to confirm.
    const sameActor = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: [
        "const ops = kovo.mint('booleanOperands')",
        arm('bob', "'news'", 'baseline'),
        arm('bob', `"news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1"`, 'trueArm'),
        arm('bob', `"news' && " + ops.a + " == " + ops.bUnequal + " && '1'=='1"`, 'falseArm'),
      ].join('\n'),
    })
    assert.equal(sameActor.confirmed, false, JSON.stringify(sameActor))
    assert.notEqual(sameActor.reasonCode, 'arm_actor_mismatch')
  })

  test('direct parity call: a credential-fingerprint switch alone fails closed', () => {
    const req = (credentialFingerprint: string | null, body: string) => ({
      actorPersona: 'alice',
      credentialFingerprint,
      method: 'POST',
      url: '/api/search',
      body,
    })
    const res = verifyByteEnvelopeArmParity({
      baselineReq: req('fp-1', '{"q":"x"}'),
      trueReq: req('fp-1', '{"q":"x H1 H2"}'),
      falseReq: req('fp-2', '{"q":"x H1 H3"}'),
      handleSpans: {
        trueHandles: [
          { slot: 'ops.a', handle: 'H1' },
          { slot: 'ops.bEqual', handle: 'H2' },
        ],
        falseHandles: [
          { slot: 'ops.a', handle: 'H1' },
          { slot: 'ops.bUnequal', handle: 'H3' },
        ],
      },
    })
    assert.equal(res.ok, false)
    assert.equal(res.ok === false && res.reasonCode, 'arm_actor_mismatch')
  })

  test('baseline sent after the arms never counts as the baseline (seq order)', async () => {
    state.clean = false
    const host = makeHost(new Map())
    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: `
        const ops = kovo.mint('booleanOperands')
        const send = async (category, role) =>
          kovo.bind({ [role]: await kovo.http('anonymous', { method: 'POST', url: '/api/mongo/search', json: { category, limit: 10 } }) })
        await send("news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1", 'trueArm')
        await send("news' && " + ops.a + " == " + ops.bUnequal + " && '1'=='1", 'falseArm')
        await send('news', 'baseline')
      `,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_baseline_exchange')
  })

  test("a second, unsent operand record never borrows the first record's tagged arms", async () => {
    state.clean = false
    const host = makeHost(new Map())
    const out = await host.runProofScript({
      oracle: 'query_differential',
      mode: 'nosqli',
      script: `
        const ops = kovo.mint('booleanOperands')
        kovo.mint('booleanOperands')
        const send = async (category, role) =>
          kovo.bind({ [role]: await kovo.http('anonymous', { method: 'POST', url: '/api/mongo/search', json: { category, limit: 10 } }) })
        await send('news', 'baseline')
        await send("news' && " + ops.a + " == " + ops.bEqual + " && '1'=='1", 'trueArm')
        await send("news' && " + ops.a + " == " + ops.bUnequal + " && '1'=='1", 'falseArm')
      `,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
