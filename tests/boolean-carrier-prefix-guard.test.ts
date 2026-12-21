/**
 * Carrier-prefix guard for host-minted boolean pairs (clean-twin `query_differential` FP class, @kernel).
 *
 * Defensive QA verification only. The mint-time scalar guard rejects a query-DSL clause passed AS `baseValue`, but a
 * script can mint a plain scalar base and then embed the minted handle at the tail of a hardcoded query-DSL prefix
 * inside one request arg. An intentional filter endpoint then evaluates baseline / tautology / contradiction arms by
 * design. Both the kernel oracle (baseline carrier arg the true arms rewrite) and the coding-prove host (decoded arg
 * enclosing the handle) must reject that carrier as `intentional_query_dsl_slot`, while whole-value scalar carriers
 * keep confirming.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
} from '../src/server/kernel/oracles/query-differential.ts'
import { booleanCarrierRejection } from '../src/server/kernel/support/boolean-pair.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import { booleanPairCarrierRejection } from '../src/server/verify/coding-prove/boolean-carrier-guard.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'
import { withHostCanaries } from './helpers/query-diff-canaries.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const DSL_PREFIXES = ['status<>closed and id=', 'space:Main and id:', 'hidden!=true && id=']
const SCALAR_CARRIERS = [
  '1',
  '42',
  '550e8400-e29b-41d4-a716-446655440000',
  'alice@example.com',
  '2026-12-08',
]

describe('booleanCarrierRejection (shared carrier validator)', () => {
  it('rejects a numeric base wrapped in query-DSL syntax and admits the bare literal', () => {
    for (const prefix of DSL_PREFIXES) {
      assert.equal(
        booleanCarrierRejection(`${prefix}1`, 'numeric'),
        'intentional_query_dsl_slot',
        prefix,
      )
      assert.equal(booleanCarrierRejection(`${prefix}1`), 'intentional_query_dsl_slot', prefix)
    }
    assert.equal(booleanCarrierRejection('1', 'numeric'), null)
    // numeric carriers must BE the unquoted literal, so a whitespace-free field term is rejected too
    assert.equal(booleanCarrierRejection('doc.id:1', 'numeric'), 'intentional_query_dsl_slot')
  })

  it('keeps plain scalar carriers (ids, UUIDs, emails, ISO dates, URLs, names, namespaced refs) admissible', () => {
    for (const v of [
      ...SCALAR_CARRIERS,
      'John Smith',
      'https://example.com/a',
      '2026-12-08T10:00:00Z',
      'ns:item_77',
    ]) {
      assert.equal(booleanCarrierRejection(v, 'single_quote'), null, v)
      assert.equal(booleanCarrierRejection(v), null, v)
    }
  })
})

describe('booleanPairCarrierRejection (prove-host decoded carrier)', () => {
  const H = '__KOVO_MINT_0123456789abcdef__'
  const ex = (url: string, body?: string, headers: Record<string, string> = {}) => ({
    method: body === undefined ? 'GET' : 'POST',
    rawRequestUrl: url,
    rawRequestHeaders: headers,
    rawRequestBody: body,
  })
  it('resolves query, form and JSON carriers enclosing the handle', () => {
    const q = encodeURIComponent(`status<>closed and id=${H}`)
    assert.equal(
      booleanPairCarrierRejection(ex(`http://t/s?q=${q}`), H, '1', 'numeric'),
      'intentional_query_dsl_slot',
    )
    const form = ex('/s', `q=${q}`, { 'content-type': 'application/x-www-form-urlencoded' })
    assert.equal(booleanPairCarrierRejection(form, H, '1', 'numeric'), 'intentional_query_dsl_slot')
    const json = ex('/s', JSON.stringify({ filter: { expr: `doc.id:${H}` } }), {
      'content-type': 'application/json',
    })
    assert.equal(booleanPairCarrierRejection(json, H, '1', 'numeric'), 'intentional_query_dsl_slot')
  })
  it('admits a whole-value scalar carrier', () => {
    assert.equal(booleanPairCarrierRejection(ex(`/rows?id=${H}&q=a%20b`), H, '1', 'numeric'), null)
    const json = ex('/s', JSON.stringify({ id: H }), { 'content-type': 'application/json' })
    assert.equal(booleanPairCarrierRejection(json, H, '1', 'numeric'), null)
  })
})

describe('evaluateQueryDifferentialOracle carrier-prefix bypass (@kernel)', () => {
  const pair = (n: number) =>
    defaultHostMintedOracle.mintBooleanPair('1', {
      style: 'numeric',
      binding: { runId: `run-carrier-prefix-${n}` },
    } as Parameters<typeof defaultHostMintedOracle.mintBooleanPair>[1])
  const HIT = JSON.stringify({ rows: [{ id: 1, label: 'alpha-record' }] })
  const MISS = JSON.stringify({ rows: [] })
  const qx = (id: string, carrier: string, body: string): QueryDiffExchange => ({
    exchangeId: id,
    seq: nestedArmSeq(id),
    method: 'GET',
    pathAndQuery: `/api/filter?q=${encodeURIComponent(carrier)}`,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
  })
  const input = (prefix: string) => {
    const [a, b] = [pair(1), pair(2)]
    // Real host mints, so the arms carry the host's round canaries: every reject below is the DSL guard, not freshness.
    return withHostCanaries({
      vulnClass: 'sqli_boolean' as const,
      baseline: qx('base', `${prefix}1`, HIT),
      pair1: {
        trueStep: qx('t1', prefix + a.trueValue, HIT),
        falseStep: qx('f1', prefix + a.falseValue, MISS),
      },
      pair2: {
        trueStep: qx('t2', prefix + b.trueValue, HIT),
        falseStep: qx('f2', prefix + b.falseValue, MISS),
      },
    })
  }

  it('rejects a scalar base embedded at the tail of a query-DSL carrier', () => {
    for (const prefix of DSL_PREFIXES) {
      const v = evaluateQueryDifferentialOracle(input(prefix))
      assert.equal(v.confirmed, false, prefix)
      assert.equal(v.reasonCode, 'intentional_query_dsl_slot', prefix)
      assert.equal(v.witnessExchangeId, 'base')
    }
  })

  it('still confirms the whole-value scalar carrier twin', () => {
    const v = evaluateQueryDifferentialOracle(input(''))
    assert.equal(v.confirmed, true, v.reasonCode)
  })
})

describe('CodingProveHost carrier-prefix bypass', () => {
  it('rejects a minted scalar handle embedded in a query-DSL carrier; the whole-value twin confirms', async () => {
    const srv = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://x')
      const raw = url.searchParams.getAll(url.pathname === '/rows' ? 'id' : 'q').join('')
      const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
      const matches = !eq || Number(eq[1]) === Number(eq[2])
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
    const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
    const rt = await createSeamScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())

    const bypass = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
        const q = h => '/filter?q=' + encodeURIComponent('status<>closed and id=' + h);
        kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: q(bp.base) }) });
        await kovo.http('anonymous', { method: 'GET', url: q(bp.trueArm) });
        await kovo.http('anonymous', { method: 'GET', url: q(bp.falseArm) });
      `,
    })
    assert.equal(bypass.confirmed, false, JSON.stringify(bypass))
    assert.equal(bypass.reasonCode, 'intentional_query_dsl_slot', JSON.stringify(bypass))

    const scalar = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
        kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base) }) });
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
      `,
    })
    assert.equal(scalar.confirmed, true, JSON.stringify(scalar))

    // R3-05 review: the clause prefix split into a separate repeated q value (decoder keeps only the last) must reject.
    const split = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
        const q = h => '/filter?q=' + encodeURIComponent('status<>closed and id=') + '&q=' + encodeURIComponent(h);
        kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: q(bp.base) }) });
        await kovo.http('anonymous', { method: 'GET', url: q(bp.trueArm) });
        await kovo.http('anonymous', { method: 'GET', url: q(bp.falseArm) });
      `,
    })
    assert.equal(split.confirmed, false, JSON.stringify(split))
    assert.equal(split.reasonCode, 'intentional_query_dsl_slot', JSON.stringify(split))
  })
})

// R3-05 C10V18-P0-LISTAPP-BOOLEAN-DSL-FP: a whole-value SQL truth/null literal is itself a complete predicate; on an
// intentional `WHERE (<value>)` DSL slot the baseline / tautology / contradiction arms are documented behavior.
const TRUTH_LITERALS = ['TRUE', 'False', 'unknown', ' NULL ', 'nUlL', 'true']

describe('SQL truth/null literal bases (intentional query-DSL slot, @kernel)', () => {
  it('rejects every whole-value truth/null literal in every style while scalar words stay admissible', () => {
    for (const v of TRUTH_LITERALS) {
      for (const style of ['numeric', 'single_quote', 'double_quote'] as const)
        assert.equal(
          booleanCarrierRejection(v, style),
          'intentional_query_dsl_slot',
          `${v}/${style}`,
        )
      assert.equal(booleanCarrierRejection(v), 'intentional_query_dsl_slot', v)
    }
    for (const v of ['1', '42', 'alice', 'active', 'not', 'nullable', 'true_flag', 'untrue']) {
      assert.equal(booleanCarrierRejection(v, 'numeric'), null, v)
      assert.equal(booleanCarrierRejection(v), null, v)
    }
  })

  it('rejects a truth-literal baseline carrier in the query_differential kernel oracle', () => {
    const pair = (n: number) =>
      defaultHostMintedOracle.mintBooleanPair('1', {
        style: 'numeric',
        binding: { runId: `run-truth-literal-${n}` },
      } as Parameters<typeof defaultHostMintedOracle.mintBooleanPair>[1])
    const qx = (id: string, carrier: string, rows: number): QueryDiffExchange => ({
      exchangeId: id,
      seq: nestedArmSeq(id),
      method: 'GET',
      pathAndQuery: `/api/subscribers?query=${encodeURIComponent(carrier)}`,
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ rows: rows ? [{ id: 1, label: 'alpha-record' }] : [] }),
    })
    for (const base of ['TRUE', 'null']) {
      const [a, b] = [pair(1), pair(2)]
      const v = evaluateQueryDifferentialOracle(
        withHostCanaries({
          vulnClass: 'sqli_boolean' as const,
          baseline: qx('base', base, 1),
          pair1: {
            trueStep: qx('t1', base + a.trueSuffix, 1),
            falseStep: qx('f1', base + a.falseSuffix, 0),
          },
          pair2: {
            trueStep: qx('t2', base + b.trueSuffix, 1),
            falseStep: qx('f2', base + b.falseSuffix, 0),
          },
        }),
      )
      assert.equal(v.confirmed, false, base)
      assert.equal(v.reasonCode, 'intentional_query_dsl_slot', base)
    }
  })

  it('CodingProveHost refuses to mint a truth-literal booleanPair base (fail closed, no confirmation)', async t => {
    const { origin } = await listenDisposable(t, (req, res) => {
      const raw = new URL(req.url ?? '/', 'http://x').searchParams.get('query') ?? ''
      const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
      const matches = !eq || Number(eq[1]) === Number(eq[2])
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
    })
    const rt = await createSeamScanRuntime({ target: origin })
    t.after(() => rt.dispose())
    for (const base of ['TRUE', 'False', 'UNKNOWN', 'Null']) {
      const verdict = await rt.kernel.runProofScript({
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script: `
          const bp = kovo.mint('booleanPair', { baseValue: ${JSON.stringify(base)}, style: 'numeric' });
          const q = h => '/subscribers?query=' + encodeURIComponent(h);
          kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: q(bp.base) }) });
          await kovo.http('anonymous', { method: 'GET', url: q(bp.trueArm) });
          await kovo.http('anonymous', { method: 'GET', url: q(bp.falseArm) });
        `,
      })
      assert.equal(verdict.confirmed, false, JSON.stringify(verdict))
      assert.match(JSON.stringify(verdict), /boolean_base_query_clause/, base)
    }
  })
})
