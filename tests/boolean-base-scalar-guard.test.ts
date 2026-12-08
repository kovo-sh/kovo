/**
 * Fail-closed scalar `baseValue` guard for host-minted boolean pairs (clean-twin `query_differential` FP class).
 *
 * Defensive QA verification only. An intentional query-DSL endpoint legitimately evaluates a structured filter
 * clause, so a boolean pair whose base IS a filter clause produces a baseline / tautology / contradiction delta
 * that is documented DSL behavior, not an injection. The guard rejects such bases at every mint seam (kernel mint,
 * coding-prove `kovo.mint`, inline style ladder, deterministic floor) and in the kernel triangle binding, while plain
 * scalar data literals (numeric ids, UUIDs, slugs, words, emails, ISO dates, hyphenated names) stay admissible.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  booleanBaseClauseRejection,
  booleanPairBaseValueRejection,
} from '../src/server/kernel/support/boolean-base-scalar.ts'
import { mintHostBooleanPair } from '../src/server/kernel/support/boolean-pair.ts'
import { verifyBooleanTriangleBinding } from '../src/server/proof-kernel/boolean-differential.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import { extractFloorBooleanBaseAndStyle } from '../src/server/verify/floor/floor-boolean-carriers.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const boundOracle = {
  mintBooleanPair: (
    b: string,
    o?: { style?: 'numeric' | 'single_quote' | 'double_quote'; param?: string | null },
  ) =>
    defaultHostMintedOracle.mintBooleanPair(b, {
      ...o,
      binding: { runId: 'run-boolean-base-scalar' },
    }),
}

const SCALAR_ANY_STYLE = [
  '550e8400-e29b-41d4-a716-446655440000',
  'release-notes-2026',
  'alice',
  'alice@example.com',
  '2026-12-08',
  '2026-12-08T10:00:00Z',
  'Mary-Jane',
  'John Smith',
  'select',
]
const NUMERIC_SCALARS = ['42', '0', '-7', '3.14']
const DSL_CLAUSES = [
  'status<>closed',
  "name = 'alpha'",
  'hidden!=1',
  'doc.size>10',
  'status in (open)',
  'title like alpha',
  'space:Main and hidden:false',
  'archived or draft',
  'where doc.space',
  'order by name',
  'alpha;beta',
  'alpha--',
  'alpha/*note',
]

describe('booleanPairBaseValueRejection (scalar base guard)', () => {
  it('admits plain scalar data literals for quoted styles and numeric literals for numeric', () => {
    for (const v of [...SCALAR_ANY_STYLE, ...NUMERIC_SCALARS]) {
      assert.equal(booleanPairBaseValueRejection(v, 'single_quote'), null, v)
      assert.equal(booleanPairBaseValueRejection(v, 'double_quote'), null, v)
    }
    for (const v of NUMERIC_SCALARS)
      assert.equal(booleanPairBaseValueRejection(v, 'numeric'), null, v)
  })

  it('numeric (unquoted) style requires a numeric literal or bare identifier token', () => {
    for (const v of ['1e5', '0x1f', '12abc', '1.', 'alice smith', 'alice-smith', '-name', '+1']) {
      assert.equal(
        booleanPairBaseValueRejection(v, 'numeric'),
        'boolean_base_not_numeric_literal',
        v,
      )
    }
  })

  it('every style rejects query-DSL filter clauses', () => {
    for (const v of DSL_CLAUSES) {
      assert.equal(booleanBaseClauseRejection(v), 'boolean_base_query_clause', v)
      assert.equal(booleanPairBaseValueRejection(v, 'single_quote'), 'boolean_base_query_clause', v)
      assert.equal(booleanPairBaseValueRejection(v, 'double_quote'), 'boolean_base_query_clause', v)
      assert.notEqual(booleanPairBaseValueRejection(v, 'numeric'), null, v)
    }
  })
})

describe('mintHostBooleanPair fails closed on non-scalar bases', () => {
  it('throws an actionable error for a DSL clause or a non-numeric numeric base', () => {
    assert.throws(
      () => mintHostBooleanPair('status<>closed', { style: 'single_quote', oracle: boundOracle }),
      /boolean_base_query_clause.*plain scalar data literal/,
    )
    assert.throws(
      () => mintHostBooleanPair('12abc', { style: 'numeric', oracle: boundOracle }),
      /boolean_base_not_numeric_literal/,
    )
  })

  it('still mints numeric and quoted scalar positive controls', () => {
    const n = mintHostBooleanPair('42', { style: 'numeric', oracle: boundOracle })
    assert.ok(n.trueValue.startsWith('42') && n.falseValue.startsWith('42'))
    for (const id of ['name', 'created_at', 'items.name']) {
      assert.equal(mintHostBooleanPair(id, { style: 'numeric', oracle: boundOracle }).baseValue, id)
    }
    const s = mintHostBooleanPair('alice@example.com', {
      style: 'single_quote',
      oracle: boundOracle,
    })
    assert.equal(s.baseValue, 'alice@example.com')
  })
})

describe('kernel triangle binding rejects a DSL-clause baseline', () => {
  const arm = (v: string) => ({
    status: 200,
    method: 'GET',
    pathAndQuery: `/api/search?q=${encodeURIComponent(v)}`,
  })
  it('rejects base_binding for a clause base and binds a scalar base', () => {
    const bad = verifyBooleanTriangleBinding({
      baseline: arm('status<>closed'),
      armA: arm('status<>closed AND 734=734'),
      armB: arm('status<>closed AND 734=743'),
      param: 'q',
    })
    assert.equal(bad.ok, false)
    assert.equal(bad.code, 'base_binding')
    const good = verifyBooleanTriangleBinding({
      baseline: arm('7'),
      armA: arm('7 AND 734=734'),
      armB: arm('7 AND 734=743'),
      param: 'q',
    })
    assert.equal(good.ok, true, good.reason)
  })
})

describe('deterministic floor mint parity', () => {
  it('drops a DSL-clause base and keeps a numeric scalar base', () => {
    const clause = encodeURIComponent('status<>closed')
    const t = encodeURIComponent(' AND 1=1')
    assert.equal(
      extractFloorBooleanBaseAndStyle(
        'q',
        `/s?q=${clause}${t}`,
        `/s?q=${clause}${t}`,
        undefined,
        undefined,
      ),
      null,
    )
    const spec = extractFloorBooleanBaseAndStyle(
      'q',
      `/s?q=7${t}`,
      `/s?q=7${t}`,
      undefined,
      undefined,
    )
    assert.equal(spec?.baseValue, '7')
    assert.equal(spec?.style, 'numeric')
  })
})

describe('CodingProveHost kovo.mint("booleanPair") clean twin', () => {
  it('rejects a query-DSL clause baseValue on an intentional filter endpoint; a scalar control still confirms', async () => {
    const srv = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://x')
      const raw = url.searchParams.get(url.pathname === '/rows' ? 'id' : 'q') ?? ''
      const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
      const matches = !eq || Number(eq[1]) === Number(eq[2])
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
    const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
    const rt = createKovoScanRuntime({ target: origin })
    disposers.push(() => rt.dispose())

    const twin = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: 'status<>closed', style: 'numeric' });
        await kovo.http('anonymous', { method: 'GET', url: '/filter?q=' + encodeURIComponent(bp.base), role: 'baseline' });
        await kovo.http('anonymous', { method: 'GET', url: '/filter?q=' + encodeURIComponent(bp.trueArm) });
        await kovo.http('anonymous', { method: 'GET', url: '/filter?q=' + encodeURIComponent(bp.falseArm) });
      `,
    })
    assert.equal(twin.confirmed, false)
    assert.equal(twin.reasonCode, 'sandbox_api_misuse', JSON.stringify(twin))
    assert.match(
      String(twin.hint),
      /boolean_base_not_numeric_literal.*never a query-DSL filter clause/,
    )

    const scalar = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
        await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
      `,
    })
    assert.equal(scalar.confirmed, true, JSON.stringify(scalar))
  })
})
