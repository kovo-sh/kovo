/**
 * @kernel
 * V6A-02: `query_differential` over a PATH segment. The kernel decodes each path segment once as a `path:<i>` leaf (the
 * route binds the origins alone), and the host judges baseline and byte parity per segment, so a minted operand in
 * `/items/<v>` resolves its slot like a query value. Pins: `tests/parity/corpus/r305-r6k1-*.json` (six rejecting
 * clean-twin families, one confirming noisy TP). The loopback cases drive the real prove host, egress and kernel over
 * a `127.0.0.1` target. Synthetic (`app-a` / `app-b`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'

import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { booleanPairCarrierRejection } from '../src/server/verify/coding-prove/boolean-carrier-guard.ts'
import {
  verifyByteEnvelopeArmParity,
  type BooleanOperandsMintRecord,
} from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { resolveQueryDifferentialArms } from '../src/server/verify/coding-prove/prove-query-diff-arms.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  assertQdiffPin,
  settleQueryDiffFixture,
  type QdiffPin,
} from './helpers/query-diff-canaries.ts'

interface SqlPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
  readonly round: SqlContainmentRound
}
interface Corpus {
  readonly side: string
  readonly qdiffPins?: readonly QdiffPin[]
  readonly sqlContainmentPins?: readonly SqlPin[]
}
const load = (id: string): Corpus =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Corpus

describe('path-segment query_differential corpus pins (@kernel)', () => {
  for (const id of [
    'r305-r6k1-sibling-route-fp',
    'r305-r6k1-segment-drift-fp',
    'r305-r6k1-foreign-origin-fp',
    'r305-r6k1-query-dsl-fp',
    'r305-r6k1-malformed-pct-fp',
    'r305-r6k1-client-quote-spoof-fp',
    'r305-r6k1-path-query-diff-tp',
  ]) {
    const c = load(id)
    for (const p of c.qdiffPins ?? [])
      it(`${p.id} => ${p.expected.reasonCode}`, () => {
        assert.equal(p.side, c.side)
        const v = settleQueryDiffFixture(p.input)
        assert.equal(v.confirmed, p.expected.confirmed, v.reason)
        assert.equal(v.reasonCode, p.expected.reasonCode, v.reason)
        assertQdiffPin(p)
      })
    for (const p of c.sqlContainmentPins ?? [])
      it(`${p.id} => ${p.expected.reasonCode}`, () => {
        assert.equal(p.side, c.side)
        const v = settleQueryDifferentialRound(p.round)
        assert.equal(v.confirmed, p.expected.confirmed, v.reason)
        assert.equal(v.reasonCode, p.expected.reasonCode, v.reason)
      })
  }

  it('a same-pair sibling route splits exactly two path leaves', () => {
    const [p] = load('r305-r6k1-sibling-route-fp').qdiffPins!
    assert.match(settleQueryDiffFixture(p!.input).reason, /slot_unresolved:2$/)
  })
})

const ORIGIN = 'http://app-a.test'
const handle = (c: string) => `__KOVO_MINT_${c.repeat(16)}__`
const OPS: BooleanOperandsMintRecord = {
  challengeId: 'bo_1',
  aHandle: handle('a'),
  bEqualHandle: handle('b'),
  bUnequalHandle: handle('c'),
  format: 'numeric',
  aValue: '7074.7874',
  bEqualValue: '7074.7874',
  bUnequalValue: '7874.7074',
  entropyBits: 39,
}
const ex = (
  exchangeId: string,
  seq: number,
  url: string,
  usedHandles: readonly string[] = [],
): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: new URL(url, ORIGIN).pathname,
  pathAndQuery: url,
  query: {},
  rawRequestUrl: url,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'member_a',
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles,
})
const trueArm = (dir = 'items') =>
  ex('t', 8, `/${dir}/1%20AND%20${OPS.aHandle}=${OPS.bEqualHandle}`, [
    OPS.aHandle,
    OPS.bEqualHandle,
  ])
const falseArm = (dir = 'items') =>
  ex('f', 9, `/${dir}/1%20AND%20${OPS.aHandle}=${OPS.bUnequalHandle}`, [
    OPS.aHandle,
    OPS.bUnequalHandle,
  ])
const resolve = (...exchanges: RecordedProveExchange[]) =>
  resolveQueryDifferentialArms([], [OPS], exchanges, ORIGIN)

describe('host arm matching and byte parity judge the path per segment', () => {
  it('a literal path baseline matches; later requests on other paths never stand in for it', () => {
    const r = resolve(
      ex('base', 1, '/items/1'),
      ex('sibling', 2, '/other/1'),
      ex('deeper', 3, '/items/1/comments'),
      ex('root', 4, '/'),
      trueArm(),
      falseArm(),
    )
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.baselineEx.exchangeId, 'base')
  })

  it('only sibling or deeper baselines leave the round without one', () => {
    const r = resolve(ex('s', 1, '/other/1'), ex('d', 2, '/items/1/x'), trueArm(), falseArm())
    assert.ok(!r.ok)
    assert.equal(r.reasonCode, 'missing_baseline_exchange')
  })

  it('arms on sibling segments fail byte parity', () => {
    const r = resolve(ex('base', 1, '/items/1'), trueArm(), falseArm('other'))
    assert.ok(!r.ok)
    assert.equal(r.reasonCode, 'arm_envelope_mismatch')
  })

  it('byte parity rejects a literal or minted baseline on another path', () => {
    const [b, t, f] = [handle('d'), handle('e'), handle('f')]
    const parity = (baseline: string, minted: boolean) =>
      verifyByteEnvelopeArmParity({
        baselineReq: { ...REQ, url: baseline },
        trueReq: { ...REQ, url: `/items/${t}` },
        falseReq: { ...REQ, url: `/items/${f}` },
        handleSpans: {
          trueHandles: [{ slot: 'pair.trueArm', handle: t }],
          falseHandles: [{ slot: 'pair.falseArm', handle: f }],
          ...(minted ? { baselineHandles: [{ slot: 'pair.base', handle: b }] } : {}),
        },
      }).ok
    const REQ = { actorPersona: 'member_a', credentialFingerprint: null, method: 'GET' }
    assert.equal(parity(`/items/${b}`, true), true)
    assert.equal(parity(`/other/${b}`, true), false)
    assert.equal(parity('/items/1', false), true)
    assert.equal(parity('/other/1', false), false)
    assert.equal(parity('/items/1/x', false), false)
  })

  it('the carrier guard reads the decoded path segment', () => {
    const h = handle('d')
    const guard = (url: string) =>
      booleanPairCarrierRejection(
        { method: 'GET', rawRequestUrl: url, rawRequestHeaders: {}, rawRequestBody: undefined },
        h,
        '1',
        'numeric',
      )
    assert.equal(guard(`/items/${h}`), null)
    assert.equal(guard(`/search/status%3Aopen%20and%20id%3D${h}`), 'intentional_query_dsl_slot')
  })
})

/** `GET /items/<id>`: `interpolated` evaluates the id segment's `a=b` predicates; `parsed` reads its leading integer. */
async function app(t: TestContext, mode: 'interpolated' | 'parsed') {
  let n = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    const raw = new URL(req.url ?? '/', 'http://x').pathname
    const seg = /^\/items\/([^/]+)$/.exec(raw)
    const id = seg ? decodeURIComponent(seg[1]!) : ''
    const holds = [...id.matchAll(/([\d.]+)\s*=\s*([\d.]+)/g)].every(m => m[1] === m[2])
    const found = Number.parseInt(id, 10) === 1 && (mode === 'parsed' || holds)
    n += 1
    res.writeHead(seg ? 200 : 404, { 'content-type': 'application/json' })
    res.end(
      JSON.stringify({ item: found ? { id: 1, name: 'alpha' } : null, request_id: `rq-${n}` }),
    )
  })
  const rt = await createSeamScanRuntime({ target: origin })
  t.after(() => rt.dispose())
  return rt
}
const SCRIPTS = {
  booleanPair: `
    const m = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
    await kovo.control('baseline', () => kovo.user('anonymous').fetch('/items/' + m.base))
    await kovo.user('anonymous').fetch('/items/' + m.trueArm)
    await kovo.user('anonymous').fetch('/items/' + m.falseArm)
  `,
  booleanOperands: `
    const ops = kovo.mint('booleanOperands', { format: 'numeric' })
    await kovo.control('baseline', () => kovo.user('anonymous').fetch('/items/1'))
    await kovo.user('anonymous').fetch('/items/' + encodeURIComponent('1 AND ' + ops.a + '=' + ops.bEqual))
    await kovo.user('anonymous').fetch('/items/' + encodeURIComponent('1 AND ' + ops.a + '=' + ops.bUnequal))
  `,
} as const

describe('CodingProveHost over a path-segment slot (real loopback)', () => {
  for (const [kind, script] of Object.entries(SCRIPTS))
    it(`${kind}: the interpolating app confirms, the integer-parsing twin never does`, async t => {
      const proof = { oracle: 'query_differential', mode: 'sqli_boolean', script } as const
      const vulnerable = await (await app(t, 'interpolated')).kernel.runProofScript(proof)
      assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
      const clean = await (await app(t, 'parsed')).kernel.runProofScript(proof)
      assert.equal(clean.confirmed, false, JSON.stringify(clean))
      // The per-request id is the only thing its reads differ by.
      assert.equal(clean.reasonCode, 'ambiguous_baseline_volatile', JSON.stringify(clean))
    })
})
