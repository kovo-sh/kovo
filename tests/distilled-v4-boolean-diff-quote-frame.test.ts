// @kernel
/**
 * DISTILLED-V4-BOOLEAN-DIFF-QUOTE-FRAME: a quoted host `booleanPair` minted with an explicit comment-free breakout
 * (`sqlBreakout.commentTail: ''`) is quote-balanced — the last operand leaves its closing quote to the query's own
 * trailing quote — and keeps every arm-symmetry invariant (byte length, character / token / trigram multiset, operator
 * pattern). A clean twin never confirms; forged quote-parity or operator-asymmetric arms fail the host shape check and
 * the oracle (pinned by `r305-distilled-v4-quote-frame-asymmetry-fp`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { unicodeTokens } from '../src/server/core/text/unicode-tokens.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
  type QueryDiffInput,
} from '../src/server/kernel/oracles/query-differential.ts'
import {
  buildBooleanPairChallengeBase,
  verifyHostBooleanPairShape,
} from '../src/server/proof-kernel/boolean-differential.ts'
import { createServer, type Server } from 'node:http'
import type { SqlBooleanBreakout } from '../src/server/kernel/support/boolean-pair.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  untriedBooleanStyleReplays,
  type QueryDiffReplayContext,
} from '../src/server/verify/coding-prove/prove-query-diff-replays.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { qdiffPinInput, withHostCanaries } from './helpers/query-diff-canaries.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE = 'r305-distilled-v4-quote-frame-asymmetry-fp'
const readPin = <T>(dir: string) =>
  JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', dir, `${CASE}.json`), 'utf8')) as T

const QUOTED = [
  ['single_quote', "'"],
  ['double_quote', '"'],
] as const
const ROW = JSON.stringify({ items: [{ id: 7, title: 'Quarterly plan' }], total: 1 })
const MISS = JSON.stringify({ items: [], total: 0 })
const count = (s: string, ch: string) => s.split(ch).length - 1
/** Clean twin: leading-integer coercion behind a quote-parity input check; never evaluates a predicate. */
const cleanBody = (v: string, q: string) =>
  count(v, q) % 2 === 0 && parseInt(v, 10) === 7 ? ROW : MISS
const arm = (exchangeId: string, seq: number, v: string, body: string): QueryDiffExchange => ({
  exchangeId,
  seq,
  method: 'GET',
  pathAndQuery: `/api/v1/notes?q=${encodeURIComponent(v)}`,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: body,
})
const grams = (v: string) =>
  JSON.stringify(
    [...v]
      .map((_, i) => v.slice(i, i + 3))
      .filter(g => g.length === 3)
      .sort(),
  )
const mint = (style: 'single_quote' | 'double_quote', castType?: string, key?: string) =>
  buildBooleanPairChallengeBase('7', {
    style,
    ...(key ? { deterministicKey: key } : {}),
    sqlBreakout: { commentTail: '', ...(castType ? { castType } : {}) },
  })
type Pair = ReturnType<typeof mint>
const round = (
  p1: Pair,
  p2: Pair,
  body: (v: string, truth: boolean | null) => string,
): QueryDiffInput =>
  withHostCanaries({
    vulnClass: 'sqli_boolean',
    baseline: arm('b1', 1, '7', body('7', null)),
    pair1: {
      trueStep: arm('t1', 2, p1.trueValue, body(p1.trueValue, true)),
      falseStep: arm('f1', 3, p1.falseValue, body(p1.falseValue, false)),
    },
    pair2: {
      trueStep: arm('t2', 5, p2.trueValue, body(p2.trueValue, true)),
      falseStep: arm('f2', 4, p2.falseValue, body(p2.falseValue, false)),
    },
  })

describe('distilled v4 boolean-differential comment-free quote-balanced frame (@kernel)', () => {
  it('mints quote-balanced, comment-free, pattern-symmetric arms that pass the host shape check', () => {
    for (const [style, q] of QUOTED) {
      for (const castType of [undefined, 'text']) {
        for (let i = 0; i < 30; i += 1) {
          const p = mint(style, castType)
          const [t, f] = [p.trueValue, p.falseValue]
          assert.deepEqual(verifyHostBooleanPairShape(p), { ok: true })
          assert.deepEqual(p.sqlBreakout, { commentTail: '', ...(castType ? { castType } : {}) })
          for (const sfx of [p.trueSuffix, p.falseSuffix]) {
            assert.doesNotMatch(sfx, /--|#|\/\*|[<>]/)
            // The suffix closes the base literal and reopens the last operand: inside `q…q` the query balances.
            assert.equal(count(`${q}7${sfx}${q}`, q) % 2, 0)
            assert.ok(sfx.startsWith(`${q}${castType ? `::${castType}` : ''} AND ${q}`))
            assert.ok(!sfx.endsWith(q))
            assert.equal(sfx.split('=').length, 3)
            assert.equal(sfx.split(' AND ').length, 3)
          }
          assert.equal(t.length, f.length)
          assert.equal([...t].sort().join(''), [...f].sort().join(''))
          assert.equal(
            JSON.stringify(unicodeTokens(t).sort()),
            JSON.stringify(unicodeTokens(f).sort()),
          )
          assert.equal(grams(t), grams(f), `${style}: 3-gram multiset`)
          const ops = (v: string) => v.match(/\d{4}/g)
          const [a, , b] = ops(p.trueSuffix) ?? []
          assert.deepEqual(ops(p.trueSuffix), [a, a, b, b])
          assert.deepEqual(ops(p.falseSuffix), [a, b, b, a])
        }
      }
    }
  })

  it('default quoted frames and comment-tailed breakouts are unchanged', () => {
    const plain = buildBooleanPairChallengeBase('7', {
      style: 'single_quote',
      deterministicKey: 'k',
    })
    assert.ok(plain.trueSuffix.endsWith("'--"))
    const tailed = buildBooleanPairChallengeBase('7', {
      style: 'single_quote',
      deterministicKey: 'k',
      sqlBreakout: { castType: 'int', closeParens: ')', commentTail: '--' },
    })
    assert.match(tailed.trueSuffix, /^'::int\) AND \d{4}=\d{4} AND \d{4}=\d{4}--$/)
  })

  it('a comment-free quoted frame with a closed paren cannot rebalance and fails closed', () => {
    for (const [style] of QUOTED) {
      assert.throws(
        () =>
          buildBooleanPairChallengeBase('7', {
            style,
            sqlBreakout: { commentTail: '', closeParens: ')' },
          }),
        /valid SQL breakout framing/,
      )
      const p = mint(style, undefined, 'k')
      assert.equal(
        verifyHostBooleanPairShape({ ...p, sqlBreakout: { commentTail: '', closeParens: ')' } }).ok,
        false,
      )
    }
  })

  it('TP: a vulnerable quoted predicate confirms on the quote-balanced pair', () => {
    for (const [style] of QUOTED) {
      const v = evaluateQueryDifferentialOracle(
        round(mint(style, undefined, 'r1'), mint(style, undefined, 'r2'), (_, truth) =>
          truth === false ? MISS : ROW,
        ),
      )
      assert.equal(v.confirmed, true, v.reasonCode)
    }
  })

  it('clean twin: quote-parity-checked coercing endpoint never confirms (0 FP)', () => {
    for (const [style, q] of QUOTED) {
      for (let i = 0; i < 25; i += 1) {
        const v = evaluateQueryDifferentialOracle(
          round(mint(style), mint(style), val => cleanBody(val, q)),
        )
        assert.equal(v.confirmed, false, v.reasonCode)
      }
    }
  })

  it('forged unbalanced-quote and operator-asymmetric arms fail the host shape check', () => {
    for (const [style, q] of QUOTED) {
      const p = mint(style, undefined, 'k')
      const unbalanced = { ...p, falseValue: `${p.falseValue}${q}--` }
      const reclosed = { ...p, trueValue: `${p.trueValue}${q}`, falseValue: `${p.falseValue}${q}` }
      const opAsym = { ...p, falseValue: p.falseValue.replace(`${q}=${q}`, `${q}>${q}`) }
      for (const forged of [unbalanced, reclosed, opAsym])
        assert.equal(verifyHostBooleanPairShape(forged).ok, false)
    }
  })

  it('corpus pin: quote-parity asymmetric arms on the clean twin are rejected with a pinned signature', () => {
    const c = readPin<{
      id: string
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      qdiffPins: {
        id: string
        input: QueryDiffInput
        expected: { confirmed: boolean; reasonCode: string }
      }[]
    }>('corpus')
    assert.equal(c.id, CASE)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.covers.files.includes('src/server/proof-kernel/boolean-differential.ts'))
    assert.equal(readPin<{ id: string }>('pin-signatures').id, CASE)
    for (const p of c.qdiffPins) {
      const v = evaluateQueryDifferentialOracle(qdiffPinInput(p))
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    }
  })
})

/** A replay context whose recorded arms carry one host pair minted with `style` / `sqlBreakout` (baseValue `7`). */
function recordedPairReplay(
  style: 'single_quote' | 'double_quote' | 'numeric',
  sqlBreakout?: SqlBooleanBreakout,
): { readonly ctx: QueryDiffReplayContext; readonly state: RoundState } {
  const usedPlaintexts = new Set<string>()
  const state: RoundState = {
    round: 1,
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: new AbortController().signal,
    clock: new ProveRoundClock(),
    notes: new Map(),
    console: new ProveConsoleBuffer(text => text),
    session: 'distilled-v4-quote-frame-replay',
    personaSessionOf: () => 'distilled-v4-quote-frame-replay',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings(),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
  const core = {
    runId: 'run-distilled-v4-quote-frame-replay',
    fsSentinels: { kind: 'unavailable', reason: 'unit-test' },
    fsSentinelHolds: new Map(),
  } as unknown as ProveHostCore
  roundMintApi(
    core,
    state,
    usedPlaintexts,
    'sqli_boolean',
  )('booleanPair', {
    baseValue: '7',
    style,
    param: 'q',
    ...(sqlBreakout !== undefined ? { sqlBreakout } : {}),
  })
  const exchange = (seq: number, handle: string): RecordedProveExchange => ({
    exchangeId: `ex-${seq}`,
    seq,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path: '/notes',
    pathAndQuery: `/notes?q=${handle}`,
    query: { q: handle },
    rawRequestUrl: `/notes?q=${handle}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 500,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"error":"query failed"}',
    responseJson: { error: 'query failed' },
    actorPersona: 'anonymous',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [handle],
  })
  const rec = state.booleanPairs[0]!
  const trueEx = exchange(++state.seq, rec.trueHandle)
  const falseEx = exchange(++state.seq, rec.falseHandle)
  state.exchanges.push(trueEx, falseEx)
  const ctx: QueryDiffReplayContext = {
    core,
    state,
    input: { oracle: 'query_differential', mode: 'sqli_boolean', script: '' },
    usedPlaintexts,
    trueEx,
    falseEx,
    replay: async (src, swaps) => {
      const next = new Map(swaps).get(src.usedHandles[0]!) ?? src.usedHandles[0]!
      const replayed = exchange(++state.seq, next)
      state.exchanges.push(replayed)
      return replayed
    },
  }
  return { ctx, state }
}

const replayLabels = async (ctx: QueryDiffReplayContext): Promise<string[]> => {
  const labels: string[] = []
  for await (const r of untriedBooleanStyleReplays(ctx)) labels.push(r.style)
  return labels
}

describe('untriedBooleanStyleReplays yields the quote-balanced frame after a comment-tailed quoted probe', () => {
  it('a default single_quote (`--`) round replays numeric, double_quote, then the comment-free frame', async () => {
    const { ctx, state } = recordedPairReplay('single_quote')
    assert.deepEqual(await replayLabels(ctx), [
      'numeric',
      'double_quote',
      'single_quote quote_balanced',
    ])
    const balanced = state.booleanPairs.slice(-2)
    for (const bp of balanced) {
      assert.equal(bp.pair.style, 'single_quote')
      assert.deepEqual(bp.pair.sqlBreakout, { commentTail: '' })
      assert.equal(bp.pair.param, 'q')
      for (const suffix of [bp.pair.trueSuffix, bp.pair.falseSuffix]) {
        assert.ok(suffix.startsWith("' AND '"), suffix)
        assert.equal(suffix.includes('--'), false, suffix)
        assert.equal(count(suffix, "'") % 2, 0, suffix)
      }
      assert.equal(bp.pair.trueSuffix.length, bp.pair.falseSuffix.length)
      assert.deepEqual(verifyHostBooleanPairShape(bp.pair), { ok: true })
    }
    // Every replayed pair is freshly minted: two pairs per frame, no handle reused.
    assert.equal(state.booleanPairs.length, 1 + 2 * 3)
    assert.equal(new Set(state.booleanPairs.map(bp => bp.trueHandle)).size, 7)
  })

  it('an explicit `--` breakout keeps its castType in the comment-free frame', async () => {
    const { ctx, state } = recordedPairReplay('double_quote', {
      castType: 'text',
      commentTail: '--',
    })
    assert.deepEqual(await replayLabels(ctx), [
      'numeric',
      'single_quote',
      'double_quote quote_balanced',
    ])
    for (const bp of state.booleanPairs.slice(-2)) {
      assert.deepEqual(bp.pair.sqlBreakout, { castType: 'text', commentTail: '' })
      assert.ok(bp.pair.trueSuffix.startsWith('"::text AND "'), bp.pair.trueSuffix)
      assert.equal(bp.pair.trueSuffix.includes('--'), false)
    }
  })

  it('never yields it for numeric, already comment-free, or closeParens frames (cannot rebalance)', async () => {
    assert.deepEqual(await replayLabels(recordedPairReplay('numeric').ctx), [
      'single_quote',
      'double_quote',
    ])
    const balanced = recordedPairReplay('single_quote', { commentTail: '' }).ctx
    assert.deepEqual(await replayLabels(balanced), ['numeric', 'double_quote'])
    const parens = recordedPairReplay('single_quote', { closeParens: ')', commentTail: '--' }).ctx
    assert.deepEqual(await replayLabels(parens), ['numeric', 'double_quote'])
  })

  it('a numeric comment-free closeParens round replays quoted styles with the default `--` tail, never throwing', async () => {
    const { ctx, state } = recordedPairReplay('numeric', { closeParens: ')', commentTail: '' })
    assert.deepEqual(await replayLabels(ctx), ['single_quote', 'double_quote'])
    for (const bp of state.booleanPairs.slice(1)) {
      assert.deepEqual(bp.pair.sqlBreakout, { closeParens: ')' })
      assert.ok(bp.pair.trueSuffix.endsWith('--'), bp.pair.trueSuffix)
      assert.deepEqual(verifyHostBooleanPairShape(bp.pair), { ok: true })
    }
    assert.equal(state.booleanPairs.length, 1 + 2 * 2)
  })
})

/**
 * `GET /notes?q=` over an emulated quoted filter followed by a bound `LIMIT ?` (`vulnerable`): a `--` comment swallows
 * the placeholder and unbalanced quotes break the literal (500 on both arms); a balanced `7' AND 'a'='b' AND 'c'='d`
 * predicate evaluates. The clean twin refuses `--` (input check) and otherwise binds the value as a literal.
 */
function notesServer(vulnerable: boolean): Server {
  const server = createServer((req, res) => {
    const v = new URL(req.url ?? '/', 'http://x').searchParams.get('q') ?? ''
    const reply = (status: number, body: string) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(body)
    }
    if (v.includes('--')) return reply(500, '{"error":"query failed"}')
    if (!vulnerable) return reply(200, v === '7' ? ROW : MISS)
    if (count(v, "'") % 2 !== 0) return reply(500, '{"error":"query failed"}')
    const m = /^([^']*)((?:' AND '\d+'='\d+)+)'$/.exec(`${v}'`)
    if (!m) return reply(200, v === '7' ? ROW : MISS)
    const holds = [...m[2]!.matchAll(/'(\d+)'='(\d+)/g)].every(c => c[1] === c[2])
    return reply(200, m[1] === '7' && holds ? ROW : MISS)
  })
  return server
}

const QUOTED_SCRIPT = `
  const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
  for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
    kovo.bind({ [role]: await kovo.http('anonymous', '/notes', { query: { q: v } }) })
`

describe('prove host: `--` identical_error_envelopes auto-replays the quote-balanced frame (loopback)', () => {
  const servers: Server[] = []
  after(async () => {
    for (const server of servers)
      await new Promise<void>(done => {
        server.closeAllConnections()
        server.close(() => done())
      })
  })
  const prove = async (vulnerable: boolean) => {
    const server = notesServer(vulnerable)
    servers.push(server)
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    const addr = server.address()
    assert.ok(addr && typeof addr !== 'string')
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `test-quote-balanced-replay-${vulnerable ? 'vuln' : 'clean'}`,
      targetOrigin: `http://127.0.0.1:${addr.port}`,
      personas: [],
      send: async (_persona, r, signal) => {
        const res = await fetch(r.url, {
          method: r.method,
          headers: r.headers,
          body: r.body,
          signal,
        })
        return {
          status: res.status,
          headers: { 'content-type': res.headers.get('content-type') ?? '' },
          body: await res.text(),
        }
      },
    })
    return host.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: QUOTED_SCRIPT,
    })
  }

  it('vulnerable quoted slot confirms through the comment-free quote-balanced replay', async () => {
    const out = await prove(true)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin rejects every replayed frame, including the quote-balanced one (0 FP)', async () => {
    const out = await prove(false)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.hint ?? '', /single_quote quote_balanced -> /)
  })
})

describe('quote-balanced frame independent review pin', () => {
  const REVIEW_CASE = 'r305-quote-balanced-frame-reflected-coercion-fp'
  const read = <T>(dir: string) =>
    JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', dir, `${REVIEW_CASE}.json`), 'utf8')) as T
  it('genuine quote-balanced arms reflected by a coercing clean twin never confirm', () => {
    const c = read<{
      side: string
      expected: { confirmed: boolean }
      exchanges: { id: string; pathAndQuery: string }[]
      qdiffPins: {
        id: string
        input: QueryDiffInput
        expected: { confirmed: boolean; reasonCode: string }
      }[]
    }>('corpus')
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.equal(read<{ id: string }>('pin-signatures').id, REVIEW_CASE)
    const q = (id: string) =>
      new URL(c.exchanges.find(e => e.id === id)!.pathAndQuery, 'http://x').searchParams.get('q')
    for (const [key, t, f] of [
      ['rv-a', 't1', 'f1'],
      ['rv-b', 't2', 'f2'],
    ] as const) {
      const p = buildBooleanPairChallengeBase('7', {
        style: 'single_quote',
        sqlBreakout: { commentTail: '' },
        param: 'q',
        deterministicKey: key,
      })
      assert.deepEqual([q(t), q(f)], [p.trueValue, p.falseValue])
      assert.equal(verifyHostBooleanPairShape(p).ok, true)
    }
    for (const p of c.qdiffPins) {
      const v = evaluateQueryDifferentialOracle(qdiffPinInput(p))
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    }
  })
})
