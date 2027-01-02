/**
 * `kovo.mint('booleanPair', { sqlBreakout })` reaches the kernel host-minted SQL breakout frame through the
 * production prove host (post-merge seam review: the option used to be dropped before `mintHostBooleanPair`).
 * Loopback vulnerable twin confirms with framed arms; an inert clean twin and a malformed frame fail closed.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { createServer } from 'node:http'
import { syncBuiltinESMExports } from 'node:module'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import type { SqlBooleanBreakout } from '../src/server/kernel/support/boolean-pair.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import {
  pairCanaryWords,
  replayFreshSecondPair,
  replayHostSixArmWindow,
  untriedBooleanStyleReplays,
  type QueryDiffReplayContext,
} from '../src/server/verify/coding-prove/prove-query-diff-replays.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function loopback(
  evaluates: boolean,
  opts?: { readonly requireFrame?: boolean },
): Promise<{ origin: string; seen: string[] }> {
  const seen: string[] = []
  const srv = createServer((req, res) => {
    const raw = new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? ''
    seen.push(raw)
    const framed = !opts?.requireFrame || (raw.startsWith('1::int) AND ') && raw.endsWith('--'))
    const eq = framed ? /(\d+)\s*=\s*(\d+)/.exec(raw) : null
    const matches = !evaluates || !eq || Number(eq[1]) === Number(eq[2])
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return { origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, seen }
}

const script = (frame: string) => `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric', sqlBreakout: ${frame} });
  await kovo.control('baseline', () => kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.base)));
  await kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.trueArm));
  await kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.falseArm));
`

async function prove(origin: string, frame: string) {
  const rt = await createSeamScanRuntime({ target: origin })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: script(frame),
  })
}

describe('kovo.mint("booleanPair") sqlBreakout host frame', () => {
  it('mints framed arms on the wire (including host-replayed pair 2) and confirms on the vulnerable twin', async () => {
    const { origin, seen } = await loopback(true, { requireFrame: true })
    const res = await prove(origin, `{ castType: 'int', closeParens: ')', commentTail: '--' }`)
    assert.equal(res.confirmed, true, JSON.stringify(res))
    // Both script arms and host-replayed pair 2 arms carry the host frame.
    const framed = seen.filter(v => v.startsWith('1::int) AND ') && v.endsWith('--'))
    assert.ok(framed.length >= 4, JSON.stringify(seen))
  })

  it('does not confirm the inert clean twin with the same frame', async () => {
    const { origin } = await loopback(false)
    const res = await prove(origin, `{ castType: 'int', closeParens: ')', commentTail: '--' }`)
    assert.equal(res.confirmed, false, JSON.stringify(res))
  })

  it('rejects malformed frames as sandbox API misuse before any request', async () => {
    for (const frame of [
      `{ castType: 42 }`,
      `{ castType: 'int', extra: ')' }`,
      `{ castType: 'a b' }`,
      `'int'`,
    ]) {
      const { origin, seen } = await loopback(true)
      const res = await prove(origin, frame)
      assert.equal(res.confirmed, false, frame)
      assert.equal(res.reasonCode, 'sandbox_api_misuse', `${frame} ${JSON.stringify(res)}`)
      assert.match(String(res.hint), /sqlBreakout/, frame)
      assert.deepEqual(seen, [], frame)
    }
  })
})

function makeReplayContext(sqlBreakout?: SqlBooleanBreakout): {
  readonly ctx: QueryDiffReplayContext
  readonly state: RoundState
} {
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
    clock: new ProveRoundClock(liveHostRuntime),
    notes: new Map(),
    console: new ProveConsoleBuffer(text => text),
    session: 'replay-sql-breakout-test',
    personaSessionOf: () => 'replay-sql-breakout-test',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings(),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
  const core = {
    runId: 'run-sql-breakout-replay',
    fsSentinels: { kind: 'unavailable', reason: 'unit-test' },
    fsSentinelHolds: new Map(),
  } as unknown as ProveHostCore
  const mint = roundMintApi(core, state, usedPlaintexts, 'sqli_boolean')
  mint('booleanPair', {
    baseValue: '1',
    style: 'numeric',
    param: 'id',
    ...(sqlBreakout !== undefined ? { sqlBreakout } : {}),
  })
  const rec = state.booleanPairs[0]!
  const makeExchange = (seq: number, handle: string): RecordedProveExchange => ({
    exchangeId: `ex-${seq}`,
    seq,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path: '/rows',
    pathAndQuery: `/rows?id=${handle}`,
    query: { id: handle },
    rawRequestUrl: `/rows?id=${handle}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"rows":[]}',
    responseJson: { rows: [] },
    actorPersona: 'anonymous',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [handle],
  })
  const trueEx = makeExchange(++state.seq, rec.trueHandle)
  const falseEx = makeExchange(++state.seq, rec.falseHandle)
  state.exchanges.push(trueEx, falseEx)
  const ctx: QueryDiffReplayContext = {
    core,
    state,
    input: { oracle: 'query_differential', mode: 'sqli_boolean', script: '' },
    usedPlaintexts,
    trueEx,
    falseEx,
    replay: async (src, swaps) => {
      const swapMap = new Map(swaps)
      const nextHandle = swapMap.get(src.usedHandles[0]!) ?? src.usedHandles[0]!
      const replayed = makeExchange(++state.seq, nextHandle)
      state.exchanges.push(replayed)
      return replayed
    },
  }
  return { ctx, state }
}

describe('freshPairSwaps sqlBreakout forwarding in query_differential replays', () => {
  it('forwards exact sqlBreakout through replayFreshSecondPair and untriedBooleanStyleReplays', async () => {
    const sqlBreakout: SqlBooleanBreakout = {
      castType: 'int',
      closeParens: ')',
      commentTail: '--',
    }
    const { ctx, state } = makeReplayContext(sqlBreakout)

    await replayFreshSecondPair(ctx, undefined)
    assert.equal(state.booleanPairs.length, 2)
    const pair2 = state.booleanPairs[1]!
    assert.deepEqual(pair2.pair.sqlBreakout, sqlBreakout)
    assert.equal(pair2.pair.style, 'numeric')
    assert.equal(pair2.pair.param, 'id')
    assert.ok(
      pair2.pair.trueValue.startsWith('1::int) AND ') && pair2.pair.trueValue.endsWith('--'),
    )
    assert.ok(
      pair2.pair.falseValue.startsWith('1::int) AND ') && pair2.pair.falseValue.endsWith('--'),
    )

    const replayedStyles: string[] = []
    for await (const replay of untriedBooleanStyleReplays(ctx)) {
      replayedStyles.push(replay.style)
    }
    assert.deepEqual(replayedStyles.sort(), ['double_quote', 'single_quote'])
    const stylePairs = state.booleanPairs.slice(2)
    assert.equal(stylePairs.length, 4)
    for (const bp of stylePairs) {
      assert.deepEqual(bp.pair.sqlBreakout, sqlBreakout)
      assert.equal(bp.pair.param, 'id')
      const quote = bp.pair.style === 'single_quote' ? "'" : '"'
      assert.ok(
        bp.pair.trueValue.startsWith(`1${quote}::int) AND `) && bp.pair.trueValue.endsWith('--'),
        bp.pair.trueValue,
      )
      assert.ok(
        bp.pair.falseValue.startsWith(`1${quote}::int) AND `) && bp.pair.falseValue.endsWith('--'),
        bp.pair.falseValue,
      )
    }
  })

  it('omits sqlBreakout in replayFreshSecondPair and untriedBooleanStyleReplays when undefined', async () => {
    const { ctx, state } = makeReplayContext(undefined)

    await replayFreshSecondPair(ctx, undefined)
    assert.equal(state.booleanPairs.length, 2)
    const pair2 = state.booleanPairs[1]!
    assert.equal(pair2.pair.sqlBreakout, undefined)
    assert.equal(Object.hasOwn(pair2.pair, 'sqlBreakout'), false)

    const replayedStyles: string[] = []
    for await (const replay of untriedBooleanStyleReplays(ctx)) {
      replayedStyles.push(replay.style)
    }
    assert.deepEqual(replayedStyles.sort(), ['double_quote', 'single_quote'])
    const stylePairs = state.booleanPairs.slice(2)
    assert.equal(stylePairs.length, 4)
    for (const bp of stylePairs) {
      assert.equal(bp.pair.sqlBreakout, undefined)
      assert.equal(Object.hasOwn(bp.pair, 'sqlBreakout'), false)
    }
  })
})

/** `[lead, x, y - x, tail]` draws of one minted pair: `[3, 1, 1, 42]` mints the operands `3142` / `3242`. */
type PairDraw = readonly [number, number, number, number]

/** Run `fn` with the first `booleanPair` mints drawing `draws` from the CSPRNG; every later draw is real. */
async function withPairDraws(draws: readonly PairDraw[], fn: () => Promise<void>): Promise<void> {
  const real = crypto.randomInt
  const queue = draws.flat()
  const scripted = (min: number, max: number): number => queue.shift() ?? real(min, max)
  Object.assign(crypto, { randomInt: scripted })
  syncBuiltinESMExports()
  try {
    await fn()
    assert.deepEqual(queue, [], 'every scripted draw was minted')
  } finally {
    Object.assign(crypto, { randomInt: real })
    syncBuiltinESMExports()
  }
}

describe('host-replayed booleanPair windows never reuse a canary word (operand_not_host_fresh)', () => {
  const SCRIPT: PairDraw = [3, 1, 1, 42] // 3142 / 3242
  const SHARES_SCRIPT: PairDraw = [3, 2, 1, 42] // 3242 / 3342
  const FIRST: PairDraw = [5, 1, 1, 42] // 5142 / 5242
  const SHARES_FIRST: PairDraw = [5, 2, 1, 42] // 5242 / 5342
  const SECOND: PairDraw = [7, 1, 1, 42] // 7142 / 7242
  const wordsOf = (state: RoundState) =>
    state.booleanPairs.map(({ pair }) => pairCanaryWords(pair.trueSuffix, pair.falseSuffix))

  it('six-arm window: re-mints a second pair sharing one word with the first', async () => {
    await withPairDraws([SCRIPT, FIRST, SHARES_FIRST, SECOND], async () => {
      const { ctx, state } = makeReplayContext(undefined)
      const out = await replayHostSixArmWindow(ctx, ctx.trueEx, ctx.trueEx, ctx.falseEx)
      assert.equal(out.kind, 'replayed')
      assert.deepEqual(wordsOf(state).slice(1), [
        ['5142', '5242'],
        ['7142', '7242'],
      ])
    })
  })

  it('second pair: re-mints a draw sharing one word with the recorded pair', async () => {
    await withPairDraws([SCRIPT, SHARES_SCRIPT, SECOND], async () => {
      const { ctx, state } = makeReplayContext(undefined)
      await replayFreshSecondPair(ctx, undefined)
      assert.deepEqual(wordsOf(state).slice(1), [['7142', '7242']])
    })
  })

  it('untried style: re-mints a second pair sharing one word with the first', async () => {
    await withPairDraws([SCRIPT, FIRST, SHARES_FIRST, SECOND], async () => {
      const { ctx, state } = makeReplayContext(undefined)
      for await (const { arms } of untriedBooleanStyleReplays(ctx)) {
        assert.equal(arms.length, 4)
        break
      }
      assert.deepEqual(wordsOf(state).slice(1), [
        ['5142', '5242'],
        ['7142', '7242'],
      ])
    })
  })
})
