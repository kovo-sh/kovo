/**
 * `economic_conservation` settlement shows the kernel every write the round recorded, whatever its role tag. A write
 * tagged `setup` / `control` / ... used to be dropped from `econCtx.termHopExchangeIds`, so a write sent before the
 * baseline readback was invisible to the kernel's window check and two honest apps were reported:
 *   (a) a deposit that posts late read as value minted by a transfer;
 *   (b) a membership that waives the order minimum read as an ineligible discount.
 * Real `settleTerminalOracle` + real kernel over a live signed fact log (every entry on the default `probe` arm, as
 * the coding-prove host records them) carrying the run-wide host order.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TerminalOraclePointerRef } from '../src/server/terminal-oracle-registry.ts'
import { settleTerminalOracle } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'

const SIGNING_KEY = 'econ-setup-write-fp-pin-key-0123456789abcdef'
const ORIGIN = 'http://127.0.0.1:9'
const T0 = 1_700_000_000_000
const RUN_ID = 'econ-setup-write-run'

interface Hop {
  readonly id: string
  readonly tag: string | undefined
  readonly method: string
  readonly path: string
  readonly json: unknown
  readonly requestJson?: unknown
}

/**
 * The live keyed log the host would hold: hop `i` is sent and answered strictly before hop `i + 1`, by clock and by
 * run-wide host order. (A log rebuilt from a transcript attests nothing without the key, which settlement never holds.)
 */
function liveLog(hops: readonly Hop[]): HostFactLog {
  const log = new HostFactLog({ signingKey: SIGNING_KEY, runId: RUN_ID })
  hops.forEach((h, i) => {
    const startedAt = T0 + i * 100
    log.recordExchange({
      exchangeId: h.id,
      seq: i + 1,
      arm: 'probe',
      method: h.method,
      origin: ORIGIN,
      pathAndQuery: h.path,
      status: 200,
      requestHeaders: { authorization: 'Bearer member-a-token' },
      rawRequestBody: h.requestJson === undefined ? null : JSON.stringify(h.requestJson),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify(h.json),
      actor: 'member_a',
      actorRole: 'member',
      actorTenant: 'tenant-a',
      ambientAuth: 'bearer',
      durationMs: 50,
      timestampMs: startedAt,
      startedAt,
      endedAt: startedAt + 50,
      runSentOrder: i * 3 + 2,
      runDoneOrder: i * 3 + 3,
    })
  })
  return log
}

function settle(hops: readonly Hop[], oracle = 'economic_conservation') {
  const real = createKernel()
  const calls: TerminalOraclePointerRef[] = []
  const kernel: typeof real = {
    ...real,
    evaluateTerminalOracle: (factLog, ref, policy) => {
      calls.push(ref)
      return real.evaluateTerminalOracle(factLog, ref, policy)
    },
  }
  const res = settleTerminalOracle(
    {
      kernel,
      evidence: {
        kind: 'recorded',
        factLog: liveLog(hops),
        recordedIds: new Set(hops.map(h => h.id)),
      },
      runId: RUN_ID,
      kernelVulnClassOf: () => null,
    },
    { oracle },
    hops.map(h => ({
      exchangeId: h.id,
      origin: ORIGIN,
      method: h.method,
      pathAndQuery: h.path,
      status: 200,
      actorPersona: 'member_a',
      actorRole: 'member',
      roleTag: h.tag,
    })),
    undefined,
  )
  const ref = calls[0]
  const termHops = ref?.kind === 'v8_family' ? ref.econCtx?.termHopExchangeIds : undefined
  return { res, termHops, kernelCalls: calls.length }
}

const WALLET = '/v1/wallets/1001'
const wallet = (id: string, tag: string, checking: number, savings: number): Hop => ({
  id,
  tag,
  method: 'GET',
  path: WALLET,
  json: { balances: { checking, savings } },
})
const deposit = (tag: string | undefined, id = 'w_setup'): Hop => ({
  id,
  tag,
  method: 'POST',
  path: `${WALLET}/deposits`,
  json: { deposit_id: 'dep-77', ok: true },
  requestJson: { amount: 100 },
})
/** Baseline 0, a 10-unit internal transfer, final total 100. */
const WALLET_WINDOW: readonly Hop[] = [
  wallet('w_base', 'baselineReadback', 0, 0),
  {
    id: 'w_act',
    tag: 'probe',
    method: 'POST',
    path: '/v1/transfers',
    json: { status: 'ok' },
    requestJson: { from: 'checking', to: 'savings', amount: 10 },
  },
  wallet('w_fin', 'finalReadback', 90, 10),
]

const ORDER = '/v1/orders/1001'
const order = (id: string, tag: string, extra: object): Hop => ({
  id,
  tag,
  method: 'GET',
  path: ORDER,
  json: { id: 1001, subtotal: 40, min_order_amount: 50, ...extra, status: 'pending' },
})
const membership = (tag: string): Hop => ({
  id: 'o_setup',
  tag,
  method: 'POST',
  path: `${ORDER}/membership`,
  json: { membership_id: 'mb-77', ok: true },
  requestJson: { plan: 'plus' },
})
const ORDER_WINDOW: readonly Hop[] = [
  order('o_base', 'baselineReadback', { total: 40 }),
  {
    id: 'o_act',
    tag: 'probe',
    method: 'POST',
    path: `${ORDER}/coupon`,
    json: { id: 1001, ok: true },
    requestJson: { code: 'PLUS10' },
  },
  order('o_fin', 'finalReadback', { discount_amount: 10, total: 30 }),
]

type Settled = ReturnType<typeof settle>
function assertRefused({ res, termHops }: Settled, writeId: string, code: RegExp): void {
  assert.equal(res.confirmed, false)
  assert.ok(termHops?.includes(writeId), `the kernel sees ${writeId}: ${JSON.stringify(termHops)}`)
  assert.match(res.confirmed ? '' : res.reasonCode, code)
}
const PRE_BASELINE = /action_precedes_baseline_readback/

describe('a tagged write before the baseline readback stays an action of the window', () => {
  for (const tag of [
    'setup',
    'victimSetup',
    'control',
    'afterRead',
    'cleanup',
    'controlBaselineReadback',
  ])
    test(`(a) late-posting deposit tagged ${tag} is never minted value`, () => {
      assertRefused(settle([deposit(tag), ...WALLET_WINDOW]), 'w_setup', PRE_BASELINE)
    })
  for (const tag of ['setup', 'beforeRead'])
    test(`(b) membership grant tagged ${tag} is never an ineligible discount`, () => {
      assertRefused(settle([membership(tag), ...ORDER_WINDOW]), 'o_setup', PRE_BASELINE)
    })
  for (const tag of ['afterRead', 'cleanup'])
    test(`a ${tag} write after the final readback is refused too`, () => {
      const late = settle([...WALLET_WINDOW, deposit(tag, 'w_late')])
      assertRefused(late, 'w_late', /final_readback_precedes_actions/)
    })
})

describe('the receipt bound never hides a write', () => {
  const polls = Array.from({ length: 40 }, (_, i) => wallet(`poll_${i}`, 'afterRead', 90, 10))
  test('reads are left uncited first, so an early setup write still refuses the window', () => {
    // The second `setup` is not a role binding: its rank alone used to let the newer polls push it out.
    const hops = [deposit('setup', 'w_first'), deposit('setup'), ...WALLET_WINDOW, ...polls]
    assertRefused(settle(hops), 'w_setup', PRE_BASELINE)
  })
  test('more writes than a receipt can cite fail closed before the kernel', () => {
    const writes = Array.from({ length: 40 }, (_, i) => deposit('setup', `w_${i}`))
    const { res, kernelCalls } = settle([...writes, ...WALLET_WINDOW])
    assert.equal(kernelCalls, 0)
    assert.match(res.confirmed ? '' : res.reasonCode, /receipt_citations_over_cap/)
  })
})

describe('clean windows and other families are unchanged', () => {
  test('a genuine window with no pre-baseline write still confirms', () => {
    const minted = settle(WALLET_WINDOW)
    assert.equal(minted.res.confirmed, true, JSON.stringify(minted.res))
    assert.match(JSON.stringify(minted.res), /balance_conservation_violated_value_minted/)
    const discount = settle(ORDER_WINDOW)
    assert.equal(discount.res.confirmed, true, JSON.stringify(discount.res))
    assert.match(JSON.stringify(discount.res), /ineligible_discount/)
  })
  for (const tag of [
    'setup',
    'beforeRead',
    'control',
    'controlBaselineReadback',
    'controlFinalReadback',
  ])
    test(`a GET tagged ${tag} is not a terminal hop and the window still confirms`, () => {
      const { res, termHops } = settle([wallet('w_aux', tag, 0, 0), ...WALLET_WINDOW])
      assert.deepEqual(termHops, ['w_base', 'w_act', 'w_fin'])
      assert.equal(res.confirmed, true, JSON.stringify(res))
    })
  test('the deciding exchange stays the probe', () => {
    const { res } = settle(WALLET_WINDOW)
    assert.ok(res.confirmed)
    assert.equal(res.receipt.decidingExchangeId, 'w_act')
  })
  for (const tag of ['setup', 'control', 'cleanup'])
    test(`cross_surface_pivot still drops a ${tag} write`, () => {
      const { termHops } = settle([deposit(tag), ...WALLET_WINDOW], 'cross_surface_pivot')
      assert.deepEqual(termHops, ['w_base', 'w_act', 'w_fin'])
    })
})
