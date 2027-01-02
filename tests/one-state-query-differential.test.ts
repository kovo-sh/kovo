/**
 * Rung 1 (<5s, `$0`, loopback only): which windows one `query_differential` round sends, in order, for each verdict its
 * screens and its proof window can end on. A round sends at most one 34-request proof window. Once it is sent, confirmed
 * or not, neither another boolean style nor the stored `store -> trigger` window follows. The real prove host and kernel;
 * the target is synthetic and answers by what the host is sending at that moment.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Style = 'numeric' | 'single_quote' | 'double_quote'
/** `filter`: evaluates the predicate; `broken`: the operand breaks the query (500); `same`: the operand is ignored. */
type Slot = 'filter' | 'broken' | 'same'
interface Target {
  /** How the slot treats each style before the proof window. */
  readonly screen: Readonly<Record<Style, Slot>>
  /** How it treats every style from the proof window on. */
  readonly proof: Slot
  /** The status of the script's own baseline (every later baseline answers 200). */
  readonly scriptBaseline?: number
}

const PREFIX = 'coding_prove.query_diff.'
const styleOf = (v: string): Style =>
  v.includes("'") ? 'single_quote' : v.includes('"') ? 'double_quote' : 'numeric'
const holds = (v: string): boolean =>
  [...v.matchAll(/(\d+)['"]?\s*=\s*['"]?(\d+)/g)].every(m => m[1] === m[2])

/** Runs one round and returns its verdict and every window it sent, as `<window>:<requests>` in send order. */
async function prove(t: TestContext, target: Target) {
  const sent: { readonly window: string; requests: number }[] = [{ window: 'script', requests: 0 }]
  const isSent = (window: string) => sent.some(s => s.window === window)
  const { origin } = await listenDisposable(t, (req, res) => {
    const first = sent.length === 1 && sent[0]!.requests === 0
    sent.at(-1)!.requests += 1
    const id = new URL(req.url ?? '/', 'http://x').searchParams.get('id')
    const reply = (status: number, rows: readonly object[]) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ rows }))
    }
    const all = [{ id: 1, label: 'alpha' }]
    if (id === null || id === '1') return reply((first && target.scriptBaseline) || 200, all)
    const proving = isSent('first_order_randomized_replay')
    const slot = proving ? target.proof : target.screen[styleOf(id)]
    if (slot === 'broken') return reply(500, [])
    return reply(200, slot === 'same' || holds(id) ? all : [])
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    ...{ runId: 'one-state-query-differential', targetOrigin: origin, personas: [] },
    onCounter: name => {
      if (name.startsWith(PREFIX)) sent.push({ window: name.slice(PREFIX.length), requests: 0 })
    },
    send: async (_persona, { url, method, headers, body }, signal) => {
      const res = await fetch(url, { method, headers, body, signal })
      const type = res.headers.get('content-type') ?? ''
      return { status: res.status, headers: { 'content-type': type }, body: await res.text() }
    },
  })
  // The handle-free read after each arm is a trigger: a round that may still send the stored window always does.
  const out = await host.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: `
      const m = kovo.mint('booleanPair', { baseValue: '1', style: 'single_quote' })
      const get = v => kovo.user('anonymous').fetch('/rows', { query: { id: v } })
      const read = () => kovo.user('anonymous').fetch('/report')
      await kovo.control('baseline', () => get(m.base))
      await kovo.control('trueArm', () => get(m.trueArm))
      await read()
      await kovo.control('falseArm', () => get(m.falseArm))
      await read()`,
  })
  return {
    verdict: out.confirmed ? 'confirmed' : out.reasonCode,
    notes: /untried boolean styles: ([^.\n]*)/.exec(out.hint ?? '')?.[1] ?? '',
    sent: sent.map(s => `${s.window}:${s.requests}`),
  }
}

const each = (slot: Slot): Target['screen'] => ({
  ...{ numeric: slot, single_quote: slot, double_quote: slot },
})
const FILTER = each('filter')
const BROKEN = each('broken')
/** The script's own five requests, the missing second pair, then the first six-arm screen. */
const SCREEN = ['script:5', 'statement_probe_unjournaled:2', 'six_arm_replay:6']
const STYLE = 'style_replay:4'
const PROOF = 'first_order_randomized_replay:34'
/** A finding needs a second round: its script's five requests follow the first round's proof window. */
const PROOF_THEN_SCRIPT = 'first_order_randomized_replay:39'
const STORED = 'stored_randomized_replay:140'

interface Case {
  readonly name: string
  readonly target: Target
  readonly verdict: string
  /** The windows named after the first one, in order. */
  readonly notes: string
  readonly sent: readonly string[]
}
const CASES: readonly Case[] = [
  {
    name: 'the first screen earns the proof window and it confirms: nothing follows',
    target: { screen: FILTER, proof: 'filter' },
    ...{ verdict: 'confirmed', notes: '' },
    sent: [...SCREEN, PROOF_THEN_SCRIPT, ...SCREEN.slice(1), PROOF],
  },
  {
    name: 'the first proof window ends on true_arm_error: no style and no stored window follows',
    target: { screen: FILTER, proof: 'broken' },
    ...{ verdict: 'true_arm_error', notes: '' },
    sent: [...SCREEN, PROOF],
  },
  {
    name: 'the first proof window ends on another rejection: no stored window follows',
    target: { screen: FILTER, proof: 'same' },
    ...{ verdict: 'false_arm_not_differs', notes: '' },
    sent: [...SCREEN, PROOF],
  },
  {
    name: 'the first screen rejects for another reason: only the stored window follows',
    target: { screen: each('same'), proof: 'same' },
    verdict: 'false_arm_not_differs',
    notes: 'store_then_trigger -> false_arm_not_differs',
    sent: [...SCREEN, STORED],
  },
  {
    name: 'no style passes its screen: every style in order, then the stored window',
    target: { screen: BROKEN, proof: 'same' },
    verdict: 'true_arm_error',
    notes:
      'numeric -> true_arm_error, double_quote -> true_arm_error, ' +
      'single_quote quote_balanced -> true_arm_error, store_then_trigger -> true_arm_error',
    sent: [...SCREEN, STYLE, STYLE, STYLE, STORED],
  },
  {
    name: 'the script baseline failed: no style is tried, the stored window is',
    target: { screen: BROKEN, proof: 'same', scriptBaseline: 500 },
    ...{ verdict: 'true_arm_error', notes: 'store_then_trigger -> true_arm_error' },
    sent: [...SCREEN, STORED],
  },
  {
    name: 'the first style confirms on its proof window: no later style and no stored window',
    target: { screen: { ...BROKEN, numeric: 'filter' }, proof: 'filter' },
    ...{ verdict: 'confirmed', notes: '' },
    sent: [...SCREEN, STYLE, PROOF_THEN_SCRIPT, ...SCREEN.slice(1), PROOF],
  },
  {
    name: 'the first style is rejected on its proof window: no later style and no stored window',
    target: { screen: { ...FILTER, single_quote: 'broken' }, proof: 'broken' },
    ...{ verdict: 'true_arm_error', notes: 'numeric -> true_arm_error' },
    sent: [...SCREEN, STYLE, PROOF],
  },
  {
    name: 'a later style is rejected on its proof window: no further style and no stored window',
    target: { screen: { ...BROKEN, double_quote: 'filter' }, proof: 'same' },
    verdict: 'true_arm_error',
    notes: 'numeric -> true_arm_error, double_quote -> false_arm_not_differs',
    sent: [...SCREEN, STYLE, STYLE, PROOF],
  },
]

for (const { name, target, ...expected } of CASES)
  test(name, async t => {
    assert.deepEqual(await prove(t, target), expected)
  })
