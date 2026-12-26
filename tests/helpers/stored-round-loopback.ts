/**
 * Two-step `store -> trigger` `query_differential` rounds over a stored-value target (R3-05 P0s 9fe8c1d82c,
 * 8284a04b73): the target is one stateful handler (`POST /prefs` stores `rule`, `GET /report` renders a view of the
 * stored writes), served either on a REAL `127.0.0.1` listener (`storeTarget`) or, for large sweeps, called in-process
 * (`inProcessTarget`: SYNTHETIC wire, the same handler bytes without a socket). `storedRound` drives the host's round
 * against either: the first-order ABBA window it settled before (pre-window traffic), then two baselines and the
 * schedule's adjacent fresh pairs, each store followed by its trigger read, every exchange stamped on one counter.
 * Fakes sit only at the outer edge (the target); the round is settled by the real kernel adapter.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import type { OrderEpochId } from '../../src/server/core/ports/kernel-host-ports.ts'
import { unicodeTokens } from '../../src/server/core/text/unicode-tokens.ts'
import {
  settleQueryDifferentialRound,
  type FirstOrderQueryDiffRound,
  type QueryDiffExchange,
  type StoredQueryDiffRound,
} from '../../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  STORED_SCHEDULE_PAIR_FLOOR,
  type QuotientCanary,
  type StoredPolarity,
} from '../../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import type { StoredTriggerBinding } from '../../src/server/kernel/causal/effects/stored-trigger-binding.ts'
import { listenDisposable } from '../../src/server/runtime/disposable-handles.ts'
import { mintBooleanOperands } from '../../src/server/verify/coding-prove/prove-byte-parity.ts'
import { drawStoredSchedule } from '../../src/server/verify/coding-prove/preparations/query-differential.ts'

export const BASE = '7'
const ITEM = Object.freeze({ id: 7, title: 'Quarterly plan' })
/** Writes the round sends before the injected steps: 6 pre-window ABBA stores + 2 baselines. */
export const PRE_INJECTED_WRITES = 8

/** What `GET /report` renders: `true` lists the item. `writes` = every stored value so far, `read` = 0-based read index. */
export type StoreView = (writes: readonly string[], read: number) => boolean

/** How a label twin reads its stored rule: interpreted (normal / inverted render), or kept as data. */
export type StoreMode =
  | 'stored_rule_interpreted'
  | 'stored_rule_inverted'
  | 'stored_label_exact'
  | 'stored_label_excluded'
  | 'stored_label_prefix'

function visible(mode: StoreMode, stored: string): boolean {
  const w = stored.split(' ')
  const rule = w[0] === BASE && (w.length === 1 || (w.length === 3 && w[1] === w[2]))
  switch (mode) {
    case 'stored_rule_interpreted':
      return rule
    case 'stored_rule_inverted':
      return !rule
    case 'stored_label_exact':
      return stored === BASE
    case 'stored_label_excluded':
      return stored !== BASE
    case 'stored_label_prefix':
      return w[0] === BASE
  }
}

/** `lag`: the trigger reads the write `lag` stores back (0 = its own store). */
export const labelTwin =
  (mode: StoreMode, lag = 0): StoreView =>
  writes =>
    visible(mode, writes[writes.length - 1 - lag] ?? '')

/** A trigger read ignoring the store: listed for `period / 2` reads, then not, shifted by `offset` reads. */
export const toggleTwin =
  (period: 2 | 4, offset = 0): StoreView =>
  (_, read) =>
    Math.floor((read + offset) / (period / 2)) % 2 === 0

/** The stored value's words (the canary words ride `x.y` dotted operands). */
const words = (v: string): string[] => v.split(' ').flatMap(w => w.split('.'))
/**
 * Per-target novelty memo: `at(writes, i)` = write `i` carries a word none of the previous `window` writes (all of them
 * by default) carried. Writes only grow, so the unbounded-window flags are computed once each, in order.
 */
function noveltyMemo(window?: number): (writes: readonly string[], i: number) => boolean {
  const flags: boolean[] = []
  const seen = new Set<string>()
  return (writes, i) => {
    if (window !== undefined) {
      const recent = new Set(writes.slice(Math.max(0, i - window), i).flatMap(words))
      return words(writes[i] ?? '').some(w => !recent.has(w))
    }
    for (let j = flags.length; j <= i && j < writes.length; j += 1) {
      const ws = words(writes[j]!)
      flags.push(ws.some(w => !seen.has(w)))
      for (const w of ws) seen.add(w)
    }
    return flags[i] ?? false
  }
}

/**
 * R3-05 P0 8284a04b73 novelty / dedup twins: the value is kept as data, only its novelty is rendered.
 * `first_seen`: listed iff the latest write carries an unseen word; `first_seen_base_mirror`: also lists the baseline
 * verbatim (so the base reads alike the first-seen store of each pair); `window`: novelty against the last `window`
 * writes only (sliding-window LRU dedup); `warmupPairs`: the first injected pairs render a constant before novelty.
 */
export function noveltyTwin(opts: {
  readonly variant: 'first_seen' | 'first_seen_base_mirror'
  readonly window?: number
  readonly warmupPairs?: number
}): StoreView {
  const novel = noveltyMemo(opts.window)
  const mirror = opts.variant === 'first_seen_base_mirror'
  return writes => {
    const i = writes.length - 1
    if (i >= PRE_INJECTED_WRITES && i < PRE_INJECTED_WRITES + 2 * (opts.warmupPairs ?? 0))
      return false
    return (mirror && writes[i] === BASE) || novel(writes, i)
  }
}

/**
 * Writes become readable in batches of `every` (`offset` shifts the flush boundary); the report renders the
 * base-mirrored novelty of the last flushed write, as of when it was written.
 */
export function batchFlushTwin(every: number, offset: number): StoreView {
  const novel = noveltyMemo()
  return writes => {
    let m = writes.length
    while (m > 0 && (m - offset) % every !== 0) m -= 1
    if (m === 0) return false
    return writes[m - 1] === BASE || novel(writes, m - 1)
  }
}

/** Listed iff the latest write's word multiset equals the previous write's (`sameTokenSet(v_i, v_{i-1})`). */
export const prevSameTokensTwin: StoreView = writes => {
  const key = (v: string | undefined) => (v === undefined ? null : words(v).sort().join(' '))
  return key(writes.at(-1)) === key(writes.at(-2))
}

/** One target's stateful handler: `POST /prefs` stores `rule`, every other request renders `view`. */
function targetHandler(view: StoreView): (method: string, path: string, body: string) => string {
  const writes: string[] = []
  let reads = 0
  return (method, path, body) => {
    if (method === 'POST' && path === '/prefs') {
      writes.push(new URLSearchParams(body).get('rule') ?? '')
      return JSON.stringify({ ok: true })
    }
    const items = view(writes, reads++) ? [ITEM] : []
    return JSON.stringify({ items, total: items.length })
  }
}

/** One wire send of the round: the exchange's raw planes minus its host order stamp. */
export type TargetSend = (
  method: string,
  path: string,
  body?: string,
) => Promise<Omit<QueryDiffExchange, 'exchangeId' | 'stamp'>>
const formHeaders = (body?: string): Record<string, string> =>
  body === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' }

/** The handler on a REAL `127.0.0.1` listener, disposed with the test. */
export async function storeTarget(t: TestContext, view: StoreView): Promise<TargetSend> {
  const handle = targetHandler(view)
  const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', c => (body += c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://target.invalid')
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(handle(req.method ?? 'GET', url.pathname, body))
    })
  })
  return async (method, path, body) => {
    const requestHeaders = formHeaders(body)
    const res = await fetch(`${origin}${path}`, {
      method,
      headers: requestHeaders,
      ...(body === undefined ? {} : { body }),
    })
    return {
      origin,
      method,
      pathAndQuery: path,
      requestHeaders,
      ...(body === undefined ? {} : { requestBody: body }),
      status: res.status,
      responseHeaders: { 'content-type': res.headers.get('content-type') ?? '' },
      responseBody: await res.text(),
    }
  }
}

/** SYNTHETIC: the same handler called in-process (no socket), for sweeps over hundreds of 146-exchange rounds. */
export function inProcessTarget(view: StoreView): TargetSend {
  const handle = targetHandler(view)
  const origin = 'http://127.0.0.1:9'
  return async (method, path, body) => ({
    origin,
    method,
    pathAndQuery: path,
    requestHeaders: formHeaders(body),
    ...(body === undefined ? {} : { requestBody: body }),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: handle(method, new URL(path, origin).pathname, body ?? ''),
  })
}

export const EPOCH = 'o56-e2-loopback-round' as OrderEpochId
export const pol = (s: string): StoredPolarity[] => [...s].map(c => (c === 'T' ? 'true' : 'false'))
/** Flat injected polarities of an orientation string (`A` = pair `TF`, `B` = pair `FT`). */
export const oriented = (o: string): StoredPolarity[] =>
  [...o].flatMap(c => pol(c === 'A' ? 'TF' : 'FT'))

export interface RoundOpts {
  readonly triggerCarriesSlot?: boolean
  /** The trigger of a target whose every store creates an object: its binding, and the path read after `store`. */
  readonly created?: {
    readonly binding: StoredTriggerBinding
    readonly pathAfter: (store: QueryDiffExchange) => string
  }
}

/**
 * The host's stored round over `send`, every exchange stamped on one counter: the first-order ABBA window it settled
 * before (pre-window traffic), then two baselines and `schedule`'s fresh pairs (pair `k` = the `k`-th true and the
 * `k`-th false polarity, so an adjacent schedule sends pair `k` at steps `2k, 2k + 1`), each store followed by its
 * trigger read.
 */
export async function storedRound(
  send: TargetSend,
  schedule: readonly StoredPolarity[],
  opts: RoundOpts = {},
): Promise<StoredQueryDiffRound> {
  let order = 0
  let n = 0
  const stamped = async (method: string, path: string, body?: string) => {
    const startOrder = order++
    const wire = await send(method, path, body)
    const endOrder = order++
    const span = { orderEpochId: EPOCH, startOrder, endOrder }
    return { exchangeId: `x${n++}`, ...wire, stamp: { kind: 'stamped', span } } as const
  }
  const used = new Set<string>()
  const mint = () => mintBooleanOperands(used, 'numeric', p => `h:${p}`)
  type Minted = ReturnType<typeof mint>
  const rule = (r: Minted, p: StoredPolarity) =>
    `${BASE} ${r.aValue} ${p === 'true' ? r.bEqualValue : r.bUnequalValue}`
  const store = (value: string) =>
    stamped('POST', '/prefs', new URLSearchParams({ rule: value }).toString())
  const [w1, w2] = [mint(), mint()]
  for (const v of [
    BASE,
    BASE,
    rule(w1, 'true'),
    rule(w1, 'false'),
    rule(w2, 'false'),
    rule(w2, 'true'),
  ])
    await store(v)
  const pairs = schedule.filter(p => p === 'true').map(mint)
  const step = async (value: string) => {
    const s = await store(value)
    const q = opts.triggerCarriesSlot ? `?${new URLSearchParams({ v: value })}` : ''
    const path = opts.created?.pathAfter(s) ?? '/report'
    return { store: s, trigger: await stamped('GET', `${path}${q}`) }
  }
  const baselines = [await step(BASE), await step(BASE)] as const
  const next: Record<StoredPolarity, number> = { true: 0, false: 0 }
  const injected: StoredQueryDiffRound['injected'][number][] = []
  for (const polarity of schedule)
    injected.push({ polarity, ...(await step(rule(pairs[next[polarity]++]!, polarity))) })
  // The host's `mintedCanary`: the words whose position differs between a minted true / false operand.
  const canary = (r: Minted): QuotientCanary => {
    const [tt, ft] = [unicodeTokens(r.bEqualValue), unicodeTokens(r.bUnequalValue)]
    const ws = [...new Set(tt.filter((w, i) => w !== ft[i]))]
    return { kind: 'host_minted', value: ws.join(' '), entropyBits: r.entropyBits }
  }
  return {
    vulnClass: 'sqli_boolean',
    order: 'store_then_trigger',
    scheduleCustody: 'host_randomized',
    triggerBinding: opts.created?.binding ?? { kind: 'fixed' },
    baselines,
    injected,
    pairCanaries: pairs.map(canary),
  }
}

// ---- Space 2 (`O_34`) schedules, the real host draw, and corpus pin checks ----

export const K = STORED_SCHEDULE_PAIR_FLOOR
/** A fixed member of `O_34` (17 `TF` / 17 `FT` pairs, adjacent repeats) for the pinned reason codes. */
export const PINNED = oriented(`${'AABB'.repeat(8)}AB`)
/** The production host draw (`drawStoredSchedule`, CSPRNG orientations from `O_34`). */
export const hostDraw = (): StoredPolarity[] => [...drawStoredSchedule(K)]
/** Whether `s` is a member of `O_k`: adjacent opposite pairs, `>= floor(k / 4)` of each orientation, not alternating. */
export function inO(s: readonly StoredPolarity[], k = K): boolean {
  if (s.length !== 2 * k) return false
  const o: boolean[] = []
  for (let j = 0; j < k; j += 1) {
    if (s[2 * j] === s[2 * j + 1]) return false
    o.push(s[2 * j] === 'true')
  }
  const tf = o.filter(Boolean).length
  return Math.min(tf, k - tf) >= Math.floor(k / 4) && o.some((x, j) => j > 0 && x === o[j - 1])
}

interface LoopbackPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
/** A parity corpus case carrying its loopback outcomes (`e2Pins`). */
export interface PinCorpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly e2Pins: readonly LoopbackPin[]
}
const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'parity', 'corpus')
export const loadPinCase = (id: string): PinCorpus =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as PinCorpus

export const settle = (r: StoredQueryDiffRound | FirstOrderQueryDiffRound) =>
  settleQueryDifferentialRound(r)
/** The round settles exactly as `c`'s pin `id` records (verdict and reason code). */
export function expectPin(
  c: PinCorpus,
  id: string,
  r: StoredQueryDiffRound | FirstOrderQueryDiffRound,
): void {
  const p = c.e2Pins.find(x => x.id === id)
  assert.ok(p, id)
  const v = settle(r)
  assert.equal(v.confirmed, p.expected.confirmed, `${id}: ${v.reasonCode} (${v.reason})`)
  assert.equal(v.reasonCode, p.expected.reasonCode, id)
}
export function expectRejected(label: string, r: StoredQueryDiffRound): void {
  const v = settle(r)
  assert.equal(v.confirmed, false, `${label}: ${v.reasonCode} (${v.reason})`)
}
/** `draws` fresh host draws, each against a fresh in-process `view()` target: every round rejects. */
export async function expectNoDrawConfirms(
  label: string,
  view: () => StoreView,
  draws: number,
): Promise<void> {
  for (let d = 0; d < draws; d += 1)
    expectRejected(`${label} draw ${d}`, await storedRound(inProcessTarget(view()), hostDraw()))
}
