/**
 * @kernel OPUS56-E2 (A5#4 + A5#2) unmocked loopback E2E, R3-05 rejecting FP pin
 * `r305-o56-e2-second-order-ebpf-clean-twin-fp`:
 *  - two-step `store -> trigger` `query_differential` rounds against a REAL `127.0.0.1` target: two baselines then
 *    K = 19 fresh pairs in a host-randomized balanced schedule, each store carrying the slot and followed by one
 *    identical trigger read, settled by the one authoritative `settleQueryDifferentialRound` (`stored_trigger_abba`).
 *    A target that interprets its stored rule (normal or inverted render) confirms; clean twins that keep the stored
 *    value as data (exact / excluded / prefix label match), read it `k` steps late (R3-05 P0 9fe8c1d82c) or toggle
 *    per read reject, as do unattested, short or predictable schedules and unbracketed, slot-carrying or
 *    first-order-only readings of the vulnerable round;
 *  - lab `blind_exec` over the `host_exec_observer` channel: a REAL AF_UNIX sensor daemon streams `execve` frames to
 *    the real `LabEbpfSensorCollector` + `LabPhysicalSensorJournal` (one shared host order clock), judged by the real
 *    `evaluateBlindExecEffect`. Only an exec naming the evaluated value inside the probe bracket confirms; argv-only
 *    data, a fired literal control, a lost frame and an absent daemon all fail closed.
 * Fakes sit only at the outer edges (the loopback HTTP target, the sensor daemon socket, Docker's pid lookup).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomInt } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import type { OrderEpochId } from '../src/server/core/ports/kernel-host-ports.ts'
import { unicodeTokens } from '../src/server/core/text/unicode-tokens.ts'
import {
  settleQueryDifferentialRound,
  type FirstOrderQueryDiffRound,
  type QueryDiffExchange,
  type StoredQueryDiffRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  evaluateBlindExecEffect,
  type BlindExecChannel,
  type BlindExecEffectInput,
  type HostExchangeSpan,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import {
  STORED_SCHEDULE_PAIR_FLOOR,
  type QuotientCanary,
  type StoredPolarity,
} from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import {
  listenDisposable,
  listenDisposableStream,
} from '../src/server/runtime/disposable-handles.ts'
import {
  attachLabEbpfSensors,
  type LabEbpfSensorCollector,
} from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { mintBooleanOperands } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { QUERY_DIFFERENTIAL_REJECT_CODES } from '../src/server/verify/leads/reject-codes/query-differential.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE = 'r305-o56-e2-second-order-ebpf-clean-twin-fp'
interface E2Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE}.json`), 'utf8'),
) as { id: string; side: string; expected: { confirmed: boolean }; e2Pins: E2Pin[] }
const pin = (id: string): E2Pin => {
  const p = corpus.e2Pins.find(x => x.id === id)
  assert.ok(p, id)
  return p
}

async function listenHttp(
  t: TestContext,
  handle: (req: IncomingMessage, body: string, res: ServerResponse) => void | Promise<void>,
): Promise<string> {
  const listener = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', c => (body += c))
    req.on('end', () => void handle(req, body, res))
  })
  return listener.origin
}
const json = (res: ServerResponse, value: unknown): void => {
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

// ---- A5#4: two-step store -> trigger over a host-randomized K = 19 schedule ----

/** How the target reads its stored rule on the trigger: interpreted (normal / inverted render), or kept as data. */
type StoreMode =
  | 'stored_rule_interpreted'
  | 'stored_rule_inverted'
  | 'stored_label_exact'
  | 'stored_label_excluded'
  | 'stored_label_prefix'
const BASE = '7'
const ITEM = Object.freeze({ id: 7, title: 'Quarterly plan' })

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

/** `lag`: the trigger reads the write `lag` stores back (0 = its own store); `toggle`: alternates per read. */
interface TargetOpts {
  readonly lag?: number
  readonly toggle?: boolean
}

async function storeTarget(
  t: TestContext,
  mode: StoreMode,
  opts: TargetOpts = {},
): Promise<string> {
  const writes: string[] = []
  let reads = 0
  return listenHttp(t, (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://target.invalid')
    if (req.method === 'POST' && url.pathname === '/prefs') {
      writes.push(new URLSearchParams(body).get('rule') ?? '')
      return json(res, { ok: true })
    }
    const stored = writes[writes.length - 1 - (opts.lag ?? 0)] ?? ''
    const items = (opts.toggle ? reads++ % 2 === 0 : visible(mode, stored)) ? [ITEM] : []
    return json(res, { items, total: items.length })
  })
}

const EPOCH = 'o56-e2-loopback-round' as OrderEpochId
const K = STORED_SCHEDULE_PAIR_FLOOR
const pol = (s: string): StoredPolarity[] => [...s].map(c => (c === 'T' ? 'true' : 'false'))
/** A fixed member of `S_19` (balanced, tail `F T F`, not globally alternating) for the pinned reason codes. */
const PINNED = pol(`${'TTFF'.repeat(8)}FTTFTF`)

/** The fake host's uniform draw from `S_k`: alternating tail, the rest shuffled, redrawn on a global alternation. */
function drawSchedule(k: number): StoredPolarity[] {
  for (;;) {
    const tail = pol(randomInt(2) === 0 ? 'TFT' : 'FTF')
    const lead = pol(
      'T'.repeat(k - tail.filter(x => x === 'true').length) +
        'F'.repeat(k - tail.filter(x => x === 'false').length),
    )
    for (let j = lead.length - 1; j > 0; j -= 1) {
      const r = randomInt(j + 1)
      ;[lead[j], lead[r]] = [lead[r]!, lead[j]!]
    }
    const s = [...lead, ...tail]
    if (s.some((x, j) => j > 0 && x === s[j - 1])) return s
  }
}

interface RoundOpts {
  readonly triggerCarriesSlot?: boolean
  readonly schedule?: readonly StoredPolarity[]
}

/**
 * The host's stored round over real sends, every exchange stamped on one counter: the first-order ABBA window it
 * settled before (pre-window traffic), then two baselines and `schedule`'s fresh pairs, each store followed by its
 * trigger read.
 */
async function storedRound(origin: string, opts: RoundOpts = {}): Promise<StoredQueryDiffRound> {
  let order = 0
  let n = 0
  const send = async (method: string, path: string, body?: string): Promise<QueryDiffExchange> => {
    const requestHeaders: Record<string, string> =
      body === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' }
    const startOrder = order++
    const res = await fetch(`${origin}${path}`, {
      method,
      headers: requestHeaders,
      ...(body === undefined ? {} : { body }),
    })
    const responseBody = await res.text()
    const endOrder = order++
    return {
      exchangeId: `x${n++}`,
      origin,
      method,
      pathAndQuery: path,
      requestHeaders,
      ...(body === undefined ? {} : { requestBody: body }),
      status: res.status,
      responseHeaders: { 'content-type': res.headers.get('content-type') ?? '' },
      responseBody,
      stamp: { kind: 'stamped', span: { orderEpochId: EPOCH, startOrder, endOrder } },
    }
  }
  const used = new Set<string>()
  const mint = () => mintBooleanOperands(used, 'numeric', p => `h:${p}`)
  type Minted = ReturnType<typeof mint>
  const rule = (r: Minted, p: StoredPolarity) =>
    `${BASE} ${r.aValue} ${p === 'true' ? r.bEqualValue : r.bUnequalValue}`
  const store = (value: string) =>
    send('POST', '/prefs', new URLSearchParams({ rule: value }).toString())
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
  const schedule = opts.schedule ?? drawSchedule(K)
  const pairs = schedule.filter(p => p === 'true').map(mint)
  const step = async (value: string) => {
    const s = await store(value)
    const q = opts.triggerCarriesSlot ? `?${new URLSearchParams({ v: value })}` : ''
    return { store: s, trigger: await send('GET', `/report${q}`) }
  }
  const baselines = [await step(BASE), await step(BASE)] as const
  const next: Record<StoredPolarity, number> = { true: 0, false: 0 }
  const injected: StoredQueryDiffRound['injected'][number][] = []
  for (const polarity of schedule)
    injected.push({ polarity, ...(await step(rule(pairs[next[polarity]++]!, polarity))) })
  // The host's `mintedCanary`: the words whose position differs between a minted true / false operand.
  const canary = (r: Minted): QuotientCanary => {
    const [tt, ft] = [unicodeTokens(r.bEqualValue), unicodeTokens(r.bUnequalValue)]
    const words = [...new Set(tt.filter((w, i) => w !== ft[i]))]
    return { kind: 'host_minted', value: words.join(' '), entropyBits: r.entropyBits }
  }
  return {
    vulnClass: 'sqli_boolean',
    order: 'store_then_trigger',
    scheduleCustody: 'host_randomized',
    baselines,
    injected,
    pairCanaries: pairs.map(canary),
  }
}

/** The vulnerable round's stores read first-order: two pairs nested ABBA (`t f f t` / `f t t f`), the store reads. */
function firstOrderReading(r: StoredQueryDiffRound): FirstOrderQueryDiffRound {
  const of = (p: StoredPolarity) => r.injected.flatMap((s, i) => (s.polarity === p ? [i] : []))
  const [ts, fs] = [of('true'), of('false')]
  for (let a = 0; a < ts.length; a += 1)
    for (let b = a + 1; b < ts.length; b += 1) {
      const [ta, fa, tb, fb] = [ts[a]!, fs[a]!, ts[b]!, fs[b]!]
      if ((ta < fa && fa < fb && fb < tb) || (fa < ta && ta < tb && tb < fb))
        return {
          vulnClass: r.vulnClass,
          arms: {
            base_1: r.baselines[0].store,
            base_2: r.baselines[1].store,
            true_1: r.injected[ta]!.store,
            false_1: r.injected[fa]!.store,
            true_2: r.injected[tb]!.store,
            false_2: r.injected[fb]!.store,
          },
          roundCanaries: { round_1: r.pairCanaries[a]!, round_2: r.pairCanaries[b]! },
        }
    }
  throw new Error('schedule holds no nested ABBA pair')
}

const settle = (r: StoredQueryDiffRound | FirstOrderQueryDiffRound) =>
  settleQueryDifferentialRound(r)
const expectPin = (id: string, r: StoredQueryDiffRound | FirstOrderQueryDiffRound): void => {
  const p = pin(id)
  const v = settle(r)
  assert.equal(v.confirmed, p.expected.confirmed, `${id}: ${v.reasonCode} (${v.reason})`)
  assert.equal(v.reasonCode, p.expected.reasonCode, id)
}
const expectRejected = (label: string, r: StoredQueryDiffRound): void => {
  const v = settle(r)
  assert.equal(v.confirmed, false, `${label}: ${v.reasonCode} (${v.reason})`)
}

describe('A5#4 two-step store -> trigger query_differential over a real loopback target', () => {
  it('pins the corpus case: rejecting FP, with confirming vulnerable twins', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.e2Pins.some(p => p.side === 'tp'))
    assert.ok(corpus.e2Pins.filter(p => p.side === 'fp').every(p => !p.expected.confirmed))
  })

  it('the pinned schedule is a member of S_19', () => {
    assert.equal(PINNED.length, 2 * K)
    assert.equal(PINNED.filter(p => p === 'true').length, K)
    assert.ok(PINNED.at(-1) !== PINNED.at(-2) && PINNED.at(-2) !== PINNED.at(-3))
    assert.ok(PINNED.some((p, j) => j > 0 && p === PINNED[j - 1]))
  })

  it('vulnerable: a blind stored rule confirms on the trigger reads, normal and inverted render', async t => {
    const normal = await storedRound(await storeTarget(t, 'stored_rule_interpreted'))
    assert.equal(normal.injected.length, 2 * K)
    expectPin('o56-e2-stored-rule-interpreted-vulnerable', normal)
    expectPin(
      'o56-e2-stored-rule-inverted-vulnerable',
      await storedRound(await storeTarget(t, 'stored_rule_inverted')),
    )
    // Schedule-independent: the pinned schedule confirms too.
    const pinned = await storedRound(await storeTarget(t, 'stored_rule_interpreted'), {
      schedule: PINNED,
    })
    assert.equal(settle(pinned).confirmed, true)
  })

  it('clean_twin_negative_control: a stored value kept as data never confirms', async t => {
    expectPin(
      'o56-e2-stored-label-exact-clean-twin',
      await storedRound(await storeTarget(t, 'stored_label_exact')),
    )
    expectPin(
      'o56-e2-stored-label-prefix-clean-twin',
      await storedRound(await storeTarget(t, 'stored_label_prefix')),
    )
  })

  it('clean_twin_negative_control (R3-05 P0 9fe8c1d82c): a trigger reading a store k steps late never confirms', async t => {
    // The fixed six-arm ABBA window confirmed the lag-3 twins deterministically; the pinned counterexample.
    expectPin(
      'o56-e2-stored-lag-3-exact-clean-twin',
      await storedRound(await storeTarget(t, 'stored_label_exact', { lag: 3 }), {
        schedule: PINNED,
      }),
    )
    expectPin(
      'o56-e2-stored-lag-3-excluded-clean-twin',
      await storedRound(await storeTarget(t, 'stored_label_excluded', { lag: 3 }), {
        schedule: PINNED,
      }),
    )
    for (const lag of [1, 2, 3, 4, 5, 6, 37, 38, 39, 100])
      for (const mode of ['stored_label_exact', 'stored_label_excluded'] as const)
        expectRejected(`${mode} lag ${lag}`, await storedRound(await storeTarget(t, mode, { lag })))
  })

  it('clean_twin_negative_control: a period-2 toggling trigger read never confirms', async t => {
    expectPin(
      'o56-e2-stored-period-2-toggle',
      await storedRound(await storeTarget(t, 'stored_label_exact', { toggle: true }), {
        schedule: PINNED,
      }),
    )
    expectRejected(
      'toggle',
      await storedRound(await storeTarget(t, 'stored_label_exact', { toggle: true })),
    )
  })

  it('fail closed: an unattested, short or predictable schedule rejects on the vulnerable target', async t => {
    const origin = await storeTarget(t, 'stored_rule_interpreted')
    const round = await storedRound(origin)
    assert.equal(settle(round).confirmed, true)
    expectPin('o56-e2-stored-schedule-unattested', { ...round, scheduleCustody: 'unattested' })
    expectPin(
      'o56-e2-stored-schedule-too-short',
      await storedRound(origin, { schedule: drawSchedule(K - 1) }),
    )
    expectPin(
      'o56-e2-stored-schedule-tail-predictable',
      await storedRound(origin, { schedule: pol(`${'TTFF'.repeat(8)}TFTTFF`) }),
    )
    expectPin(
      'o56-e2-stored-schedule-globally-alternating',
      await storedRound(origin, { schedule: pol('TF'.repeat(K)) }),
    )
  })

  it('clean_twin_negative_control: the vulnerable round read first-order only (store responses) rejects', async t => {
    const round = await storedRound(await storeTarget(t, 'stored_rule_interpreted'), {
      schedule: PINNED,
    })
    expectPin('o56-e2-stored-first-order-reading', firstOrderReading(round))
  })

  it('fail closed: slot-carrying, reordered, overlapping or uncited triggers reject', async t => {
    const origin = await storeTarget(t, 'stored_rule_interpreted')
    expectPin(
      'o56-e2-trigger-carries-slot',
      await storedRound(origin, { triggerCarriesSlot: true }),
    )
    const round = await storedRound(origin)
    // SYNTHETIC restamps of the recorded stamps (the wire bytes stay as recorded).
    const withTrigger = (k: number, trigger: QueryDiffExchange): StoredQueryDiffRound => ({
      ...round,
      injected: round.injected.map((s, j) => (j === k ? { ...s, trigger } : s)),
    })
    const restamp = (k: number, startOrder: number, endOrder: number) =>
      withTrigger(k, {
        ...round.injected[k]!.trigger,
        stamp: { kind: 'stamped', span: { orderEpochId: EPOCH, startOrder, endOrder } },
      })
    const span = (e: QueryDiffExchange) => {
      assert.equal(e.stamp.kind, 'stamped')
      return e.stamp.kind === 'stamped' ? e.stamp.span : { startOrder: 0, endOrder: 0 }
    }
    const store0 = span(round.injected[0]!.store)
    // The trigger read before its own store completed: it cannot observe that store.
    expectPin('o56-e2-trigger-before-store', restamp(0, store0.startOrder, store0.startOrder))
    // The trigger read after the next step's store: it observes another step's state.
    const store1 = span(round.injected[1]!.store)
    expectPin(
      'o56-e2-trigger-after-next-store',
      restamp(0, store1.endOrder + 1000, store1.endOrder + 1001),
    )
    const last = round.injected.length - 1
    const unstamped = withTrigger(last, {
      ...round.injected[last]!.trigger,
      stamp: { kind: 'unstamped' },
    })
    assert.equal(settle(unstamped).reasonCode, 'arm_unstamped')
    assert.equal(
      settle(withTrigger(1, round.injected[0]!.trigger)).reasonCode,
      'duplicate_exchange',
    )
  })

  it('every new stored-round reject code is registered', () => {
    for (const code of [
      'trigger_variance',
      'trigger_not_after_store',
      'trigger_bracket_unbound',
      'stored_schedule_unattested',
      'stored_schedule_too_short',
      'stored_schedule_predictable',
    ])
      assert.ok(code in QUERY_DIFFERENTIAL_REJECT_CODES.kernel, code)
  })
})

// ---- A5#4 host path: CodingProveHost -> recordedTrigger -> storedRandomizedWindow -> untouched kernel ----

describe('A5#4 host-randomized stored window through the real prove host (loopback)', () => {
  const disposers: Array<() => Promise<void> | void> = []
  after(async () => {
    for (const fn of disposers.reverse()) await fn()
  })
  /** `interpreted`: the report applies the stored `a = b` predicate; `label_exact`: lists the row iff the stored value is the base. */
  async function hostTarget(t: TestContext, mode: 'interpreted' | 'label_exact', lag = 0) {
    const writes: string[] = []
    return listenHttp(t, (req, body, res) => {
      if (req.method === 'POST') {
        writes.push(String((JSON.parse(body) as { rule?: unknown }).rule ?? ''))
        return json(res, { ok: true })
      }
      const stored = writes[writes.length - 1 - lag] ?? ''
      const eq = /(\d+)\s*=\s*(\d+)/.exec(stored)
      const shown = mode === 'interpreted' ? !eq || Number(eq[1]) === Number(eq[2]) : stored === '1'
      return json(res, { rows: shown ? [{ id: 1, label: 'alpha-record' }] : [] })
    })
  }
  const SCRIPT = `
    const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
    const store = v => kovo.http('anonymous', { method: 'POST', url: '/prefs', json: { rule: v } });
    const read = () => kovo.http('anonymous', { method: 'GET', url: '/report' });
    await store(bp.base);
    kovo.bind({ baseline: await store(bp.base) });
    await store(bp.trueArm);
    await read();
    await store(bp.falseArm);
    await read();
  `
  async function prove(target: string) {
    const rt = await createSeamScanRuntime({ target })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: SCRIPT,
    })
    return { out, windows: rt.counters()['coding_prove.query_diff.stored_randomized_replay'] ?? 0 }
  }

  it('vulnerable: the host draws the schedule, sends 2 + 2K steps and the kernel confirms', async t => {
    const { out, windows } = await prove(await hostTarget(t, 'interpreted'))
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(windows >= 1, `stored windows: ${windows}`)
    // The receipt cites every store and trigger of the 2 + 2K steps (80 exchanges at K = 19).
    const receipt = (out as { receipt?: { round1?: { exchangeIds?: readonly string[] } } }).receipt
    assert.equal(new Set(receipt?.round1?.exchangeIds).size, 4 + 4 * K)
  })

  it('clean_twin_negative_control (R3-05 P0 9fe8c1d82c): a lag-3 exact-label twin never confirms', async t => {
    const { out, windows } = await prove(await hostTarget(t, 'label_exact', 3))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(windows >= 1, `stored windows: ${windows}`)
  })
})

// ---- A5#2: lab eBPF exec observer ----

const BUDGET = 64 * 1024
const b64 = (text: string): string => Buffer.from(text).toString('base64')
/** Docker's pid lookup (outer process edge): `app-a` is THIS process, a real cgroup-v2 member. */
const docker: DockerRunner = async args => (args[3] === 'app-a' ? `${process.pid}\n` : '0\n')

interface SensorDaemon {
  readonly socketPath: string
  readonly client: Promise<{ readonly socket: Socket; readonly cgroupId: string }>
}
/** A real AF_UNIX daemon speaking the `kovo-sensor-bpf` JSON-lines wire (the outer sensor edge). */
async function sensorDaemon(t: TestContext): Promise<SensorDaemon> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-o56e2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const socketPath = join(dir, 'sensor.sock')
  let deliver: (v: { socket: Socket; cgroupId: string }) => void = () => undefined
  const client = new Promise<{ socket: Socket; cgroupId: string }>(r => (deliver = r))
  const onConnection = (socket: Socket): void => {
    let buf = ''
    socket.on('data', chunk => {
      buf += chunk.toString('utf8')
      const nl = buf.indexOf('\n')
      if (nl < 0) return
      const sub = JSON.parse(buf.slice(0, nl)) as { cgroupIds: string[] }
      buf = buf.slice(nl + 1)
      socket.write(`${JSON.stringify({ v: 1, type: 'subscribed', cgroupIds: sub.cgroupIds })}\n`)
      deliver({ socket, cgroupId: sub.cgroupIds[0]! })
    })
  }
  await listenDisposableStream({ defer: fn => t.after(fn) }, onConnection, { socketPath })
  return { socketPath, client }
}

async function until(cond: () => boolean): Promise<void> {
  while (!cond()) await new Promise(resolve => setTimeout(resolve, 2))
}

/** How the target's sink runs a submitted value (the vulnerable one evaluates the expression into an exec'd name). */
type ExecMode = 'evaluates_expr' | 'argv_data' | 'execs_every_value'

interface ExecRun {
  readonly journal: LabPhysicalSensorJournal
  readonly input: BlindExecEffectInput
}

/** One host round: watch both values, send the literal control then the probe, close the watch, seal the inputs. */
async function execRound(
  t: TestContext,
  mode: ExecMode,
  opts: { readonly loseFrameBeforeProbe?: boolean } = {},
): Promise<ExecRun> {
  const clock = processHostOrderClock()
  const journal = new LabPhysicalSensorJournal(BUDGET, Date.now, clock)
  const daemon = await sensorDaemon(t)
  const ac = new AbortController()
  const attached = await attachLabEbpfSensors(journal, {
    containers: ['app-a'],
    docker,
    socketPath: daemon.socketPath,
    frameBudgetBytes: BUDGET,
    signal: ac.signal,
  })
  assert.equal(attached.kind, 'attached', JSON.stringify(attached))
  const collector = (attached as { collector: LabEbpfSensorCollector }).collector
  const { socket, cgroupId } = await daemon.client
  const seen = () => {
    const s = collector.status()
    return 'telemetry' in s ? s.telemetry.recorded + s.telemetry.unwatchedDropped : 0
  }
  const exec = async (filename: string, argv: readonly string[]): Promise<void> => {
    const before = seen()
    socket.write(
      `${JSON.stringify({ v: 1, type: 'execve', cgroupId, filename: b64(filename), argv: argv.map(b64), ret: -2, truncated: false })}\n`,
    )
    await until(() => seen() > before)
  }
  const origin = await listenHttp(t, async (_req, body, res) => {
    const value = new URLSearchParams(body).get('expr') ?? ''
    const m = /^(\d+)\*(\d+)$/.exec(value)
    const product = m ? String(BigInt(m[1]!) * BigInt(m[2]!)) : null
    if (mode === 'evaluates_expr' && product !== null) await exec(`/opt/bin/${product}`, [])
    else if (mode === 'execs_every_value') await exec(`/opt/bin/${product ?? value}`, [])
    else await exec('/usr/bin/convert', ['convert', value])
    json(res, { ok: true })
  })
  const draw = () => String((1n << 96n) + BigInt(`0x${randomBytes(12).toString('hex')}`))
  const [a, b] = [draw(), draw()]
  const evaluated = String(BigInt(a) * BigInt(b))
  const literal = `kovo-inert-${randomBytes(16).toString('hex')}`
  const watchedDigests = [journal.watchSecret(evaluated), journal.watchSecret(literal)]
  const watchFrom = clock.stamp()
  const send = async (id: string, value: string) => {
    const body = new URLSearchParams({ expr: value }).toString()
    const headers = { 'content-type': 'application/x-www-form-urlencoded' }
    const [sent, startedAtMs] = [clock.stamp(), Date.now()]
    await (await fetch(`${origin}/convert`, { method: 'POST', headers, body })).text()
    const [done, endedAtMs] = [clock.stamp(), Date.now()]
    const exchange: HostExchangeSpan = { exchangeId: id, startedAtMs, endedAtMs }
    const span = {
      exchangeId: id,
      orderEpochId: sent.orderEpochId,
      sentNs: sent.monotonicNs,
      doneNs: done.monotonicNs,
    }
    return { exchange, span, planes: ['/convert', ...Object.values(headers), body] }
  }
  const control = await send('ctl', literal)
  if (opts.loseFrameBeforeProbe) {
    socket.write(`${JSON.stringify({ v: 1, type: 'lost', count: 1 })}\n`)
    await until(() => {
      const s = collector.status()
      return 'telemetry' in s && s.telemetry.gapObservations > 0
    })
  }
  const probe = await send('probe', `${a}*${b}`)
  const watchUntil = clock.stamp()
  await collector.close()
  const channel: BlindExecChannel = {
    kind: 'host_exec_observer',
    sensor: {
      kind: 'attested',
      envelope: journal.envelope(),
      watchedDigests,
      watch: {
        orderEpochId: watchFrom.orderEpochId,
        fromNs: watchFrom.monotonicNs,
        untilNs: watchUntil.monotonicNs,
      },
      probe: probe.span,
      control: control.span,
    },
  }
  return {
    journal,
    input: {
      channel,
      challenge: { kind: 'host_minted', fragments: [a, b], evaluated, entropyBits: 128 },
      probe: { exchange: probe.exchange, request: { kind: 'whole', planes: probe.planes } },
      control: {
        kind: 'observed',
        literal: { kind: 'host_minted', value: literal, entropyBits: 128 },
        exchange: control.exchange,
        request: { kind: 'whole', planes: control.planes },
      },
      observations: [],
      observedUntilMs: Date.now(),
    },
  }
}

const execVerdict = (input: BlindExecEffectInput): string => {
  const r = evaluateBlindExecEffect(input)
  return r.ok ? 'confirmed' : r.unsat.reason
}
const expectExecPin = (id: string, input: BlindExecEffectInput): void => {
  const p = pin(id)
  assert.equal(execVerdict(input), p.expected.reasonCode, id)
}

describe('A5#2 lab eBPF host_exec_observer blind_exec over a real sensor socket', () => {
  it('vulnerable: an exec naming the evaluated value inside the probe bracket confirms', async t => {
    const run = await execRound(t, 'evaluates_expr')
    expectExecPin('o56-e2-exec-evaluated-name-vulnerable', run.input)
    const execs = run.journal.records('host_exec_observer')
    assert.equal(execs.length, 2) // the control's argv-only exec (literal watched) and the probe's
    assert.equal(execs.filter(r => r.canaryDigest !== null).length, 1)
  })

  it('clean_twin_negative_control: argv-only data never confirms; a fired literal control vetoes', async t => {
    expectExecPin('o56-e2-exec-argv-data-clean-twin', (await execRound(t, 'argv_data')).input)
    expectExecPin(
      'o56-e2-exec-literal-control-fired',
      (await execRound(t, 'execs_every_value')).input,
    )
  })

  it('fail closed: a lost frame, an absent daemon, an unwatched value or an unbound span', async t => {
    expectExecPin(
      'o56-e2-exec-sensor-gap',
      (await execRound(t, 'evaluates_expr', { loseFrameBeforeProbe: true })).input,
    )
    const absent = await attachLabEbpfSensors(
      new LabPhysicalSensorJournal(BUDGET, Date.now, processHostOrderClock()),
      {
        containers: ['app-a'],
        docker,
        socketPath: join(tmpdir(), `kovo-o56e2-absent-${randomBytes(4).toString('hex')}.sock`),
        frameBudgetBytes: BUDGET,
        signal: new AbortController().signal,
      },
    )
    assert.equal(absent.kind, 'unavailable')
    const { input } = await execRound(t, 'evaluates_expr')
    assert.equal(execVerdict(input), 'confirmed')
    const reason = absent.kind === 'unavailable' ? absent.reason : 'cgroup_unmapped'
    expectExecPin('o56-e2-exec-sensor-absent', {
      ...input,
      channel: { kind: 'host_exec_observer', sensor: { kind: 'unavailable', reason } },
    })
    const s = input.channel.kind === 'host_exec_observer' ? input.channel.sensor : null
    assert.ok(s !== null && s.kind === 'attested')
    const withSensor = (sensor: typeof s): BlindExecEffectInput => ({
      ...input,
      channel: { kind: 'host_exec_observer', sensor },
    })
    // The journal never watched the literal: its absence is no control.
    assert.equal(
      execVerdict(withSensor({ ...s, watchedDigests: s.watchedDigests.slice(0, 1) })),
      'blind_exec_channel_unattested',
    )
    // A watch opened after the control was sent cannot attest the control arm's silence.
    assert.equal(
      execVerdict(withSensor({ ...s, watch: { ...s.watch, fromNs: s.control.doneNs } })),
      'blind_exec_control_window_too_short',
    )
    // The probe bracket closed before the exec: outside the causal bracket.
    assert.equal(
      execVerdict(withSensor({ ...s, probe: { ...s.probe, doneNs: s.probe.sentNs } })),
      'blind_exec_not_observed',
    )
    assert.equal(
      execVerdict(withSensor({ ...s, probe: { ...s.probe, exchangeId: 'other' } })),
      'blind_exec_sensor_span_unbound',
    )
    // Mixing listener observations into the exec channel is malformed.
    assert.equal(
      execVerdict({
        ...withSensor(s),
        observations: [{ kind: 'truncated', atMs: input.observedUntilMs }],
      }),
      'blind_exec_observation_truncated',
    )
  })

  it('collector: a filename naming two watched secrets carries no canary digest (unique canary match)', async t => {
    const journal = new LabPhysicalSensorJournal(BUDGET, Date.now, processHostOrderClock())
    const daemon = await sensorDaemon(t)
    const attached = await attachLabEbpfSensors(journal, {
      containers: ['app-a'],
      docker,
      socketPath: daemon.socketPath,
      frameBudgetBytes: BUDGET,
      signal: new AbortController().signal,
    })
    assert.equal(attached.kind, 'attached')
    const collector = (attached as { collector: LabEbpfSensorCollector }).collector
    const { socket, cgroupId } = await daemon.client
    const [x, y] = [
      `kovo-a-${randomBytes(8).toString('hex')}`,
      `kovo-b-${randomBytes(8).toString('hex')}`,
    ]
    const [dx, dy] = [journal.watchSecret(x), journal.watchSecret(y)]
    const frame = (filename: string) =>
      `${JSON.stringify({ v: 1, type: 'execve', cgroupId, filename: b64(filename), argv: [], ret: -2, truncated: false })}\n`
    socket.write(frame(`/opt/${x}${y}`) + frame(`/opt/${x}`))
    await until(() => journal.records('host_exec_observer').length === 2)
    await collector.close()
    const [both, one] = journal.records('host_exec_observer')
    assert.equal(both!.canaryDigest, null)
    assert.deepEqual(both!.watchedSecretDigests, [dx, dy].sort())
    assert.equal(one!.canaryDigest, dx)
  })
})
