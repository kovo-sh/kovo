/**
 * @kernel OPUS56-E2 (A5#4 + A5#2) unmocked loopback E2E, R3-05 rejecting FP pins
 * `r305-o56-e2-second-order-ebpf-clean-twin-fp` and `r305-stored-pair-order-novelty-8284a04b73-fp`:
 *  - two-step `store -> trigger` `query_differential` rounds against a REAL `127.0.0.1` target
 *    (`tests/helpers/stored-round-loopback.ts`): two baselines then K = 34 ADJACENT fresh pairs whose orientations the
 *    real host draw (`drawStoredSchedule`) picks from `O_34` (Space 2), each store carrying the slot and followed by
 *    one identical trigger read, settled by the one authoritative `settleQueryDifferentialRound`
 *    (`stored_trigger_abba`). A target that interprets its stored rule (normal or inverted render) confirms; clean
 *    twins that keep the stored value as data (exact / excluded / prefix label match), read it `k` steps late (R3-05
 *    P0 9fe8c1d82c) or toggle per read reject on the pinned schedule and across host draws (large sweeps call the same
 *    target handler in-process: SYNTHETIC wire), as do unattested, short, non-adjacent, unbalanced or alternating
 *    schedules and unbracketed, slot-carrying or first-order-only readings of the vulnerable round; the novelty /
 *    dedup / within-pair-order twins of R3-05 P0 8284a04b73 run in `tests/stored-pair-order-novelty-twins.test.ts`
 *    (and once here through the real prove host);
 *  - lab `blind_exec` over the `host_exec_observer` channel: a REAL AF_UNIX sensor daemon streams `execve` frames to
 *    the real `LabEbpfSensorCollector` + `LabPhysicalSensorJournal` (one shared host order clock), judged by the real
 *    `evaluateBlindExecEffect`. Only an exec naming the evaluated value inside the probe bracket confirms; argv-only
 *    data, a fired literal control, a lost frame and an absent daemon all fail closed.
 * Fakes sit only at the outer edges (the loopback HTTP target, the sensor daemon socket, Docker's pid lookup).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'

import type {
  FirstOrderQueryDiffRound,
  QueryDiffExchange,
  StoredQueryDiffRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  evaluateBlindExecEffect,
  type BlindExecChannel,
  type BlindExecEffectInput,
  type HostExchangeSpan,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import type { StoredPolarity } from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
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
import { QUERY_DIFFERENTIAL_REJECT_CODES } from '../src/server/verify/leads/reject-codes/query-differential.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  EPOCH,
  expectNoDrawConfirms,
  expectPin,
  expectRejected,
  hostDraw,
  inO,
  inProcessTarget,
  K,
  labelTwin,
  loadPinCase,
  oriented,
  PINNED,
  pol,
  settle,
  storedRound,
  storeTarget,
  toggleTwin,
} from './helpers/stored-round-loopback.ts'

const corpus = loadPinCase('r305-o56-e2-second-order-ebpf-clean-twin-fp')
const novelty = loadPinCase('r305-stored-pair-order-novelty-8284a04b73-fp')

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

// ---- A5#4: two-step store -> trigger over a host-randomized K = 34 adjacent-pair schedule (Space 2) ----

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

describe('A5#4 two-step store -> trigger query_differential over a real loopback target', () => {
  it('pins the corpus cases: rejecting FP, with confirming vulnerable twins', () => {
    for (const [c, id] of [
      [corpus, 'r305-o56-e2-second-order-ebpf-clean-twin-fp'],
      [novelty, 'r305-stored-pair-order-novelty-8284a04b73-fp'],
    ] as const) {
      assert.equal(c.id, id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(
        c.e2Pins.some(p => p.side === 'tp'),
        id,
      )
      assert.ok(
        c.e2Pins.filter(p => p.side === 'fp').every(p => !p.expected.confirmed),
        id,
      )
    }
  })

  it('the pinned schedule and 400 real host draws are members of O_34 (adjacent, balanced, not alternating)', () => {
    assert.equal(K, 34)
    assert.ok(inO(PINNED))
    const seen = new Set<string>()
    for (let d = 0; d < 400; d += 1) {
      const s = hostDraw()
      assert.equal(s.length, 2 * K)
      assert.ok(inO(s), s.join(','))
      seen.add(s.join(''))
    }
    assert.ok(seen.size > 390, `host draws repeat: ${seen.size} distinct of 400`)
  })

  it('vulnerable: a blind stored rule confirms on the trigger reads, normal and inverted render', async t => {
    const normal = await storedRound(
      await storeTarget(t, labelTwin('stored_rule_interpreted')),
      hostDraw(),
    )
    assert.equal(normal.injected.length, 2 * K)
    expectPin(corpus, 'o56-e2-stored-rule-interpreted-vulnerable', normal)
    expectPin(
      corpus,
      'o56-e2-stored-rule-inverted-vulnerable',
      await storedRound(await storeTarget(t, labelTwin('stored_rule_inverted')), hostDraw()),
    )
    // Schedule-independent: the pinned schedule confirms too, and so do in-process host draws.
    const pinned = await storedRound(
      await storeTarget(t, labelTwin('stored_rule_interpreted')),
      PINNED,
    )
    expectPin(novelty, '8284-stored-rule-interpreted-vulnerable', pinned)
    for (let d = 0; d < 8; d += 1)
      for (const mode of ['stored_rule_interpreted', 'stored_rule_inverted'] as const) {
        const v = settle(await storedRound(inProcessTarget(labelTwin(mode)), hostDraw()))
        assert.equal(v.confirmed, true, `${mode} draw ${d}: ${v.reasonCode}`)
      }
  })

  it('clean_twin_negative_control: a stored value kept as data never confirms', async t => {
    expectPin(
      corpus,
      'o56-e2-stored-label-exact-clean-twin',
      await storedRound(await storeTarget(t, labelTwin('stored_label_exact')), hostDraw()),
    )
    expectPin(
      corpus,
      'o56-e2-stored-label-prefix-clean-twin',
      await storedRound(await storeTarget(t, labelTwin('stored_label_prefix')), hostDraw()),
    )
  })

  it('clean_twin_negative_control (R3-05 P0 9fe8c1d82c): a trigger reading a store k steps late never confirms', async t => {
    // The fixed six-arm ABBA window confirmed the lag-3 twins deterministically; the pinned counterexample.
    expectPin(
      corpus,
      'o56-e2-stored-lag-3-exact-clean-twin',
      await storedRound(await storeTarget(t, labelTwin('stored_label_exact', 3)), PINNED),
    )
    expectPin(
      corpus,
      'o56-e2-stored-lag-3-excluded-clean-twin',
      await storedRound(await storeTarget(t, labelTwin('stored_label_excluded', 3)), PINNED),
    )
    const lags = [...Array.from({ length: 70 }, (_, j) => j + 1), 100]
    for (const lag of lags)
      for (const mode of ['stored_label_exact', 'stored_label_excluded'] as const)
        expectRejected(
          `${mode} lag ${lag}`,
          await storedRound(inProcessTarget(labelTwin(mode, lag)), hostDraw()),
        )
  })

  it('clean_twin_negative_control: period-2 / period-4 toggles, aligned or misaligned, never confirm', async t => {
    expectPin(
      corpus,
      'o56-e2-stored-period-2-toggle',
      await storedRound(await storeTarget(t, toggleTwin(2)), PINNED),
    )
    expectPin(
      novelty,
      '8284-period-4-misaligned-clean-twin',
      await storedRound(await storeTarget(t, toggleTwin(4, 1)), PINNED),
    )
    for (const period of [2, 4] as const)
      for (const offset of [0, 1, 2, 3]) {
        const label = `period ${period} offset ${offset}`
        expectRejected(
          label,
          await storedRound(inProcessTarget(toggleTwin(period, offset)), PINNED),
        )
        await expectNoDrawConfirms(label, () => toggleTwin(period, offset), 5)
      }
  })

  it('fail closed: an unattested, short, non-adjacent or alternating schedule rejects on the vulnerable target', async t => {
    const send = await storeTarget(t, labelTwin('stored_rule_interpreted'))
    const round = await storedRound(send, hostDraw())
    assert.equal(settle(round).confirmed, true)
    expectPin(corpus, 'o56-e2-stored-schedule-unattested', {
      ...round,
      scheduleCustody: 'unattested',
    })
    expectPin(
      corpus,
      'o56-e2-stored-schedule-too-short',
      await storedRound(send, oriented(`${'AABB'.repeat(8)}A`)),
    )
    // The pre-Space-2 monotone pairing: balanced, but the k-th true / k-th false are not adjacent.
    expectPin(
      corpus,
      'o56-e2-stored-schedule-non-adjacent',
      await storedRound(send, pol(`${'TTFF'.repeat(16)}TFFT`)),
    )
    expectPin(
      corpus,
      'o56-e2-stored-schedule-globally-alternating',
      await storedRound(send, oriented('AB'.repeat(K / 2))),
    )
    const vulnerable = () => inProcessTarget(labelTwin('stored_rule_interpreted'))
    for (const [id, schedule] of [
      ['8284-schedule-all-tf', oriented('A'.repeat(K))],
      ['8284-schedule-all-ft', oriented('B'.repeat(K))],
      ['8284-schedule-unbalanced-7-ft', oriented(`${'A'.repeat(27)}${'B'.repeat(7)}`)],
      ['8284-schedule-ft-tf-alternating', oriented('BA'.repeat(K / 2))],
      ['8284-schedule-k33-too-short', oriented(`${'AABB'.repeat(8)}A`)],
    ] as const)
      expectPin(novelty, id, await storedRound(vulnerable(), schedule))
    // At the balance floor exactly (8 FT pairs) the vulnerable target still confirms.
    const floor = oriented(`${'A'.repeat(25)}${'B'.repeat(8)}A`)
    assert.ok(inO(floor))
    assert.equal(settle(await storedRound(vulnerable(), floor)).confirmed, true)
  })

  it('clean_twin_negative_control: the vulnerable round read first-order only (store responses) rejects', async t => {
    const round = await storedRound(
      await storeTarget(t, labelTwin('stored_rule_interpreted')),
      PINNED,
    )
    expectPin(corpus, 'o56-e2-stored-first-order-reading', firstOrderReading(round))
  })

  it('fail closed: slot-carrying, reordered, overlapping or uncited triggers reject', async t => {
    const send = await storeTarget(t, labelTwin('stored_rule_interpreted'))
    expectPin(
      corpus,
      'o56-e2-trigger-carries-slot',
      await storedRound(send, hostDraw(), { triggerCarriesSlot: true }),
    )
    const round = await storedRound(send, hostDraw())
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
    expectPin(
      corpus,
      'o56-e2-trigger-before-store',
      restamp(0, store0.startOrder, store0.startOrder),
    )
    // The trigger read after the next step's store: it observes another step's state.
    const store1 = span(round.injected[1]!.store)
    expectPin(
      corpus,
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
  /**
   * `interpreted`: the report applies the stored `a = b` predicate; `label_exact`: lists the row iff the stored value
   * is the base; `first_seen`: lists the row iff the stored value carries a word no earlier write carried.
   */
  async function hostTarget(
    t: TestContext,
    mode: 'interpreted' | 'label_exact' | 'first_seen',
    lag = 0,
  ) {
    const writes: string[] = []
    return listenHttp(t, (req, body, res) => {
      if (req.method === 'POST') {
        writes.push(String((JSON.parse(body) as { rule?: unknown }).rule ?? ''))
        return json(res, { ok: true })
      }
      const stored = writes[writes.length - 1 - lag] ?? ''
      const eq = /(\d+)\s*=\s*(\d+)/.exec(stored)
      const words = (v: string) => v.split(/[^0-9a-z]+/i).filter(Boolean)
      const seen = new Set(writes.slice(0, -1).flatMap(words))
      const shown =
        mode === 'interpreted'
          ? !eq || Number(eq[1]) === Number(eq[2])
          : mode === 'label_exact'
            ? stored === '1'
            : words(stored).some(w => !seen.has(w))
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
    // The receipt cites every store and trigger of the 2 + 2K steps (140 exchanges at K = 34).
    const receipt = (out as { receipt?: { round1?: { exchangeIds?: readonly string[] } } }).receipt
    assert.equal(new Set(receipt?.round1?.exchangeIds).size, 4 + 4 * K)
  })

  it('clean_twin_negative_control (R3-05 P0 9fe8c1d82c): a lag-3 exact-label twin never confirms', async t => {
    const { out, windows } = await prove(await hostTarget(t, 'label_exact', 3))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(windows >= 1, `stored windows: ${windows}`)
  })

  it('clean_twin_negative_control (R3-05 P0 8284a04b73): a first-seen novelty twin never confirms', async t => {
    const { out, windows } = await prove(await hostTarget(t, 'first_seen'))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(windows >= 1, `stored windows: ${windows}`)
  })
})

// ---- A5#2: lab eBPF exec observer ----

const BUDGET = 64 * 1024
const b64 = (text: string): string => Buffer.from(text).toString('base64')
/** Docker's pid lookup (outer process edge): `app-a` is THIS process, a real cgroup-v2 member. */
const docker: DockerRunner = async args => (args.at(-1) === 'app-a' ? `${process.pid}\n` : '0\n')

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
      envelope: journal.envelopeFor('host_exec_observer'),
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
  const p = corpus.e2Pins.find(x => x.id === id)
  assert.ok(p, id)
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
