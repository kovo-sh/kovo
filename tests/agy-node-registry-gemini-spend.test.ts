/**
 * GEMINI-SPEND (Will: GEMINI-SPEND a) — agy placement by projected spare quota (scripts/lib/quota-spend.mts, the pure
 * module shared with Pino's room placement) wired into agy-node-registry placeAgyJob through agy-gemini-spend.
 *
 * Vectors ported from Pino's pino-gemini-spend.test.mjs (live numbers of 2026-12-19 20:00Z): worker-1 10.4% weekly
 * left at ~0.07%/h resetting in 1.9 h → its spare wins; worker-0 52% left at ~0.75%/h resetting in 77 h → running
 * dry; worker-2 81% left with too few readings → unknown pace. Pino's recommendRow vector maps to placeAgyJob (the
 * dispatcher host `local` is skipped like Pino's @coordinator machine); the Pino-only markdown view / live-view path
 * vectors have no guardian surface. Also pinned: graceful fallback when pino-quota-history.json is absent or
 * malformed, and nodeAccounts account values never reaching the placement, its reason, or any console output.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  AGY_REMOTE,
  LOCAL_NODE,
  openAgyNodeStore,
  placeAgyJob,
  type AgyNodeRecord,
  type AgyNodeStore,
  type AgyPlacement,
} from '../scripts/lib/agy-node-registry.mts'
import {
  accountSpend,
  compareSpend,
  currentResetWindow,
  measurePace,
  rankBySpend,
  spendFromLeft,
  spendSpanText,
  spendSummary,
  type SpendReading,
} from '../scripts/lib/quota-spend.mts'

const H = 3_600_000
const NOW = Date.parse('2026-12-19T20:00:00Z')
const iso = (ms: number) => new Date(ms).toISOString()

type SeriesOpts = {
  left: number
  pace: number
  resetAt: number
  lastAt?: number
  fromH?: number
  everyMin?: number
  window?: string
  group?: string
  now?: number
}

/**
 * A weekly series: one reading every `everyMin` from `fromH` hours before `lastAt` to `lastAt`, ending at `left`, used
 * at `pace` %/h; resetAt jittered by up to ±40 s per reading (the live file's countdown drift).
 */
function series(o: SeriesOpts): SpendReading[] {
  const {
    left,
    pace,
    resetAt,
    fromH = 6,
    everyMin = 15,
    window = 'weekly',
    group = 'Gemini Models',
  } = o
  const lastAt = o.lastAt ?? (o.now ?? NOW) - 6 * 60_000
  const out: SpendReading[] = []
  const n = Math.floor((fromH * 60) / everyMin)
  for (let i = n; i >= 0; i--) {
    const at = lastAt - i * everyMin * 60_000
    const jitter = (((i * 37) % 81) - 40) * 1000
    const remainingPct = Math.round((left + pace * ((lastAt - at) / H)) * 100) / 100
    out.push({ at: iso(at), group, window, remainingPct, resetAt: iso(resetAt + jitter) })
  }
  return out
}

// ── the 2026-12-19 accounts (labels only), relative to `now` ──
function accounts(now: number) {
  const w1Reset = now + (Date.parse('2026-12-19T21:56:58Z') - NOW)
  const worker1 = [
    ...series({ left: 10.43, pace: 0.07, resetAt: w1Reset, fromH: 6.3, now }),
    // 5-hour: four readings over 50 min → pace unknown; resets in 2 h with 98% left.
    ...[0, 1, 2, 3].map(i => ({
      at: iso(now - 6 * 60_000 - (3 - i) * 17 * 60_000),
      group: 'Gemini Models',
      window: 'five_hour',
      remainingPct: 98.19 + (3 - i) * 0.1,
      resetAt: iso(now + (Date.parse('2026-12-19T21:58:58Z') - NOW) + i * 3000),
    })),
  ]
  const worker0 = series({
    left: 52,
    pace: 0.75,
    resetAt: now + (Date.parse('2026-12-23T00:40:22Z') - NOW),
    fromH: 10,
    now,
  })
  const worker2 = series({
    left: 81.04,
    pace: 0.2,
    resetAt: now + (Date.parse('2026-12-24T21:59:23Z') - NOW),
    fromH: 50 / 60,
    everyMin: 17,
    now,
  })
  return { worker0, worker1, worker2 }
}
const { worker0, worker1, worker2 } = accounts(NOW)

test("today: worker-1's expiring 10% wins, worker-0 is marked running dry, worker-2 has no pace yet", () => {
  const w1 = accountSpend(worker1, NOW)
  assert.equal(w1.status, 'spare')
  assert.equal(w1.window, 'weekly', 'the weekly window binds (smaller spare than the 5-hour)')
  assert.ok(Math.abs(w1.pacePctPerHour! - 0.07) < 0.005, String(w1.pacePctPerHour))
  assert.ok(w1.sparePct! > 10.2 && w1.sparePct! < 10.4, String(w1.sparePct))
  assert.equal(w1.bufferPct, 5)
  assert.ok(w1.score! > 2.5 && w1.score! < 3, `spare per hour left ${w1.score}`)
  assert.equal(w1.reason, '10% spare expires in 2 h')

  const w0 = accountSpend(worker0, NOW)
  assert.equal(w0.status, 'dry')
  assert.ok(Math.abs(w0.pacePctPerHour! - 0.75) < 0.01)
  assert.ok(w0.sparePct! < 0, `projected to run out before its refill (${w0.sparePct})`)
  assert.ok(w0.runsOutHoursEarly! > 6 && w0.runsOutHoursEarly! < 9, String(w0.runsOutHoursEarly))
  assert.match(w0.reason, /^on track to run out ~[78] h before it refills \(0\.[78]%\/h\)$/)

  const w2 = accountSpend(worker2, NOW)
  assert.equal(w2.status, 'unknown', '4 readings over 51 min: no pace (needs ≥ 3 over ≥ 2 h)')
  assert.equal(w2.pacePctPerHour, null)
  assert.equal(w2.reason, '81% left — pace not known yet')
  assert.ok(Math.abs(w2.score! - (81.04 - 5) / w2.hoursToReset!) < 1e-9)

  // The order: worker-1 (spare expiring soonest) → worker-2 (unknown pace, same scale) → worker-0 (dry, last).
  const rows = [
    { id: 'kovo-worker-0', spend: w0 },
    { id: 'kovo-worker-2', spend: w2 },
    { id: 'kovo-worker-1', spend: w1 },
  ]
  assert.deepEqual(
    rankBySpend(rows).map(r => r.id),
    ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-0'],
  )
})

test('jittered resetAt is one reset window (±1 h); another reset window is never part of the pace', () => {
  const reset = NOW + 30 * H
  const rows = series({ left: 40, pace: 1, resetAt: reset, fromH: 5 })
  const parsed = rows.map(r => ({
    at: Date.parse(String(r.at)),
    resetAt: Date.parse(String(r.resetAt)),
  }))
  assert.ok(new Set(rows.map(r => r.resetAt)).size > 5, 'the fixture really jitters')
  assert.equal(
    currentResetWindow(parsed).length,
    rows.length,
    'every jittered reading is the same window',
  )
  // The previous week's window (resetAt 7 d earlier) and a reading 2 h off are left out.
  const old = series({
    left: 3,
    pace: 4,
    resetAt: reset - 168 * H,
    lastAt: NOW - 5.5 * H,
    fromH: 3,
  })
  const off = {
    at: iso(NOW - 2 * H),
    group: 'Gemini Models',
    window: 'weekly',
    remainingPct: 90,
    resetAt: iso(reset - 2 * H),
  }
  const s = accountSpend([...old, off, ...rows], NOW)
  assert.ok(
    Math.abs(s.pacePctPerHour! - 1) < 0.01,
    `pace from this window only (${s.pacePctPerHour})`,
  )
  assert.equal(s.leftPct, 40)
  assert.equal(s.windows[0]!.paceReadings, rows.length)
})

test('pace: last 6 h, else 24 h; ≥ 3 readings over ≥ 2 h; a rising slope is pace 0', () => {
  const p6 = measurePace([0, 1, 2, 3].map(i => ({ at: NOW - (3 - i) * H, pct: 50 - i })))
  assert.equal(p6.readings, 4)
  assert.ok(Math.abs(p6.pace! - 1) < 1e-9)
  // Only 2 readings in the last 6 h, 5 over 20 h → the 24 h look-back.
  const sparse = [20, 15, 10, 4, 0].map(h => ({ at: NOW - h * H, pct: 60 - (20 - h) * 0.5 }))
  const p24 = measurePace(sparse)
  assert.equal(p24.readings, 5)
  assert.ok(p24.spanHours === 20 && Math.abs(p24.pace! - 0.5) < 1e-9)
  const two = [
    { at: NOW - H, pct: 50 },
    { at: NOW, pct: 49 },
  ]
  assert.equal(measurePace(two).pace, null, '2 readings: unknown')
  const short = [0, 1, 2].map(i => ({ at: NOW - (2 - i) * 20 * 60_000, pct: 50 - i }))
  assert.equal(measurePace(short).pace, null, '40 min: unknown')
  const rising = [0, 1, 2].map(i => ({ at: NOW - (2 - i) * H, pct: 50 + i }))
  assert.equal(measurePace(rising).pace, 0, 'rising (noise): 0')
})

test('unknown pace: within 3 h of reset with ≥ 5% left counts as full; else % left', () => {
  const two = (left: number, resetInH: number) =>
    [0, 1].map(i => ({
      at: iso(NOW - (1 - i) * 10 * 60_000),
      group: 'Gemini Models',
      window: 'weekly',
      remainingPct: left,
      resetAt: iso(NOW + resetInH * H),
    }))
  const near = accountSpend(two(9, 2.5), NOW)
  assert.equal(near.status, 'unknown')
  assert.equal(near.sparePct, 100)
  assert.equal(near.reason, 'refills in 3 h with 9% left — counts as full')
  assert.ok(Math.abs(near.score! - 95 / 2.5) < 1e-9)
  const nearLow = accountSpend(two(4, 2.5), NOW)
  assert.equal(nearLow.sparePct, 4, 'under 5% left: not full')
  const far = accountSpend(two(40, 50), NOW)
  assert.equal(far.sparePct, 40)
  assert.equal(far.reason, '40% left — pace not known yet')
  assert.ok(Math.abs(far.score! - 35 / 50) < 1e-9)
  // No history at all, only a % (a registry snapshot): ranks by % left on the same scale; no reading → status none.
  assert.equal(spendFromLeft(60).status, 'unknown')
  assert.ok(compareSpend({ spend: spendFromLeft(60) }, { spend: spendFromLeft(30) }) < 0)
  assert.equal(spendFromLeft(null).status, 'none')
  assert.equal(accountSpend([], NOW).status, 'none')
  assert.equal(accountSpend([], NOW).reason, 'no quota reading yet')
})

test('a passed reset counts as refilled (100%, pace unknown, next reset a window on)', () => {
  const rows = series({
    left: 2,
    pace: 3,
    resetAt: NOW - 30 * 60_000,
    lastAt: NOW - 2 * H,
    fromH: 4,
  })
  const s = accountSpend(rows, NOW)
  assert.equal(s.status, 'unknown')
  assert.equal(s.leftPct, 100)
  assert.ok(Math.abs(s.hoursToReset! - (168 - 0.5)) < 0.02, String(s.hoursToReset))
  assert.equal(s.windows[0]!.refilled, true)
  assert.equal(s.reason, 'refilled — weekly pace not known yet')
})

test('buffer = max(5%, pace × 0.5 h); a fast 5-hour window binds and can make the account dry', () => {
  const reset = NOW + 4 * H
  const fast = series({ left: 60, pace: 20, resetAt: reset, window: 'five_hour', fromH: 2.5 })
  const weekly = series({ left: 90, pace: 0.1, resetAt: NOW + 100 * H })
  const s = accountSpend([...weekly, ...fast], NOW)
  const fw = s.windows.find(w => w.window === 'five_hour')!
  assert.ok(Math.abs(fw.bufferPct - 10) < 0.05, `20%/h → 10% buffer (${fw.bufferPct})`)
  assert.equal(s.status, 'dry')
  assert.equal(s.window, 'five_hour')
  assert.match(s.reason, /^5-hour: on track to run out ~1 h before it refills \(20%\/h\)$/)
  // Slower 5-hour use: spare there, but the weekly (smaller spare) binds.
  const slow = series({ left: 95, pace: 1, resetAt: reset, window: 'five_hour', fromH: 2.5 })
  const t = accountSpend([...series({ left: 30, pace: 0.2, resetAt: NOW + 100 * H }), ...slow], NOW)
  assert.equal(t.status, 'spare')
  assert.equal(t.window, 'weekly')
  // Lasting to the reset but eating into the buffer: dry, said plainly.
  const thin = accountSpend(series({ left: 8, pace: 1, resetAt: NOW + 5 * H }), NOW)
  assert.equal(thin.status, 'dry')
  assert.equal(thin.runsOutHoursEarly, null)
  assert.match(thin.reason, /^only [23]% spare before it refills in 5 h \(keeps 5%\)$/)
})

test('ties: most % left, then fewer rooms, then more free memory; no reading between scored and dry', () => {
  const a = { spend: spendFromLeft(50), rooms: 2, freeGb: 10 }
  const b = { spend: spendFromLeft(50), rooms: 1, freeGb: 5 }
  const c = { spend: spendFromLeft(50), rooms: 1, freeGb: 20 }
  assert.deepEqual(rankBySpend([a, b, c]), [c, b, a])
  const dry = { spend: accountSpend(worker0, NOW) }
  const none = { spend: null }
  const low = { spend: spendFromLeft(1) }
  assert.deepEqual(rankBySpend([dry, none, low]), [low, none, dry])
  // Same score, different % left.
  const s1 = { ...spendSummary(accountSpend(worker1, NOW)), score: 1, leftPct: 30 }
  const s2 = { ...s1, leftPct: 60 }
  assert.ok(compareSpend({ spend: s1 }, { spend: s2 }) > 0)
  assert.equal(spendSpanText(0.5), '30 min')
  assert.equal(spendSpanText(1.9), '2 h')
  assert.equal(spendSpanText(77), '3 d')
})

// ── placeAgyJob wiring ──

const SECRET = (node: string) => `secret-${node}@private.invalid` // nodeAccounts values: must never surface

function record(
  node: string,
  geminiRemainingPct: number | null,
  o: Partial<AgyNodeRecord> = {},
): AgyNodeRecord {
  return {
    node,
    online: true,
    agyVersion: '1.0.0',
    signedIn: true,
    account: `acct-${node}`,
    accountMasked: null,
    geminiRemainingPct,
    updatedAt: iso(Date.now() - 60_000),
    ...o,
  }
}

/** A pino-quota-history.json doc: each node's readings keyed by its (private) nodeAccounts value. */
function historyDoc(byNode: Record<string, readonly SpendReading[]>) {
  const nodes = Object.keys(byNode)
  return {
    nodeAccounts: nodes.map(node => ({ node, account: SECRET(node), windows: [] })),
    readings: nodes.flatMap(node => byNode[node]!.map(r => ({ ...r, account: SECRET(node) }))),
  }
}

function fakeStore(records: readonly AgyNodeRecord[], history: unknown): AgyNodeStore {
  return {
    nodes: () => records,
    remotePoolNodes: () => records.filter(r => r.node !== LOCAL_NODE).map(r => r.node),
    localDisabled: () => false,
    quotaHistory: () => history,
    pin: () => null,
    pins: () => [],
    writePin: pin => pin,
    removePin: () => false,
  }
}

function place(store: AgyNodeStore): AgyPlacement {
  return placeAgyJob({
    key: 'stream-a',
    pool: 'auto',
    localPin: null,
    store,
    moveSession: false,
    ErrorClass: Error,
  })
}

const candidatesOf = (p: AgyPlacement) => {
  assert.equal(p.kind, 'remote')
  assert.equal(p.code, AGY_REMOTE)
  return p.kind === 'remote' ? p.candidates.map(c => c.node) : []
}

test('placeAgyJob ranks by spend: worker-1 over 81%-left worker-2; the dispatcher host is skipped; dry last', () => {
  const now = Date.now()
  const live = accounts(now)
  const records = [
    record(LOCAL_NODE, 100),
    record('kovo-worker-0', 52),
    record('kovo-worker-1', 10.43),
    record('kovo-worker-2', 81),
  ]
  const hostReadings = series({ left: 100, pace: 0, resetAt: now + 2 * H, now })
  const history = historyDoc({
    [LOCAL_NODE]: hostReadings,
    'kovo-worker-0': live.worker0,
    'kovo-worker-1': live.worker1,
    'kovo-worker-2': live.worker2,
  })
  // Before GEMINI-SPEND worker-2 (81%) won; now worker-1's expiring spare does; `local` (not a remote pool node) never.
  const p = place(fakeStore(records, history))
  assert.deepEqual(candidatesOf(p), ['kovo-worker-1'])
  assert.equal(p.reason, 'Gemini spend: 10% spare expires in 2 h')
  assert.equal(p.kind === 'remote' && p.quotaPct, 10.43)
  // worker-1 cannot take the job → worker-2 (unknown pace) beats dry worker-0.
  const w1Off = records.map(r => (r.node === 'kovo-worker-1' ? { ...r, signedIn: false } : r))
  assert.deepEqual(candidatesOf(place(fakeStore(w1Off, history))), ['kovo-worker-2'])
  // Only dry worker-0 (and the dispatcher host) → worker-0 is used.
  const p0 = place(fakeStore([records[0]!, records[1]!], history))
  assert.deepEqual(candidatesOf(p0), ['kovo-worker-0'])
  assert.match(p0.reason, /^Gemini spend: on track to run out ~[78] h before it refills/)
})

test('accountGroup siblings share readings; non-Gemini groups never bind', () => {
  const now = Date.now()
  const live = accounts(now)
  const records = [
    record('a', 52),
    record('b', 81, { account: 'acct-a' }), // same opaque account as `a`: one quota pool
    record('c', 10.43),
  ]
  const claude = series({ left: 1, pace: 5, resetAt: now + 3 * H, group: 'Claude Models', now })
  const history = historyDoc({ a: live.worker1, c: [...live.worker2, ...claude] })
  // `b` has no readings of its own but draws on `a`'s pool (expiring spare); `c`'s Claude rows would make it dry.
  assert.deepEqual(candidatesOf(place(fakeStore(records, history))), ['a', 'b'])
  const cOnly = [records[2]!, record('d', 50)]
  assert.deepEqual(
    candidatesOf(place(fakeStore(cOnly, history))),
    ['c', 'd'],
    'c ranks on its Gemini rows only',
  )
})

test('graceful fallback: absent or malformed pino-quota-history.json ranks by registry % left as before', t => {
  const dir = mkdtempSync(join(tmpdir(), 'agy-gemini-spend-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const records = [record('n1', 30), record('n2', 70), record('n3', 70), record('n4', null)]
  writeFileSync(
    join(dir, 'agy-nodes.json'),
    JSON.stringify({ updatedAt: iso(Date.now()), nodes: records }),
  )
  const env = {
    HOME: dir,
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: records.map(r => ({ name: r.node, host: `${r.node}.invalid` })),
    }),
  }
  const store = openAgyNodeStore({ env, stateDir: dir })
  const expectFallback = (label: string) => {
    const p = place(store)
    assert.deepEqual(candidatesOf(p), ['n2', 'n3', 'n1', 'n4'], label)
    assert.deepEqual(p.kind === 'remote' && p.candidates.map(c => c.spendRank), [0, 0, 2, 3], label)
    assert.equal(p.reason, 'Gemini spend: 70% left', label)
  }
  assert.equal(store.quotaHistory(), null, 'absent')
  expectFallback('absent')
  for (const bad of ['{not json', '[]', JSON.stringify({ readings: 'x', nodeAccounts: {} })]) {
    writeFileSync(join(dir, 'pino-quota-history.json'), bad)
    expectFallback(`malformed ${bad}`)
  }
  // No quota anywhere: every qualified node ties and live headroom decides (the pre-spend behavior).
  const blank = records.map(r => ({ ...r, geminiRemainingPct: null }))
  const p = place(fakeStore(blank, null))
  assert.deepEqual(candidatesOf(p), ['n1', 'n2', 'n3', 'n4'])
  assert.equal(p.reason, 'no Gemini quota snapshot: live headroom decides')
  // The file-backed store reads the history from its state dir.
  const doc = historyDoc({ n1: accounts(Date.now()).worker1 })
  writeFileSync(join(dir, 'pino-quota-history.json'), JSON.stringify(doc))
  assert.deepEqual(candidatesOf(place(store)), ['n1'])
})

test('privacy: nodeAccounts account values never reach the placement, its reason, or console output', t => {
  const now = Date.now()
  const live = accounts(now)
  const records = [
    record('kovo-worker-0', 52),
    record('kovo-worker-1', 10.43),
    record('kovo-worker-2', 81),
  ]
  const history = historyDoc({
    'kovo-worker-0': live.worker0,
    'kovo-worker-1': live.worker1,
    'kovo-worker-2': [],
  })
  const logged: string[] = []
  for (const m of ['log', 'info', 'warn', 'error', 'debug'] as const)
    t.mock.method(console, m, (...args: unknown[]) => logged.push(args.map(String).join(' ')))
  const stderr = t.mock.method(
    process.stderr,
    'write',
    (chunk: unknown) => (logged.push(String(chunk)), true),
  )
  const stdout = t.mock.method(
    process.stdout,
    'write',
    (chunk: unknown) => (logged.push(String(chunk)), true),
  )
  let out: AgyPlacement
  try {
    out = place(fakeStore(records, history))
  } finally {
    stderr.mock.restore()
    stdout.mock.restore()
  }
  const surfaced = `${JSON.stringify(out)}\n${logged.join('\n')}`
  for (const r of records)
    assert.ok(!surfaced.includes(SECRET(r.node)), `account value of ${r.node} leaked`)
  assert.ok(!surfaced.includes('private.invalid'))
  assert.deepEqual(candidatesOf(out), ['kovo-worker-1'])
})

// ── qa bughunt P2: an account at 0% left is dry whatever its pace (it used to stay `unknown`, rank tier 0) ──
const zeroReading = (agoMin: number, remainingPct: number): SpendReading => ({
  at: iso(NOW - agoMin * 60_000),
  group: 'Gemini Models',
  window: 'weekly',
  remainingPct,
  resetAt: iso(NOW + 48 * H),
})

test('0% left with fewer than 3 readings (pace unknown) is dry', () => {
  const s = accountSpend([zeroReading(30, 0.5), zeroReading(5, 0)], NOW)
  assert.equal(s.pacePctPerHour, null)
  assert.equal(s.status, 'dry')
  assert.equal(accountSpend([zeroReading(5, 0)], NOW).status, 'dry')
})

test('0% left with no history (spendFromLeft) is dry; a non-empty one stays unknown', () => {
  assert.equal(spendFromLeft(0).status, 'dry')
  assert.equal(spendFromLeft(40).status, 'unknown')
})

test('a 0% unknown-pace account ranks after a no-reading account, never first', () => {
  const empty = { name: 'empty', spend: accountSpend([zeroReading(5, 0)], NOW) }
  const none = { name: 'none', spend: null }
  const fresh = { name: 'fresh', spend: accountSpend([zeroReading(5, 60)], NOW) }
  assert.deepEqual(
    rankBySpend([empty, none, fresh]).map(c => c.name),
    ['fresh', 'none', 'empty'],
  )
})
