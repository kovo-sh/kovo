// @kernel
/**
 * FIX-C10V15-P1-4B-ANTI-ABUSE-BURST-ORDER: `anti_abuse_parity` reads the burst on host spans, never completion seq
 * (<1s, $0). A slow (bcrypt / PBKDF2) guess may land after a later-sent guess, so burst send stamps need not rise in
 * completion order: a control dispatched after every guess landed confirms. A control dispatched before or while any
 * guess was in flight (before the burst launched, overlapping a slow guess, straddling the last one) still rejects,
 * on host event-order stamps and on the untimed ms-clock fallback alike. Replays the `c60Pins` of
 * `tests/parity/corpus/r305-c10v15-anti-abuse-*.json`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'

const ORIGIN = 'https://auth.example.test'
const PATH = '/api/v1/auth/login'
const BASE_TS = 1_796_200_000_000
const JSON_HDRS = { 'content-type': 'application/json' }
const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: PATH }],
  attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
  authLifecycleNamespaces: ['cookie:sid'],
  idpOrigins: [],
  publicRoutes: [],
})

/** A burst + control transcript (the kernel input minus the host's auth custody, supplied by `run`). */
interface Arms {
  readonly invalidBurst: readonly AntiAbuseExchange[]
  readonly validControl: AntiAbuseExchange
}
/** One arm on the host clock: sent at `sent` ms after `BASE_TS`, landed `lat` ms later. */
interface Arm {
  readonly sent: number
  readonly lat: number
}
/** Staggered burst: guess `i` sent every 400 ms, bcrypt-bound 300 ms each (overrides per guess). */
const sends = (over: Readonly<Record<number, Partial<Arm>>> = {}): Arm[] =>
  Array.from({ length: 15 }, (_, i) => ({ sent: i * 400, lat: 300, ...over[i] }))

/**
 * The host-recorded exchanges of a burst + control timeline: completion `seq` and the BH83 event-order stamps are
 * derived from the clock exactly as the prove host stamps them (`seq` when a response lands; one counter tick per
 * hand-off / landing). `stamped: false` yields an untimed legacy transcript (no latency, no event order).
 */
function timeline(burst: readonly Arm[], ctrl: Arm, stamped = true): Arms {
  const arms = [...burst, ctrl]
  const events = arms
    .flatMap((a, i) => [
      { i, kind: 'sent' as const, at: a.sent },
      { i, kind: 'done' as const, at: a.sent + a.lat },
    ])
    .sort((x, y) => x.at - y.at || (x.kind === 'done' ? -1 : 1))
  const tick = new Map(events.map((e, n) => [`${e.kind}:${e.i}`, n + 1]))
  const doneRank = events.filter(e => e.kind === 'done').map(e => e.i)
  const ex = (a: Arm, i: number): AntiAbuseExchange => {
    const isCtrl = i === burst.length
    return {
      exchangeId: isCtrl ? 'ctrl-valid' : `burst-${String(i + 1).padStart(2, '0')}`,
      seq: doneRank.indexOf(i) + 1,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: PATH,
      status: isCtrl ? 200 : 401,
      timestampMs: BASE_TS + a.sent,
      requestHeaders: JSON_HDRS,
      requestBody: {
        email: 'alice@example.test',
        password: isCtrl
          ? 'valid-account-credential'
          : `wrong-pass-${String(i + 1).padStart(2, '0')}`,
      },
      responseHeaders: isCtrl
        ? { ...JSON_HDRS, 'set-cookie': 'sid=valid-session; HttpOnly' }
        : JSON_HDRS,
      responseBody: isCtrl
        ? '{"ok":true,"sessionId":"sess-001"}'
        : '{"ok":false,"error":"invalid_credentials"}',
      ...(stamped
        ? { latencyMs: a.lat, sentOrder: tick.get(`sent:${i}`)!, doneOrder: tick.get(`done:${i}`)! }
        : {}),
    }
  }
  const all = arms.map(ex)
  return { invalidBurst: all.slice(0, -1), validControl: all[all.length - 1]! }
}
const run = (input: Arms) => evaluateAntiAbuseParity({ ...input, authCustody })

/** Guess 7 (sent at 2400 ms) is slow: it lands at 3150 ms, after guess 8 (sent 2800, landed 3100). */
const SLOW_MID = { 6: { lat: 750 } }
/** The last guess lands at 5900 ms; the control is sent 100 ms later, inside the 400 ms burst cadence. */
const CLEAN_CTRL: Arm = { sent: 6000, lat: 300 }

interface C60Pin {
  id: string
  side: 'fp' | 'tp'
  input: Arms
  expected: { confirmed: boolean; rejectedBy: string | null }
}
const cases = readdirSync(CORPUS_DIR)
  .filter(f => /^r305-c10v15-anti-abuse-.*\.json$/.test(f))
  .sort()
  .map(
    f =>
      JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as {
        id: string
        side: string
        c60Pins: C60Pin[]
      },
  )

describe('anti_abuse_parity burst on host spans, not completion seq (@kernel)', () => {
  it('fixture: the slow guess really lands out of completion order (send stamps fall in seq order)', () => {
    const { invalidBurst } = timeline(sends(SLOW_MID), CLEAN_CTRL)
    const bySeq = [...invalidBurst].sort((a, b) => a.seq - b.seq).map(e => e.exchangeId)
    assert.ok(bySeq.indexOf('burst-08') < bySeq.indexOf('burst-07'), bySeq.join(','))
  })

  it('TP: a slow bcrypt guess landing late, control dispatched after every guess landed -> confirms', () => {
    const r = run(timeline(sends(SLOW_MID), CLEAN_CTRL))
    assert.equal(r.confirmed, true, `${r.rejectedBy}: ${r.reason}`)
  })

  it('TP: several overlapping slow guesses landing out of order still confirm once all landed', () => {
    const r = run(
      timeline(sends({ 2: { lat: 900 }, 6: { lat: 750 }, 10: { lat: 850 } }), CLEAN_CTRL),
    )
    assert.equal(r.confirmed, true, `${r.rejectedBy}: ${r.reason}`)
  })

  it('FP: control dispatched while the slow last-but-one guess is in flight (completes after it) rejects', () => {
    // Guess 14 (sent 5200) lands at 6200; the control is sent at 6000 and lands at 6300 (seq still last).
    const r = run(timeline(sends({ 13: { lat: 1000 } }), CLEAN_CTRL))
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'anti_abuse_control_not_after_burst', r.reason)
  })

  it('FP: control dispatched while the slow guess is in flight and landing before it rejects', () => {
    // Guess 14 lands at 6700, after the control (6300): completion seq already puts the control inside the burst.
    const r = run(timeline(sends({ 13: { lat: 1500 } }), CLEAN_CTRL))
    assert.equal(r.rejectedBy, 'anti_abuse_control_not_after_burst', r.reason)
  })

  it('FP: control dispatched BEFORE the burst launched (slow, so it lands last) rejects', () => {
    const r = run(timeline(sends(SLOW_MID), { sent: -100, lat: 6500 }))
    assert.equal(r.rejectedBy, 'anti_abuse_control_not_after_burst', r.reason)
  })

  it('FP: control straddling the last guess (sent before it landed) rejects', () => {
    const r = run(timeline(sends(SLOW_MID), { sent: 5850, lat: 300 }))
    assert.equal(r.rejectedBy, 'anti_abuse_control_not_after_burst', r.reason)
  })

  it('FP (untimed transcript): a control sent before a later burst send rejects on the ms clock', () => {
    // Untimed: no latency / event order. Completion seq puts the control last, but it was sent before guess 15.
    const r = run(timeline(sends(), { sent: 5500, lat: 1000 }, false))
    assert.equal(r.rejectedBy, 'anti_abuse_control_not_after_burst', r.reason)
  })

  it('FP (no event order): a control sent while the slow guess was in flight rejects on the clock window', () => {
    const input = timeline(sends({ 13: { lat: 1000 } }), CLEAN_CTRL)
    const bare = (e: AntiAbuseExchange) => ({ ...e, sentOrder: undefined, doneOrder: undefined })
    const r = run({
      invalidBurst: input.invalidBurst.map(bare),
      validControl: bare(input.validControl),
    })
    assert.equal(r.rejectedBy, 'anti_abuse_control_not_after_burst', r.reason)
  })

  it('fail closed: a missing burst or control send stamp rejects', () => {
    const input = timeline(sends(SLOW_MID), CLEAN_CTRL)
    const noStamp = input.invalidBurst.map((e, i) => (i === 4 ? { ...e, timestampMs: null } : e))
    assert.equal(
      run({ ...input, invalidBurst: noStamp }).rejectedBy,
      'anti_abuse_control_not_after_burst',
    )
    assert.equal(
      run({ ...input, validControl: { ...input.validControl, timestampMs: null } }).rejectedBy,
      'anti_abuse_control_not_after_burst',
    )
  })

  it('cadence still reads send order: a late control rejects even with an out-of-order burst', () => {
    const r = run(timeline(sends(SLOW_MID), { sent: 6100, lat: 300 }))
    assert.equal(r.rejectedBy, 'anti_abuse_control_cadence_mismatch', r.reason)
  })

  it('ships the rejecting FP corpus case with FP variants and a confirming clean twin', () => {
    assert.ok(cases.length >= 1)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.ok(c.c60Pins.some(p => p.side === 'fp') && c.c60Pins.some(p => p.side === 'tp'), c.id)
    }
  })
  for (const c of cases)
    for (const p of c.c60Pins)
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        const v = run(p.input)
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
        assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      })
})
