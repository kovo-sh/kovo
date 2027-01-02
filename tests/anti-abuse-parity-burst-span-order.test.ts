// @kernel
/**
 * `anti_abuse_parity` bursts on host spans: a slow (bcrypt / PBKDF2) guess may land after a later-sent one, and a control
 * may be sent before, during or after the burst. No Tier-1 evaluator judges the order any more: the clean timelines that
 * used to confirm, the straddles and every `c60Pins` entry of `tests/parity/corpus/r305-c10v15-anti-abuse-*.json` are
 * left open for Tier 2. The prove host itself still refuses an overlapping control (`control_overlaps_burst`,
 * `prove-anti-abuse-parity-settlement.test.ts`).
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
import type { AntiAbuseExchange } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'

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
const unconfirmable = (input: Arms, label?: string) =>
  assertAntiAbuseUnconfirmable({ ...input, authCustody }, label)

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

describe('anti_abuse_parity burst timelines are unconfirmable (@kernel)', () => {
  it('fixture: the slow guess really lands out of completion order (send stamps fall in seq order)', () => {
    const { invalidBurst } = timeline(sends(SLOW_MID), CLEAN_CTRL)
    const bySeq = [...invalidBurst].sort((a, b) => a.seq - b.seq).map(e => e.exchangeId)
    assert.ok(bySeq.indexOf('burst-08') < bySeq.indexOf('burst-07'), bySeq.join(','))
  })

  it('a control sent after every guess landed, which used to confirm', () => {
    unconfirmable(timeline(sends(SLOW_MID), CLEAN_CTRL))
    const slow = { 2: { lat: 900 }, 6: { lat: 750 }, 10: { lat: 850 } }
    unconfirmable(timeline(sends(slow), CLEAN_CTRL))
  })

  it('a control sent before or while a guess was in flight, timed or not', () => {
    unconfirmable(timeline(sends({ 13: { lat: 1000 } }), CLEAN_CTRL))
    unconfirmable(timeline(sends(SLOW_MID), { sent: -100, lat: 6500 }))
    unconfirmable(timeline(sends(), { sent: 5500, lat: 1000 }, false))
  })

  it('replays the c10v15 corpus pins: no side confirms', () => {
    assert.ok(cases.length >= 1)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.deepEqual([...new Set(c.c60Pins.map(p => p.side))].sort(), ['fp', 'tp'], c.id)
      for (const p of c.c60Pins) {
        assert.equal(p.expected.confirmed, false, p.id)
        unconfirmable(p.input, p.id)
      }
    }
  })
})
