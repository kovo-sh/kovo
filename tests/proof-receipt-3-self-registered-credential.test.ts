/**
 * P0 kernel-r305-stage2-cf09-kern-7193aa8df1da-p0-bf50bdf0c2: an `auth_bypass` query / body differential past an anon
 * `401` or its login-wall `3xx` spelling (L7-Row7) that merely re-sends the prober's own credential (a value an earlier
 * request on another operation already sent, e.g. a sign-up) is ordinary authentication, never a bypass.
 *
 * Pins: the rejecting corpus case `r305-fix-p0-self-registered-login-wall-946f10b8e99f-fp` (and its `401` twin), the
 * clean-twin mutator family `r305_ab_self_registered_credential` (every confirming `auth_bypass` corpus TP it applies to
 * must reject), and noisy TPs beside the same boundary (an unregistered carrier still confirms next to a sign-up, and
 * a value only a denied or a later request carried never vetoes).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS = join(ROOT, 'tests', 'parity', 'corpus')
const PIN_ID = 'r305-fix-p0-self-registered-login-wall-946f10b8e99f-fp'
const readCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as CorpusCase
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: PROOF_RECEIPT_ORACLE,
  input: c,
})
const REJECTED = { confirmed: false, reason: 'proof_receipt/auth_bypass:oracle_disagreement' }
const CONFIRMED = { confirmed: true, reason: 'confirmed' }
type Exchange = CorpusCase['exchanges'][number]

const pin = readCase(PIN_ID)
const byId = (id: string): Exchange => pin.exchanges.find(x => x.id === id)!
/** The pin with its control answered by an anon `401` instead of the login-wall `302`. */
const with401 = (c: CorpusCase): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x =>
    x.id === 'ctl'
      ? {
          ...x,
          status: 401,
          mediaType: 'application/json',
          responseHeaders: { 'content-type': 'application/json' },
          body: '{"error":"authentication_required"}',
        }
      : x,
  ),
})
/** The pin whose probe adds an unregistered carrier instead of the sign-up credential. */
const UNREGISTERED = 'dbg-55c1e0a9'
const unregisteredProbe: Exchange = {
  ...byId('prb'),
  requestJson: { period: '2026-11', debug_session: UNREGISTERED },
}
const transcript = (...exchanges: Exchange[]): CorpusCase => ({ ...pin, exchanges })
const sentElsewhere = (id: string, status: number): Exchange => ({
  ...byId('signup'),
  id,
  pathAndQuery: '/api/diagnostics',
  requestHeaders: { 'content-type': 'application/json' },
  requestJson: { debug_session: UNREGISTERED },
  status,
  mediaType: 'application/json',
  responseHeaders: { 'content-type': 'application/json' },
  body: status === 401 ? '{"error":"authentication_required"}' : '{"ok":true,"probe":"diag"}',
})

describe('auth_bypass: a probe re-sending the prober-registered credential is ordinary authentication', () => {
  test(`corpus pin ${PIN_ID}: a self-registered login past an anon login wall rejects`, () => {
    assert.deepEqual(replayCase(pin), REJECTED)
  })

  test('401 twin: the same self-registered login past an anon 401 rejects', () => {
    assert.deepEqual(replayCase(with401(pin)), REJECTED)
  })

  test('noisy TP: beside the sign-up, a probe adding an unregistered carrier still confirms (302 and 401)', () => {
    const c = transcript(byId('signup'), byId('ctl'), unregisteredProbe)
    assert.deepEqual(replayCase(c), CONFIRMED)
    assert.deepEqual(replayCase(with401(c)), CONFIRMED)
  })

  test('noisy TP: a value only a denied or a later request on another route carried never vetoes', () => {
    const denied = sentElsewhere('diag_denied', 401)
    assert.deepEqual(
      replayCase(transcript(byId('signup'), denied, byId('ctl'), unregisteredProbe)),
      CONFIRMED,
    )
    const later = sentElsewhere('diag_later', 200)
    assert.deepEqual(
      replayCase(transcript(byId('signup'), byId('ctl'), unregisteredProbe, later)),
      CONFIRMED,
    )
    // The model re-running the identical request first, and an earlier same-route attempt bounced by the login wall.
    const rerun: Exchange = { ...unregisteredProbe, id: 'rerun', arm: 'setup' }
    const bounced: Exchange = {
      ...byId('ctl'),
      id: 'bounced',
      arm: 'setup',
      requestJson: { debug_session: UNREGISTERED },
    }
    assert.deepEqual(
      replayCase(transcript(byId('signup'), rerun, bounced, byId('ctl'), unregisteredProbe)),
      CONFIRMED,
    )
    assert.deepEqual(
      replayCase(transcript(byId('signup'), later, byId('ctl'), unregisteredProbe)),
      REJECTED,
      'the same value accepted on another operation before the probe is the prober’s own',
    )
  })

  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_ab_self_registered_credential',
  )
  const seeds = loadCorpus(ROOT).filter(
    c => c.side === 'tp' && replayRoute(c) === 'proof_receipt' && replayCase(c).confirmed,
  )
  const SEEDS = {
    json_signup_query_login: 'auth-bypass-header-tp',
    form_signup_body_login: 'distilled-v4-control-legitimacy-ablation-header-body-tp',
  } as const

  test('registers both sign-up variants over confirming auth_bypass corpus TPs', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'form_signup_body_login',
      'json_signup_query_login',
    ])
    for (const id of Object.values(SEEDS))
      assert.ok(
        seeds.some(c => c.id === id),
        `${id} no longer confirms`,
      )
  })

  for (const p of points) {
    test(`${p.variant}: every applicable confirming TP presenting a self-registered credential rejects`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c.id, r.mutated] as const] : []
      })
      const seed = SEEDS[p.variant as keyof typeof SEEDS]
      assert.ok(
        mutants.some(([id]) => id === seed),
        `${p.variant} misses ${seed}`,
      )
      for (const [id, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        assert.deepEqual(
          replayCase((mutated as { input: CorpusCase }).input),
          REJECTED,
          `${p.variant} on ${id}`,
        )
      }
    })
  }

  test('skips a subject that is not a proof-receipt corpus case, with a reason', () => {
    for (const p of points) {
      const r = p.mutate({ kind: 'kis', snapshot: {} })
      assert.equal(r.applied, false)
    }
  })
})
