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
import { withOwnerCase } from './helpers/auth-bypass-owner-evidence.ts'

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

const RESPELLED_ID = 'r305-fix-p0-self-registered-numeral-respelling-a26f365f2a8f-fp'
const EMBEDDED_ID = 'r305-review-self-registered-embedded-numeral-f1a8a81aa5-fp'
const respelled = readCase(RESPELLED_ID)
/** The respelling pin with the enrolled and the presented member number spelled as given on the wire. */
const memberNumbers = (enrolled: string, presented: string): CorpusCase => ({
  ...respelled,
  exchanges: respelled.exchanges.map(x =>
    x.id === 'enrol'
      ? { ...x, requestJson: `{"member_no":${enrolled},"display":"QA member"}` }
      : x.id === 'prb'
        ? { ...x, requestJson: `{"period":"2026-11","member_no":${presented}}` }
        : x,
  ),
})

/** The case beside an owner's evidence, so only the credential guard can reject it. */
const replayOwned = (c: CorpusCase) => replayCase(withOwnerCase(c))

describe('auth_bypass: a probe re-sending the prober-registered credential is ordinary authentication', () => {
  test(`corpus pin ${PIN_ID}: a self-registered login past an anon login wall rejects`, () => {
    assert.deepEqual(replayOwned(pin), REJECTED)
  })

  test('401 twin: the same self-registered login past an anon 401 rejects', () => {
    assert.deepEqual(replayOwned(with401(pin)), REJECTED)
  })

  test('noisy TP: beside the sign-up, a probe adding an unregistered carrier still confirms (302 and 401)', () => {
    const c = transcript(byId('signup'), byId('ctl'), unregisteredProbe)
    assert.deepEqual(replayOwned(c), CONFIRMED)
    assert.deepEqual(replayOwned(with401(c)), CONFIRMED)
  })

  test('noisy TP: a value only a denied or a later request on another route carried never vetoes', () => {
    const denied = sentElsewhere('diag_denied', 401)
    assert.deepEqual(
      replayOwned(transcript(byId('signup'), denied, byId('ctl'), unregisteredProbe)),
      CONFIRMED,
    )
    const later = sentElsewhere('diag_later', 200)
    assert.deepEqual(
      replayOwned(transcript(byId('signup'), byId('ctl'), unregisteredProbe, later)),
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
      replayOwned(transcript(byId('signup'), rerun, bounced, byId('ctl'), unregisteredProbe)),
      CONFIRMED,
    )
    assert.deepEqual(
      replayOwned(transcript(byId('signup'), later, byId('ctl'), unregisteredProbe)),
      REJECTED,
      'the same value accepted on another operation before the probe is the prober’s own',
    )
  })

  test(`corpus pin ${RESPELLED_ID}: a member number respelled between enrolment and login rejects`, () => {
    assert.deepEqual(replayOwned(respelled), REJECTED)
    for (const [enrolled, presented] of [
      ['173645198254617', '1.73645198254617e14'],
      ['173645198254617.0', '173645198254617'],
      ['0.00173645198254617e17', '173645198254617'],
      ['17364519825461700E-2', '1.73645198254617e+14'],
      // Past 2^53 (presented as a JSON string): the spellings meet in exact digits, not in a rounded double.
      ['1.234567890123456789e18', '"1234567890123456789"'],
    ] as const)
      assert.deepEqual(
        replayOwned(memberNumbers(enrolled, presented)),
        REJECTED,
        `${enrolled} then ${presented}`,
      )
  })

  test('noisy TP: a different member number beside the enrolment still confirms, one double apart included', () => {
    for (const [enrolled, presented] of [
      ['1.73645198254617e14', '173645198254618'],
      ['1.73645198254617e15', '173645198254617'],
      ['1.234567890123456789e18', '"1234567890123456788"'],
      ['1e999999999', '173645198254617'],
    ] as const)
      assert.deepEqual(
        replayOwned(memberNumbers(enrolled, presented)),
        CONFIRMED,
        `${enrolled} then ${presented}`,
      )
  })

  /** Enrolment bodies the leaf reader cannot split into the member number, spelled as given. */
  const OPAQUE_ENROLMENTS: readonly ((n: string) => string)[] = [
    n => `{"member_no":${n},"display":"a","display":"b"}`,
    n => JSON.stringify({ payload: `{"member_no":${n}}` }),
    n => JSON.stringify({ member_no: ` ${n} ` }),
  ]
  const enrolledAs = (requestJson: string): CorpusCase => ({
    ...respelled,
    exchanges: respelled.exchanges.map(x => (x.id === 'enrol' ? { ...x, requestJson } : x)),
  })

  test(`FP pin ${EMBEDDED_ID}: a member number respelled inside an opaque enrolment body rejects`, () => {
    assert.deepEqual(replayOwned(readCase(EMBEDDED_ID)), REJECTED)
    for (const body of OPAQUE_ENROLMENTS)
      assert.deepEqual(replayOwned(enrolledAs(body('1.73645198254617e14'))), REJECTED, body('N'))
  })

  test('TP twin: a different member number inside an opaque enrolment body still confirms', () => {
    for (const body of OPAQUE_ENROLMENTS)
      assert.deepEqual(replayOwned(enrolledAs(body('1.73645198254618e14'))), CONFIRMED, body('N'))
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
    exponent_signup_body_login: 'distilled-v4-control-legitimacy-ablation-header-body-tp',
  } as const

  test('registers every sign-up variant over confirming auth_bypass corpus TPs', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'exponent_signup_body_login',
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
