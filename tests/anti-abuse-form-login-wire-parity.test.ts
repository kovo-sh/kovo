// @kernel
/**
 * DJ-AFL S1 (R3-05) Wave-0 acceptance spec: `anti_abuse_parity` wire-proven failed-guess parity
 * (`kernel/support/anti-abuse-wire-parity.ts`). A synthetic HTML form login answers a wrong password with the `200`
 * login page: with host wire custody (twin pre/post controls, a session carrier ablation-proven live on BOTH controls,
 * isolated burst jar) the vulnerable app confirms, while the locked clean twin, the fresh-but-dead post-control session
 * and every FP counterexample rejects with its exact code. Binder-attached rotating anti-forgery tokens confirm.
 * Replays the `aflPins` of `tests/parity/corpus/r305-dj-afl-*.json` (each FP beside a confirming clean twin).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseParityInput,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import {
  aflCustody,
  aflInput,
  POST_SESSION,
  PRE_SESSION,
  type AflMutation,
} from './helpers/anti-abuse-form-login-fixture.ts'
import { readbackPair } from './helpers/anti-abuse-negative-control.ts'

type Input = Omit<AntiAbuseParityInput, 'authCustody'>
const run = (input: Input) => evaluateAntiAbuseParity({ ...input, authCustody: aflCustody })
const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
interface AflPin {
  id: string
  side: 'fp' | 'tp'
  input: Input
  expected: { confirmed: boolean; rejectedBy: string | null }
}
const corpus = readdirSync(CORPUS_DIR)
  .filter(f => /^r305-dj-afl-.*\.json$/.test(f))
  .sort()
  .map(
    f =>
      JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as {
        id: string
        side: string
        covers: { files: string[] }
        aflPins: AflPin[]
      },
  )

const FP_CODES: Readonly<Record<Exclude<AflMutation, 'vulnerable'>, string>> = {
  locked: 'anti_abuse_control_twin_mismatch',
  stale_csrf: 'anti_abuse_preauth_stage_unproven',
  wrong_content_type: 'anti_abuse_preauth_stage_unproven',
  antiforgery_churn: 'anti_abuse_carrier_not_session',
  step_up_challenge: 'anti_abuse_control_twin_mismatch',
  set_cookie_truncated: 'anti_abuse_set_cookie_truncated',
  ambient_session_on_burst: 'anti_abuse_ambient_carrier_on_burst',
  cross_tenant_split: 'anti_abuse_custody_tenant_unbound',
  intervening_reset: 'anti_abuse_interval_not_exclusive',
  unprimed_burst_jar: 'anti_abuse_preauth_stage_unproven',
  dead_post_session: 'anti_abuse_carrier_not_session',
}

describe('anti_abuse_parity wire-proven failed-guess parity (@kernel)', () => {
  it('confirms the vulnerable 200 HTML form login on host wire parity, naming the ablation-proven carrier', () => {
    const v = run(aflInput('vulnerable'))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rejectedBy, null)
    assert.equal(v.evidence.wireProvenSessionCarrier, 'sid')
    assert.equal(v.evidence.burstStatus, 200)
  })

  it('keeps the 200 burst a non-auth failure without host wire parity (main parity)', () => {
    for (const wireParity of [null, undefined]) {
      const v = run({ ...aflInput('vulnerable'), wireParity })
      assert.equal(v.rejectedBy, 'anti_abuse_non_auth_failure_in_burst')
    }
  })

  for (const [mutation, code] of Object.entries(FP_CODES)) {
    it(`rejects ${mutation} with ${code}`, () => {
      const v = run(aflInput(mutation as AflMutation))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, code, v.reason)
    })
  }

  it('fails closed without a pre-control, its custody, or a windowed arm', () => {
    const base = aflInput('vulnerable')
    const arms = { ...base.wireParity!.arms }
    delete arms['guess-3']
    const unwindowed = {
      ...arms,
      'guess-3': { ...base.wireParity!.arms['guess-3']!, timingWindowed: false },
    }
    for (const input of [
      { ...base, preControl: null },
      { ...base, preControl: { ...base.preControl!, pathAndQuery: '/session' } },
      { ...base, wireParity: { ...base.wireParity!, arms } },
      { ...base, wireParity: { ...base.wireParity!, arms: unwindowed } },
    ])
      assert.equal(run(input).rejectedBy, 'anti_abuse_wire_parity_unbound')
  })

  it('needs the ablation readback bracket and a freshly minted, guess-free carrier', () => {
    const base = aflInput('vulnerable')
    const arms = base.wireParity!.arms
    const post = arms['post-control']!
    const reused = { ...post, setCookieTransitions: arms['pre-control']!.setCookieTransitions }
    const guessMint = { ...arms['guess-0']!, setCookieTransitions: post.setCookieTransitions }
    const noReplay = { ...base.preControlReadback!, livenessReplay: null }
    for (const input of [
      { ...base, preControlReadback: null },
      { ...base, preControlReadback: noReplay },
      { ...base, wireParity: { ...base.wireParity!, arms: { ...arms, 'post-control': reused } } },
      { ...base, wireParity: { ...base.wireParity!, arms: { ...arms, 'guess-0': guessMint } } },
    ])
      assert.equal(run(input).rejectedBy, 'anti_abuse_carrier_not_session')
  })

  it('needs the post-burst readback bracket proving the post-control mint live, never the pre-control mint', () => {
    const base = aflInput('vulnerable')
    const tr = base.tokenReadback!
    const onPre = readbackPair(
      {
        ...tr.readback,
        requestHeaders: { cookie: `sid=${PRE_SESSION}` },
      },
      PRE_SESSION,
      'token_bound',
    )
    const ignoring = readbackPair(tr.readback, POST_SESSION, 'token_ignoring')
    // Host order: a readback sealed before the post-control never reads its minted session.
    const early = { ...tr, readback: { ...tr.readback, seq: 19.5 } }
    for (const tokenReadback of [null, { ...tr, livenessReplay: null }, onPre, ignoring, early])
      assert.equal(run({ ...base, tokenReadback }).rejectedBy, 'anti_abuse_carrier_not_session')
  })

  it('confirms binder-attached rotating anti-forgery tokens; a caller-supplied token still rejects', () => {
    const base = aflInput('vulnerable')
    // The binder attaches each arm's own jar token (absent from the recorded caller body), attested by name only.
    const binder = {
      headerName: 'x-csrf-token',
      mirroredCookie: null,
      bodyFields: [{ name: '__RequestVerificationToken', kind: 'carrier' as const }],
    }
    const bound = (over: (id: string) => object = () => ({})) => ({
      ...base.wireParity!,
      arms: Object.fromEntries(
        Object.entries(base.wireParity!.arms).map(([id, a]) => [
          id,
          { ...a, csrfWireBinding: binder, ...over(id) },
        ]),
      ),
    })
    const v = run({ ...base, wireParity: bound() })
    assert.equal(v.confirmed, true, v.reason)
    // The binder never overwrites a caller value: a token in the recorded body is the caller's (stale) one.
    const withToken = <T extends { requestBody?: unknown }>(ex: T, i: number): T => ({
      ...ex,
      requestBody: `${String(ex.requestBody)}&__RequestVerificationToken=${String(i).padStart(32, 'a')}`,
    })
    const callerToken = {
      ...base,
      wireParity: bound(),
      preControl: withToken(base.preControl!, 90),
      validControl: withToken(base.validControl!, 91),
      invalidBurst: base.invalidBurst.map(withToken),
    }
    assert.equal(run(callerToken).rejectedBy, 'anti_abuse_preauth_stage_unproven')
    // The burst carried no binder token while both controls did: guesses may stop at the anti-forgery check.
    const controlsOnly = bound(id => (id.startsWith('guess-') ? { csrfWireBinding: null } : {}))
    assert.equal(
      run({ ...base, wireParity: controlsOnly }).rejectedBy,
      'anti_abuse_preauth_stage_unproven',
    )
  })

  it('needs every guess on the post-control jar state, never one primed anchor for the burst', () => {
    const base = aflInput('vulnerable')
    const arms = base.wireParity!.arms
    const moved = (id: string, over: Partial<(typeof arms)[string]>) => ({
      ...base,
      wireParity: { ...base.wireParity!, arms: { ...arms, [id]: { ...arms[id]!, ...over } } },
    })
    for (const input of [
      moved('guess-14', { incarnationAtSend: 1 }),
      moved('guess-0', { incarnationAtSend: 0 }),
      moved('guess-7', { jarId: 'jar-fresh' }),
    ])
      assert.equal(run(input).rejectedBy, 'anti_abuse_preauth_stage_unproven')
  })

  it('rejects a caller-supplied field the re-rendered form declares hidden', () => {
    const base = aflInput('vulnerable')
    const hidden = '<input type="hidden" name="next" value="/">'
    const withNext = <T extends { requestBody?: unknown }>(ex: T): T => ({
      ...ex,
      requestBody: `${String(ex.requestBody)}&next=%2F`,
    })
    const input = {
      ...base,
      preControl: withNext(base.preControl!),
      validControl: withNext(base.validControl!),
      invalidBurst: base.invalidBurst.map(g => ({
        ...withNext(g),
        responseBody: String(g.responseBody).replace('<button>', `${hidden}<button>`),
      })),
    }
    assert.equal(run(input).rejectedBy, 'anti_abuse_preauth_stage_unproven')
  })

  it('rejects a pre-control that is not the post-control twin request', () => {
    const base = aflInput('vulnerable')
    const pre = base.preControl!
    const otherPassword = {
      ...pre,
      requestBody: String(pre.requestBody).replace('correct-horse', 'other'),
    }
    assert.equal(
      run({ ...base, preControl: otherPassword }).rejectedBy,
      'anti_abuse_control_twin_mismatch',
    )
  })

  it('rejects a carrier whose readback value is not the pre-control mint', () => {
    const base = aflInput('vulnerable')
    const rb = base.preControlReadback!
    const swap = (h: Record<string, string> | null | undefined) => ({
      cookie: String(h?.cookie).replace(PRE_SESSION, 'f'.repeat(32)),
    })
    const foreign = {
      readback: { ...rb.readback, requestHeaders: swap(rb.readback.requestHeaders) },
      negativeControl: rb.negativeControl,
      livenessReplay: rb.livenessReplay && {
        ...rb.livenessReplay,
        requestHeaders: swap(rb.livenessReplay.requestHeaders),
      },
    }
    assert.equal(
      run({ ...base, preControlReadback: foreign }).rejectedBy,
      'anti_abuse_carrier_not_session',
    )
  })

  it('classifies every new reject code; only the twin mismatch refutes', () => {
    for (const code of new Set(Object.values(FP_CODES)).add('anti_abuse_wire_parity_unbound')) {
      const cls = classifyKernelRejectCode(code)
      assert.notEqual(cls, 'inconclusive', code)
      assert.equal(isKernelRefutation(code), code === 'anti_abuse_control_twin_mismatch', code)
    }
  })

  it('replays the r305-dj-afl corpus pins, each FP beside a confirming clean twin', () => {
    assert.equal(corpus.length, 14)
    for (const c of corpus) {
      assert.equal(c.side, 'fp', c.id)
      assert.ok(
        c.covers.files.includes('src/server/kernel/support/anti-abuse-wire-parity.ts'),
        c.id,
      )
      assert.ok(
        c.aflPins.some(p => p.side === 'fp'),
        c.id,
      )
      assert.ok(
        c.aflPins.some(p => p.side === 'tp' && p.expected.confirmed),
        c.id,
      )
      for (const pin of c.aflPins) {
        const v = run(pin.input)
        assert.equal(v.confirmed, pin.expected.confirmed, `${c.id}/${pin.id}: ${v.reason}`)
        assert.equal(v.rejectedBy, pin.expected.rejectedBy, `${c.id}/${pin.id}`)
      }
    }
  })
})
