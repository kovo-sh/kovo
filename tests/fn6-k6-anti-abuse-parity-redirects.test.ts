// @kernel
/**
 * `anti_abuse_parity` over redirect-answering form logins (C-39, N-B2-1). The synthetic `app-a` answers a wrong password
 * with `302 /login?error=1` and a dead session with a bounce to its login route; a valid login lands on a private page
 * whose URL may carry a query or a fragment. Each clean twin is one wire change from a confirming input. The host drive
 * half runs over a real loopback app in `anti-abuse-form-login-e2e-loopback.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  R305_BJ_FACTORIES,
  R305_BJ_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bj-control-landing-shift.mts'
import {
  R305_BK_FACTORIES,
  R305_BK_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bk-hidden-stage-field.mts'
import { freezeObservedAuthCustodyFacts } from '../src/server/core/http/auth-custody-facts.ts'
import {
  burstAnswerOf,
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import type { AntiAbuseWireParityFacts } from '../src/server/kernel/support/anti-abuse-wire-parity.ts'
import {
  AFL_LOGIN,
  AFL_ORIGIN,
  aflCustody,
  aflInput,
  aflLoginPageRead,
} from './helpers/anti-abuse-form-login-fixture.ts'

type Input = Omit<AntiAbuseParityInput, 'authCustody'>
type Bracket = NonNullable<AntiAbuseParityInput['tokenReadback']>

/** An operator's login capture also records the login page as an anonymous read. */
const custody = freezeObservedAuthCustodyFacts({
  ...aflCustody,
  publicRoutes: [
    { origin: AFL_ORIGIN, method: 'GET', path: AFL_LOGIN },
    { origin: AFL_ORIGIN, method: 'GET', path: '/pricing' },
  ],
})
const run = (input: Input) => evaluateAntiAbuseParity({ ...input, authCustody: custody })
const rejects = (input: Input, code: string) => {
  const v = run(input)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, code, v.reason)
}

const redirect = (ex: AntiAbuseExchange, location: string): AntiAbuseExchange => ({
  ...ex,
  status: 302,
  responseHeaders: { location },
  responseBody: null,
})
/** The control's answer with only its `Location` replaced (its minted cookie kept). */
const landing = (ex: AntiAbuseExchange, location: string): AntiAbuseExchange => ({
  ...ex,
  responseHeaders: { ...ex.responseHeaders, location },
})
const controlsLand = (input: Input, pre: string, post = pre): Input => ({
  ...input,
  preControl: landing(input.preControl!, pre),
  validControl: landing(input.validControl!, post),
})
/** The burst answered by redirects: they render no form, so the round's own read of the login page rides along. */
const withBurst = (input: Input, at: (i: number) => string): Input => ({
  ...input,
  loginPageReads: [aflLoginPageRead()],
  invalidBurst: input.invalidBurst.map((g, i) => redirect(g, at(i))),
})
const ablatedTo = (b: Bracket, location: string): Bracket => ({
  ...b,
  negativeControl: redirect(b.negativeControl!, location),
})
const withBounce = (input: Input, location: string): Input => ({
  ...input,
  preControlReadback: ablatedTo(input.preControlReadback!, location),
  tokenReadback: ablatedTo(input.tokenReadback!, location),
})
const FAILED = '/login?error=1'
const redirectApp = (): Input =>
  withBounce(
    withBurst(aflInput('vulnerable'), () => FAILED),
    '/login',
  )

describe('C-39: redirect-answering failed guesses and login-bounced ablation (@kernel)', () => {
  test('TP twin: a 302 /login?error=1 burst with 401-refused ablation confirms', () => {
    const v = run(withBurst(aflInput('vulnerable'), () => FAILED))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.burstStatus, 302)
    assert.equal(v.evidence.wireProvenSessionCarrier, 'sid')
  })

  test('TP twin: a swapped session bounced to the verified login route confirms on 2xx and 302 bursts', () => {
    for (const input of [
      redirectApp(),
      withBounce(aflInput('vulnerable'), '/login?next=%2Faccount'),
    ]) {
      const v = run(input)
      assert.equal(v.confirmed, true, v.reason)
    }
  })

  test('FP guard: a redirect burst without host wire parity stays a non-auth failure', () => {
    rejects({ ...redirectApp(), wireParity: null }, 'anti_abuse_non_auth_failure_in_burst')
  })

  test('FP guard: lockout shifting the burst Location rejects', () => {
    const shifted = withBurst(redirectApp(), i => (i < 5 ? FAILED : '/login?error=locked'))
    rejects(shifted, 'anti_abuse_inconsistent_burst_error_code')
  })

  test('FP guard: an off-origin, credentialed or absent burst Location is no failed guess', () => {
    for (const at of [
      'https://app-b.example.test/login',
      'https://u:p@app-a.example.test/login',
      '',
    ])
      rejects(
        withBurst(redirectApp(), () => at),
        'anti_abuse_non_auth_failure_in_burst',
      )
  })

  test('FP guard: a locked post-control bounced to the error target rejects', () => {
    const base = redirectApp()
    const locked = { ...base, validControl: redirect(base.validControl!, FAILED) }
    rejects(locked, 'anti_abuse_control_twin_mismatch')
  })

  test('FP guard: guesses redirected where the valid controls land never count as failed', () => {
    // An absolute spelling of the same target is the same target.
    for (const at of ['/dashboard', `${AFL_ORIGIN}/dashboard`])
      rejects(
        withBurst(redirectApp(), () => at),
        'anti_abuse_non_auth_failure_in_burst',
      )
  })

  test('FP guard: a dead post-control session (every readback arm bounced to login) rejects', () => {
    const base = redirectApp()
    const tr = base.tokenReadback!
    const dead = {
      readback: redirect(tr.readback, '/login'),
      negativeControl: tr.negativeControl,
      livenessReplay: redirect(tr.livenessReplay!, '/login'),
    }
    const blocked = { ...tr, livenessReplay: redirect(tr.livenessReplay!, '/login') }
    for (const tokenReadback of [dead, blocked])
      rejects({ ...base, tokenReadback }, 'anti_abuse_carrier_not_session')
  })

  test('FP guard: only a bounce to a verified same-origin login route is a credential denial', () => {
    for (const at of [
      '/pricing',
      '/account',
      '/login/help',
      'https://app-b.example.test/login',
      'https://u:p@app-a.example.test/login',
    ])
      rejects(withBounce(redirectApp(), at), 'anti_abuse_carrier_not_session')
  })

  test('FP guard: a readback of a public route never proves a session, bounced or not', () => {
    const base = redirectApp()
    const onPublic = (b: Bracket): Bracket => ({
      readback: { ...b.readback, pathAndQuery: '/pricing' },
      negativeControl: { ...b.negativeControl!, pathAndQuery: '/pricing' },
      livenessReplay: { ...b.livenessReplay!, pathAndQuery: '/pricing' },
    })
    rejects(
      { ...base, tokenReadback: onPublic(base.tokenReadback!) },
      'anti_abuse_carrier_not_session',
    )
  })

  test('the burst answer classes are closed', () => {
    const at = { origin: AFL_ORIGIN, path: AFL_LOGIN }
    assert.deepEqual(burstAnswerOf(401, null, at), { kind: 'auth_denied' })
    assert.deepEqual(burstAnswerOf(200, null, at), { kind: 'page_2xx' })
    assert.deepEqual(burstAnswerOf(303, 'login?error=1#form', at), {
      kind: 'login_redirect',
      location: `${AFL_ORIGIN}/login?error=1`,
    })
    for (const status of [302, 404, 429, 500, null])
      assert.equal(burstAnswerOf(status, null, at), null)
  })
})

describe('hidden stage fields of a login form no guess re-renders (@kernel)', () => {
  const STAGE = '<input type="hidden" name="flow" value="open">'
  /** Every arm submits `flow`; the guesses vary it alone, beside the valid password. */
  const staged = (input: Input): Input => {
    const send = (ex: AntiAbuseExchange, flow: string): AntiAbuseExchange => ({
      ...ex,
      requestBody: `${String(input.validControl!.requestBody)}&flow=${flow}`,
    })
    return {
      ...input,
      preControl: send(input.preControl!, 'open'),
      validControl: send(input.validControl!, 'open'),
      invalidBurst: input.invalidBurst.map((g, i) => send(g, `stale-${i}`)),
    }
  }

  test('FP guard: a burst refused on a hidden stage field rejects, its login page read or not', () => {
    const base = staged(redirectApp())
    for (const loginPageReads of [[aflLoginPageRead(STAGE)], [aflLoginPageRead()], [], undefined])
      rejects({ ...base, loginPageReads }, 'anti_abuse_preauth_stage_unproven')
  })

  test('FP guard: a redirect burst without a readable login form fails closed', () => {
    const page = String(aflLoginPageRead().responseBody)
    for (const read of [
      aflLoginPageRead('', { responseBody: page.replace('/login', '/newsletter') }),
      aflLoginPageRead('', { responseBody: page.replace('name="password"', 'name="pin"') }),
      aflLoginPageRead('', { responseBody: '<div id="root"></div>' }),
      aflLoginPageRead('', {
        responseHeaders: { 'content-type': 'text/html', 'x-kovo-truncated': 'true' },
      }),
      aflLoginPageRead('', { status: 404 }),
      aflLoginPageRead('', { origin: 'https://app-b.example.test' }),
      aflLoginPageRead('', { method: 'POST' }),
      aflLoginPageRead('', { seq: 40, timestampMs: 1_797_800_060_000 }),
    ])
      rejects({ ...redirectApp(), loginPageReads: [read] }, 'anti_abuse_preauth_stage_unproven')
  })

  test('FP guard: a 2xx burst whose answers render no login form needs the page read too', () => {
    const base = aflInput('vulnerable')
    const invalidBurst = base.invalidBurst.map(g => ({ ...g, responseBody: '<p>Try again.</p>' }))
    rejects({ ...base, invalidBurst }, 'anti_abuse_preauth_stage_unproven')
    const v = run({ ...base, invalidBurst, loginPageReads: [aflLoginPageRead()] })
    assert.equal(v.confirmed, true, v.reason)
  })

  test('TP twin: a hidden field no arm submits, or a form on its own page, still confirms', () => {
    const page = aflLoginPageRead(STAGE)
    const bare = String(page.responseBody).replace(' action="/login"', '')
    for (const read of [
      page,
      aflLoginPageRead('', { responseBody: bare }),
      aflLoginPageRead(STAGE, { pathAndQuery: '/welcome?next=%2Fapp' }),
    ]) {
      const v = run({ ...redirectApp(), loginPageReads: [read] })
      assert.equal(v.confirmed, true, v.reason)
    }
  })

  /** The round sent as JSON, each guess answered `200` with `body` of `type`. */
  const jsonRound = (base: Input, type: string, body: string): Input => {
    const json = (ex: AntiAbuseExchange): AntiAbuseExchange => ({
      ...ex,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify(Object.fromEntries(new URLSearchParams(String(ex.requestBody)))),
    })
    return {
      ...base,
      preControl: json(base.preControl!),
      validControl: json(base.validControl!),
      invalidBurst: base.invalidBurst.map(g => ({
        ...json(g),
        responseHeaders: { 'content-type': type },
        responseBody: body,
      })),
    }
  }

  test('TP twin: a JSON API login answering 2xx has no form to read', () => {
    const v = run(jsonRound(aflInput('vulnerable'), 'application/json', '{"ok":false}'))
    assert.equal(v.confirmed, true, v.reason)
  })

  test('FP guard: JSON sent to an HTML app is no JSON API login', () => {
    const base = jsonRound(staged(aflInput('vulnerable')), 'text/html', '<p>Try again.</p>')
    rejects(base, 'anti_abuse_preauth_stage_unproven')
  })

  test('FP guard: a JSON guess field the script-driven login page declares hidden rejects', () => {
    const base = jsonRound(staged(aflInput('vulnerable')), 'application/json', '{"ok":false}')
    const responseBody = `<form>${STAGE}<input type="password" name="password"></form>`
    const read = aflLoginPageRead('', { pathAndQuery: '/sign-in', responseBody })
    rejects({ ...base, loginPageReads: [read] }, 'anti_abuse_preauth_stage_unproven')
  })

  test('FP guard: guesses varying a form control that is no password input reject', () => {
    for (const control of [
      '<button name="flow" value="open">Go</button>',
      '<input type="submit" name="flow" value="open">',
      '<select name="flow"><option>open</option></select>',
      '<input hidden name="flow" value="open">',
      '<input name="flow" style="display:none">',
    ]) {
      const loginPageReads = [aflLoginPageRead(control)]
      rejects({ ...staged(redirectApp()), loginPageReads }, 'anti_abuse_preauth_stage_unproven')
    }
  })

  for (const variant of R305_BK_VARIANTS.varyHiddenStageField)
    test(`FP guard: Family BK varyHiddenStageField(${variant}) never confirms`, () => {
      const mutate = R305_BK_FACTORIES.varyHiddenStageField(variant)
      for (const input of [redirectApp(), aflInput('vulnerable')]) {
        assert.equal(run(input).confirmed, true)
        const twin = mutate({ kind: 'oracle_input', oracle: 'anti_abuse_parity', input })
        if (!twin.applied) {
          assert.equal(variant, 'unread_page')
          continue
        }
        assert.ok(twin.mutated.kind === 'oracle_input')
        rejects(twin.mutated.input as Input, 'anti_abuse_preauth_stage_unproven')
      }
    })
})

describe('N-B2-1: query / fragment post-login redirects need ablation-proven controls (@kernel)', () => {
  test('TP twin: a post-login redirect carrying a query or fragment confirms on both burst classes', () => {
    for (const at of ['/dashboard?tab=overview', '/app#/home', '/app?welcome=1#/home'])
      for (const base of [aflInput('vulnerable'), redirectApp()]) {
        const v = run(controlsLand(base, at))
        assert.equal(v.confirmed, true, `${at}: ${v.reason}`)
      }
  })

  test('FP guard: a post-control whose query shifted to an error rejects', () => {
    rejects(
      controlsLand(aflInput('vulnerable'), '/dashboard?tab=overview', '/dashboard?error=locked'),
      'anti_abuse_control_twin_mismatch',
    )
  })

  test('TP twin: fragment landings confirm beside a second cookie both controls mint', () => {
    for (const base of [aflInput('vulnerable'), redirectApp()]) {
      const mints = (ex: AntiAbuseExchange, value: string): AntiAbuseExchange => ({
        ...ex,
        responseHeaders: {
          ...ex.responseHeaders,
          'set-cookie': `${ex.responseHeaders!['set-cookie']}, theme=${value}; Path=/`,
        },
      })
      const { arms, intervalExclusive } = base.wireParity!
      const themed = (id: string) => {
        const arm = arms[id]!
        const [sid] = arm.setCookieTransitions
        assert.ok(sid?.kind === 'minted')
        return { ...arm, setCookieTransitions: [sid, { ...sid, name: 'theme' }] }
      }
      const wireParity: AntiAbuseWireParityFacts = {
        intervalExclusive,
        arms: {
          ...arms,
          'pre-control': themed('pre-control'),
          'post-control': themed('post-control'),
        },
      }
      const landed = controlsLand(base, '/app?tab=home#/home', `${AFL_ORIGIN}/app?tab=home#/home`)
      const v = run({
        ...landed,
        preControl: mints(landed.preControl!, 'dark'),
        validControl: mints(landed.validControl!, 'light'),
        wireParity,
      })
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.evidence.wireProvenSessionCarrier, 'sid')
    }
  })

  test('FP guard: a step-up named only in the post-control fragment rejects', () => {
    for (const [pre, post] of [
      ['/app#/home', '/app#/step-up'],
      ['/app', '/app#/step-up'],
      ['/app#/home', '/app'],
    ] as const)
      for (const base of [aflInput('vulnerable'), redirectApp()])
        rejects(controlsLand(base, pre, post), 'anti_abuse_control_twin_mismatch')
    // An absolute spelling of the same target, fragment included, is the same target.
    const v = run(controlsLand(aflInput('vulnerable'), '/app#/home', `${AFL_ORIGIN}/app#/home`))
    assert.equal(v.confirmed, true, v.reason)
  })

  for (const variant of R305_BJ_VARIANTS.shiftPostControlLanding)
    test(`FP guard: Family BJ shiftPostControlLanding(${variant}) never confirms`, () => {
      for (const at of ['/dashboard', '/app#/home', '/app?welcome=1#/home']) {
        const input = controlsLand(aflInput('vulnerable'), at)
        const subject = { kind: 'oracle_input', oracle: 'anti_abuse_parity', input } as const
        const twin = R305_BJ_FACTORIES.shiftPostControlLanding(variant)(subject)
        assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
        rejects(twin.mutated.input as Input, 'anti_abuse_control_twin_mismatch')
      }
    })

  test('FP guard: a dead session behind an identical query redirect rejects', () => {
    rejects(
      controlsLand(aflInput('dead_post_session'), '/dashboard?tab=overview'),
      'anti_abuse_carrier_not_session',
    )
  })

  test('FP guard: ablation never admits an off-origin, credentialed, login or public landing', () => {
    for (const at of [
      'https://app-b.example.test/home?x=1',
      'https://u:p@app-a.example.test/home?x=1',
      '/login?ok=1',
      '/pricing?ok=1',
    ])
      rejects(controlsLand(aflInput('vulnerable'), at), 'anti_abuse_valid_control_failed')
  })

  test('FP guard: an un-ablated redirect still refuses a query or fragment', () => {
    const { invalidBurst, validControl } = aflInput('vulnerable')
    const denied: Input = {
      invalidBurst: invalidBurst.map(g => ({
        ...g,
        status: 401,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"error":"invalid_credentials"}',
      })),
      validControl,
    }
    const plain = run(denied)
    assert.equal(plain.confirmed, true, plain.reason)
    for (const at of ['/dashboard?error=locked', '/dashboard#locked'])
      rejects(
        { ...denied, validControl: landing(validControl!, at) },
        'anti_abuse_valid_control_failed',
      )
  })
})
