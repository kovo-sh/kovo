/**
 * Every cause of a failed sign-in, one row each: what the sign-in saw, the kind the server chooses for it, the server's
 * message and the advice of `kovo persona test`. A kind without a row does not compile, and neither does one that the server or
 * the CLI has no words for.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  createSignInBlockRecorder,
  failedWindowsNote,
} from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import {
  pageErrorOf,
  subtleMissedAt,
  type SignInFacts,
} from '../src/server/boundary/auth/sign-in-cause.ts'
import { pageLoadOf } from '../src/server/boundary/auth/sign-in-observation.ts'
import type {
  SignInBlockedRequest,
  SignInCause,
  SignInResponderError,
  SignInUnansweredRequest,
} from '../src/server/boundary/auth/sign-in-seen.ts'
import { serverSays, signInFacts } from './helpers/sign-in-cause.ts'

const ROOT = resolve(import.meta.dirname, '..')
const AUTH = 'src/server/boundary/auth'
const CLI = 'packages/cli/src/persona-sign-in-observed.mjs'
const cli: any = await import(pathToFileURL(join(ROOT, CLI)).href)

const APP = 'http://app-a-web:3000'
const CDN = 'https://cdn.example.test'
const AGAIN = 'kovo persona test ada --project project-1'
const REMOVE = 'kovo persona remove ada --project project-1'

const told = (code: 'AUTH_FAILED' | 'INVALID_CREDENTIALS' | 'MFA_REQUIRED' | 'ORIGIN_REFUSED') =>
  ({ kind: 'told', ended: 'on_the_way', code, message: `It stopped as ${code}.` }) as const
const blocked = (over: Partial<SignInBlockedRequest>): SignInBlockedRequest => ({
  ...{ method: 'POST', resourceType: 'fetch', url: `${APP}/api/session` },
  ...{ code: 'scope_denied', reason: 'why' },
  ...{ needed: true, refusedBy: 'kovo', overHttps: false, ledNowhere: false },
  ...over,
})
const SCRIPT = blocked({
  ...{ resourceType: 'script', url: `${CDN}/sdk.js`, needed: false, refusedBy: 'origin_limit' },
})
const refusal = (over: Partial<SignInResponderError> = {}): SignInResponderError => ({
  ...{ responder: 'app', method: 'POST', url: `${APP}/api/login`, status: 401 },
  ...{ codes: [], message: 'Wrong password' },
  ...over,
})
const UNANSWERED: SignInUnansweredRequest = {
  ...{ responder: 'kovo_proxy', askedOf: 'app', method: 'POST', url: `${APP}/api/login` },
  ...{ status: 502, why: 'connection_reset' },
}
const LIMITED = {
  message: 'The app is rate limiting Kovo.',
  retryAfterSec: 60,
  stoppedSignIn: true,
}
/** Firebase took the password, and the app answered the token of it with an error. */
const ACCEPTED = {
  service: 'Firebase',
  answer: refusal({ url: `${APP}/api/session`, message: 'Token has no email' }),
} as const
const HAD_IT = { kind: 'secret_answered' } as const
/** The password form of the app stayed on its page. */
const STAYED = { step: 'completion', stop: told('INVALID_CREDENTIALS'), secret: HAD_IT } as const

interface Row {
  readonly seen: Partial<SignInFacts>
  readonly code: string
  readonly message: RegExp
  /** The first advice and its command; null when the outcome's own advice applies. */
  readonly advice: readonly [RegExp, string | null] | null
}

const ROWS: { readonly [Kind in SignInCause['kind']]: Row } = {
  app_not_running: {
    seen: {
      ...{ opening: { kind: 'failed' }, inputs: null },
      notRunning: { reason: 'lab_app_not_running', origin: APP, observed: 'host_unresolved' },
    },
    code: 'AUTH_FAILED',
    message: /^The lab app at http:\/\/app-a-web:3000 is not running/,
    advice: [/^Restore the lab app at http:\/\/app-a-web:3000/, 'kovo setup'],
  },
  page_unanswered: {
    seen: {
      step: 'provider_control',
      opening: {
        ...{ kind: 'unanswered', status: 502 },
        navigation: { url: new URL(`${APP}/login`), observed: 'connection_reset' },
      },
    },
    code: 'AUTH_FAILED',
    message: /^The app closed the connection before it answered GET/,
    advice: [/^The sign-in page did not load.*The account is not the problem$/, AGAIN],
  },
  network_changed: {
    seen: {
      ...{ ...STAYED, networkChanged: true, errorResponses: [refusal()] },
      blockedRequests: [blocked({ refusedBy: 'write_gate' })],
    },
    code: 'AUTH_FAILED',
    message: /^The network of this computer changed during the sign-in .* Try again\.$/,
    advice: [/^The network of this computer changed .*secret and --login-url are not/, AGAIN],
  },
  page_unreadable: {
    seen: { inputs: null, stop: { kind: 'browser_error', message: 'Target closed' } },
    code: 'AUTH_FAILED',
    message: /failed at step open_sign_in on .*Target closed$/,
    advice: [/closed before Kovo could read the page/, 'kovo doctor'],
  },
  address_refused: {
    seen: { step: 'completion', stop: told('ORIGIN_REFUSED') },
    code: 'ORIGIN_REFUSED',
    message: /^It stopped as ORIGIN_REFUSED\.$/,
    advice: null,
  },
  rate_limited: {
    seen: { ...STAYED, limited: LIMITED, errorResponses: [refusal({ status: 429 })] },
    code: 'RATE_LIMITED',
    message: /^The app is rate limiting Kovo\.$/,
    advice: null,
  },
  origin_not_allowed: {
    seen: {
      ...{ step: 'completion', stop: told('INVALID_CREDENTIALS') },
      blockedRequests: [blocked({ url: 'https://id.example.test/in', refusedBy: 'origin_limit' })],
    },
    code: 'AUTH_FAILED',
    message:
      /^Kovo did not let .* the credentials to https:\/\/id\.example\.test\/in .*never got them/,
    advice: [
      /^The secret is not the problem: .*another --origin https:\/\/id\.example\.test$/,
      REMOVE,
    ],
  },
  redirect_not_allowed: {
    seen: {
      step: 'completion',
      blockedRequests: [
        blocked({
          ...{ url: 'https://id.example.test/in', refusedBy: 'redirect_address' },
          resourceType: 'document',
        }),
      ],
    },
    code: 'AUTH_FAILED',
    message:
      /^Kovo did not follow a redirect of the sign-in to https:\/\/id\.example\.test\/in .*It stopped/,
    advice: [/^A redirect of the sign-in page led to https:\/\/id\.example\.test,/, REMOVE],
  },
  write_refused: {
    seen: { step: 'completion', blockedRequests: [blocked({ refusedBy: 'write_gate' })] },
    code: 'AUTH_FAILED',
    message: /^Kovo blocked a request the sign-in page needs, \/api\/session \(why\)/,
    advice: [/^Kovo's own rule for what a sign-in page may send refused/, REMOVE],
  },
  refused_by_kovo: {
    seen: { showedNone: true, blockedRequests: [blocked({ needed: false })] },
    code: 'AUTH_FAILED',
    message:
      /^Kovo's sign-in browser refused 1 request the page sent before it showed .* It stopped/,
    advice: [/^Kovo itself refused what .*Update Kovo\./, 'kovo upgrade'],
  },
  code_step: {
    // The app says "a code is missing" with an error answer to the password: that is no refusal of it.
    seen: {
      ...{ step: 'one_time_code', stop: told('MFA_REQUIRED'), secret: HAD_IT },
      errorResponses: [refusal({ codes: ['mfa_required'] })],
    },
    code: 'MFA_REQUIRED',
    message: /^It stopped as MFA_REQUIRED\.$/,
    advice: [/^The app asked for a one-time code Kovo cannot answer/, REMOVE],
  },
  headers_unproven: {
    seen: {
      ...{ step: 'completion', secret: HAD_IT, errorResponses: [refusal()] },
      stop: { kind: 'headers_unproven', message: 'The headers proved nothing.' },
    },
    code: 'AUTH_FAILED',
    message: /^The headers proved nothing\.$/,
    advice: null,
  },
  request_unanswered: {
    seen: { ...STAYED, secret: { kind: 'nothing_sent' }, errorResponses: [refusal(), UNANSWERED] },
    code: 'AUTH_FAILED',
    message: /^The app closed the connection before it answered POST http:\S+\/api\/login\.$/,
    advice: [/^The app did not answer POST \/api\/login: it closed the connection first\./, AGAIN],
  },
  provider_refused_app: {
    seen: {
      ...{ step: 'provider_control', opening: { kind: 'answered', status: 400 } },
      providerRefusal: {
        answer: refusal({
          ...{
            responder: 'identity_provider',
            method: 'GET',
            url: 'http://mock-idp:8080/authorize',
          },
          ...{ status: 400, codes: ['invalid_client'], message: 'unknown client_id' },
        }),
        returnTo: null,
      },
      // The page is Kovo's own: what it lacks says nothing of the app.
      ...{ subtleAskedAt: APP, pageError: 'Broken' },
    },
    code: 'AUTH_FAILED',
    message: /HTTP 400 and said "invalid_client: unknown client_id"\.$/,
    advice: [/so do not change the account, .*wrong address or client id/, 'kovo lab boot --json'],
  },
  no_session_after_provider: {
    seen: { step: 'completion', stop: told('INVALID_CREDENTIALS'), provider: 'accepted' },
    code: 'AUTH_FAILED',
    message: /^It stopped/,
    advice: [/^The lab's sign-in provider accepted the account.*`kovo lab logs`/, AGAIN],
  },
  no_way_back_from_provider: {
    seen: {
      ...{ step: 'completion', stop: told('INVALID_CREDENTIALS'), secret: HAD_IT },
      whereabouts: { kind: 'at_provider', address: 'https://id.example.test/done' },
    },
    code: 'AUTH_FAILED',
    message:
      /^The account seems signed in at the identity provider.*no way back to the app.*https:\/\/id\.example\.test\/done/,
    advice: [
      /do not change the secret: .*https:\/\/id\.example\.test\/done and never came back/,
      AGAIN,
    ],
  },
  app_did_not_finish: {
    seen: {
      ...{ ...STAYED, accepted: ACCEPTED },
      blockedRequests: [
        blocked({
          ...{ url: 'https://firestore.googleapis.com/google.firestore.v1.Firestore/Listen' },
          ...{ needed: false, refusedBy: 'origin_limit' },
        }),
      ],
    },
    code: 'AUTH_FAILED',
    message:
      /^Firebase accepted the password, .*: it then refused the account\. To POST http:\S+\/api\/session, .* HTTP 401\. .*firestore\.googleapis/,
    advice: [
      /^Firebase accepted the password, so do not change .* the app answered POST \/api\/session with HTTP 401/,
      AGAIN,
    ],
  },
  no_account_at_provider: {
    seen: { step: 'identifier', stop: told('INVALID_CREDENTIALS'), provider: 'asked' },
    code: 'INVALID_CREDENTIALS',
    message: /^It stopped/,
    advice: [/^The lab's sign-in provider does not have this account.*`signIn\.accounts`/, REMOVE],
  },
  other_way_in: {
    seen: { ...STAYED, errorResponses: [refusal()], otherWayIn: 'http://mock-idp:8080' },
    code: 'INVALID_CREDENTIALS',
    message: /^It stopped/,
    advice: [
      /^If the account signs in through the provider, its secret is not the problem/,
      REMOVE,
    ],
  },
  sdk_outdated: {
    seen: { ...STAYED, errorResponses: [refusal({ codes: ['clerk_js_outdated'] })] },
    code: 'AUTH_FAILED',
    message:
      /^The Clerk library of the page \S+ is too old for this Clerk app, so nobody refused the account: .*clerk_js_outdated\)\.$/,
    advice: [/^The app's Clerk SDK is too old/, 'kovo lab vendor clerk --use test'],
  },
  error_answer: {
    seen: { ...STAYED, errorResponses: [refusal()] },
    code: 'INVALID_CREDENTIALS',
    message: /^It stopped/,
    advice: [/^The HTTP 401 is the app's answer to what Kovo typed/, AGAIN],
  },
  secret_not_judged: {
    seen: { ...STAYED, secret: { kind: 'nothing_sent' } },
    code: 'AUTH_FAILED',
    message: /saw no answer to a request that carried the password or code: the app refused nobody/,
    advice: null,
  },
  credentials_refused: {
    seen: STAYED,
    code: 'INVALID_CREDENTIALS',
    message: /^It stopped/,
    advice: null,
  },
  password_asked_again: {
    seen: { ...STAYED, passwordAskedAlone: true },
    code: 'AUTH_FAILED',
    message:
      /the app got the password together with the address, .* Either the password is wrong, or the app did not look at it/,
    advice: [/^Either the password is wrong, .* by hand: .*--login-url <absolute URL/, REMOVE],
  },
  no_form: {
    seen: { blockedRequests: [SCRIPT] },
    code: 'AUTH_FAILED',
    message:
      /^Kovo's sign-in browser blocked scripts of the page from cdn\.example\.test, .*It stopped/,
    advice: [/^The page asks for scripts from cdn\.example\.test,/, 'kovo lab boot --json'],
  },
  no_provider_control: {
    seen: { step: 'provider_control' },
    code: 'AUTH_FAILED',
    message: /^It stopped/,
    advice: [
      /^The sign-in page does not lead to the lab's sign-in provider: .*--login-url/,
      REMOVE,
    ],
  },
  no_secret_step: {
    seen: { step: 'identifier' },
    code: 'AUTH_FAILED',
    message: /^It stopped/,
    advice: [/^Kovo submitted the email\/username, but no password/, REMOVE],
  },
  mail_not_used: {
    seen: { step: 'one_time_code', codeTyped: true, mailed: true },
    code: 'AUTH_FAILED',
    message: /^It stopped/,
    advice: [/^See what the app mailed\./, 'kovo lab mail --json'],
  },
  mail_not_requested: {
    seen: {
      ...{
        step: 'mail',
        stop: { kind: 'mail_not_requested', message: 'Nobody asked for a mail.' },
      },
      // The app's word on a form without its password is no refusal of the account.
      errorResponses: [refusal()],
    },
    code: 'AUTH_FAILED',
    message: /^Nobody asked for a mail\.$/,
    advice: [/^Kovo sent no form that asks for a mail, .*--login-url/, REMOVE],
  },
  button_off: {
    seen: {
      step: 'identifier',
      stop: { kind: 'button_off', message: 'Its button "Go" stayed switched off.' },
      blockedRequests: [SCRIPT],
      // An answer to the address says nothing of a form that was never sent.
      errorResponses: [refusal()],
    },
    code: 'AUTH_FAILED',
    message: /Its button "Go" stayed switched off\./,
    advice: [/^The page asks for scripts from cdn\.example\.test,/, 'kovo lab boot --json'],
  },
  form_not_sent: {
    seen: {
      step: 'password',
      stop: { kind: 'form_not_sent', message: 'The page sent nothing.' },
      // Something else the page sent before the press may have carried the password, for all Kovo can read.
      secret: { kind: 'unseen', request: null },
    },
    code: 'AUTH_FAILED',
    message: /^The page sent nothing\.$/,
    advice: [/nobody refused the account and the secret is not the problem: open /, AGAIN],
  },
  unexplained: {
    seen: { step: 'password', stop: { kind: 'browser_error', message: 'Timeout' } },
    code: 'AUTH_FAILED',
    message: /failed at step password on .*: Timeout$/,
    advice: null,
  },
}

/** What `kovo persona test` advises for a server's answer to these facts. */
function advised(facts: SignInFacts, cause: unknown) {
  const { step, inputs, errorResponses, blockedRequests, notRunning, opening } = facts
  const sent = {
    ...{ step, inputs, errorResponses, blockedRequests, notRunning, ...pageLoadOf(opening) },
    ...{ url: `${APP}/login`, providerControl: facts.otherWayIn, cause },
  }
  const seen = cli.parseSignInObservation(JSON.parse(JSON.stringify(sent)))
  const update = cli.blockedByKovo(seen) ? { kind: 'unknown', command: 'kovo upgrade' } : null
  return { seen, fixes: cli.signInObservationFix(seen, ['ada'], 'project-1', update) }
}

describe('each cause of a failed sign-in', () => {
  for (const [kind, { seen, code, message, advice }] of Object.entries(ROWS))
    test(kind, () => {
      const facts = signInFacts(seen)
      const said = serverSays(facts)
      assert.equal(said.cause.kind, kind)
      assert.equal(said.code, code)
      assert.match(said.message, message)
      const { seen: read, fixes } = advised(facts, said.cause)
      assert.deepEqual(
        read.cause,
        JSON.parse(JSON.stringify(said.cause)),
        'the CLI reads all of it',
      )
      if (advice === null) return assert.equal(fixes, null)
      assert.match(fixes[0].text, advice[0])
      assert.equal(fixes[0].command, advice[1])
    })
})

describe('the order of the causes', () => {
  const kindOf = (seen: Partial<SignInFacts>) => serverSays(signInFacts(seen)).cause.kind

  test('an error answer shows that the sign-in got past what Kovo refused', () => {
    const errorResponses = [refusal()]
    assert.equal(kindOf({ ...STAYED, blockedRequests: [blocked({})] }), 'refused_by_kovo')
    assert.equal(
      kindOf({ ...STAYED, blockedRequests: [blocked({})], errorResponses }),
      'error_answer',
    )
  })

  test('a change of the network explains no refused address, no code Kovo lacks and no rate limit', () => {
    const [networkChanged, refused] = [true, blocked({ refusedBy: 'write_gate' })]
    assert.equal(kindOf({ networkChanged, blockedRequests: [refused] }), 'network_changed')
    const elsewhere = blocked({ refusedBy: 'origin_limit' })
    assert.equal(kindOf({ networkChanged, blockedRequests: [elsewhere] }), 'origin_not_allowed')
    assert.equal(kindOf({ networkChanged, stop: told('MFA_REQUIRED') }), 'code_step')
    assert.equal(kindOf({ networkChanged, limited: LIMITED }), 'rate_limited')
  })

  test('at a code step only a limit that turned the typed code away is one', () => {
    const errorResponses = [refusal({ status: 429 })]
    const at = { step: 'one_time_code', stop: told('MFA_REQUIRED'), errorResponses } as const
    const elsewhere = { ...LIMITED, stoppedSignIn: false }
    assert.equal(kindOf({ ...at, codeTyped: true, limited: LIMITED }), 'rate_limited')
    assert.equal(kindOf({ ...at, codeTyped: true, limited: elsewhere }), 'error_answer')
    for (const limited of [LIMITED, elsewhere])
      assert.equal(kindOf({ ...at, limited }), 'code_step')
  })

  test('a form Kovo could not act on asked for nothing, so no step is advised on', () => {
    const stop = { kind: 'covered', message: 'A window lay over it.' } as const
    for (const step of ['open_sign_in', 'identifier', 'password', 'one_time_code'] as const)
      assert.equal(kindOf({ step, stop }), 'unexplained')
  })

  test("a change in the lab's Firestore: one held back needs the seed, one without an answer is the reason by itself", () => {
    const url =
      'https://firestore.googleapis.com/v1/projects/app-a-lab/databases/(default)/documents:commit'
    const reason = 'this was for another document in teams; the page may be waiting for it'
    const held = blocked({ url, reason, refusedBy: 'write_gate' })
    const facts = signInFacts({ ...STAYED, accepted: ACCEPTED, blockedRequests: [held] })
    // The app got the token and refused it: that is told, whatever became of the change.
    assert.equal(kindOf({ ...facts }), 'app_did_not_finish')
    const waiting = signInFacts({ ...STAYED, blockedRequests: [held] })
    const said = serverSays(waiting)
    assert.equal(said.cause.kind, 'write_refused')
    assert.match(said.message, /likely reason why the sign-in did not finish: .* in teams;/)
    assert.match(said.message, /let the lab's seed make it\.$/)
    const [fix, ...more] = advised(waiting, said.cause).fixes
    assert.deepEqual([fix.command, more], ['kovo lab boot --force --json', []])
    assert.match(
      fix.text,
      /^Do not change the app, --login-url or the secret\. .*let the lab's seed/,
    )

    const stop = { kind: 'change_unanswered', message: 'The answer never came.' } as const
    const unanswered = serverSays(signInFacts({ ...STAYED, stop, accepted: ACCEPTED }))
    assert.deepEqual([unanswered.cause.kind, unanswered.code], ['unexplained', 'AUTH_FAILED'])
    assert.match(unanswered.message, /The answer never came\.$/)
  })

  test('a service that took the password goes before every word on the credentials', () => {
    const answer = (over: Partial<SignInResponderError>) => ({
      accepted: { ...ACCEPTED, answer: { ...ACCEPTED.answer, ...over } },
    })
    const none = { accepted: { ...ACCEPTED, answer: null } }
    for (const seen of [answer({}), answer({ status: 200 }), none]) {
      assert.equal(kindOf({ ...STAYED, ...seen }), 'app_did_not_finish')
      // Neither an error answer to the address alone, nor a provider's own form that was asked, is about the password now.
      assert.equal(
        kindOf({ ...STAYED, ...seen, errorResponses: [refusal()], provider: 'asked' }),
        'app_did_not_finish',
      )
      assert.equal(kindOf({ ...STAYED, ...seen, limited: LIMITED }), 'rate_limited')
      assert.equal(kindOf({ ...STAYED, ...seen, networkChanged: true }), 'network_changed')
    }
  })

  test('that nobody refused an accepted account is said only when the app answered no error to its token', () => {
    const said = (answer: SignInResponderError | null) =>
      serverSays(signInFacts({ ...STAYED, accepted: { ...ACCEPTED, answer } })).message
    const to = (status: number) => said(refusal({ url: `${APP}/api/session`, status }))
    for (const status of [401, 403])
      assert.match(to(status), /: it then refused the account\. To POST .* HTTP 40[13]\.$/)
    for (const status of [400, 404, 422, 500]) {
      assert.doesNotMatch(to(status), /refused/)
      assert.ok(to(status).endsWith(`the app answered HTTP ${status}.`), to(status))
    }
    for (const message of [to(200), said(null)])
      assert.match(message, /set no session\. Nobody refused the account\./)
  })

  test('what Kovo refused of an accepted sign-in is the cause, unless the app refused the one hand-off', () => {
    const blockedRequests = [blocked({ refusedBy: 'write_gate' })]
    const kind = (method: string, status: number) =>
      kindOf({
        ...{ ...STAYED, blockedRequests },
        accepted: { ...ACCEPTED, answer: { ...ACCEPTED.answer, method, status } },
      })
    assert.equal(kind('POST', 401), 'app_did_not_finish')
    assert.equal(kind('POST', 200), 'write_refused')
    // A page may read with a token that Kovo kept it from handing over.
    assert.equal(kind('GET', 401), 'write_refused')
    // A page that went blank after it is not one that lacks its form.
    const hiding = { showedNone: true, blockedRequests: [blocked({ needed: false })] }
    assert.equal(kindOf({ ...STAYED, ...hiding, accepted: ACCEPTED }), 'app_did_not_finish')
    assert.equal(kindOf({ ...STAYED, ...hiding }), 'refused_by_kovo')
  })

  test('headers that proved nothing are the cause unless the app answered an error to the token', () => {
    const stop = { kind: 'headers_unproven', message: 'No proof.' } as const
    const kind = (status: number) =>
      kindOf({
        ...{ step: 'completion', stop },
        accepted: { ...ACCEPTED, answer: { ...ACCEPTED.answer, status } },
      })
    assert.equal(kind(403), 'app_did_not_finish')
    assert.equal(kind(200), 'headers_unproven')
  })

  test('a token the app never answered for is a request without an answer', () => {
    assert.equal(
      kindOf({ ...STAYED, accepted: { service: 'Firebase', answer: UNANSWERED } }),
      'request_unanswered',
    )
  })

  test('a library the provider calls too old goes before any advice on the account', () => {
    const seen = { ...STAYED, errorResponses: [refusal({ codes: ['clerk_js_outdated'] })] }
    assert.equal(kindOf({ ...seen, otherWayIn: 'http://mock-idp:8080' }), 'sdk_outdated')
    assert.equal(kindOf({ ...seen, provider: 'asked' }), 'sdk_outdated')
  })

  test('a provider that still asks for something was not content with what Kovo typed', () => {
    const at = { kind: 'at_provider', address: 'https://id.example.test/in' } as const
    const asks = { identifier: false, password: false, oneTimeCode: false, ssoLink: false }
    for (const input of ['identifier', 'password', 'oneTimeCode'] as const)
      assert.equal(
        kindOf({ ...STAYED, whereabouts: at, inputs: { ...asks, [input]: true } }),
        'credentials_refused',
      )
    assert.equal(kindOf({ ...STAYED, whereabouts: at, inputs: null }), 'credentials_refused')
  })

  test('a password the app refused after a change of the network is a refusal', () => {
    const seen = { ...STAYED, networkChanged: true, refusedDespiteChange: true }
    assert.equal(kindOf(seen), 'credentials_refused')
    assert.equal(kindOf({ ...seen, errorResponses: [refusal()] }), 'error_answer')
  })

  test('a password asked for alone is still refused, taken or not judged when more is known of it', () => {
    const seen = { ...STAYED, passwordAskedAlone: true }
    assert.equal(kindOf({ ...seen, errorResponses: [refusal()] }), 'error_answer')
    assert.equal(kindOf({ ...seen, accepted: ACCEPTED }), 'app_did_not_finish')
    assert.equal(kindOf({ ...seen, otherWayIn: 'http://mock-idp:8080' }), 'other_way_in')
    assert.equal(kindOf({ ...seen, secret: { kind: 'nothing_sent' } }), 'secret_not_judged')
  })

  test('a refusal that stopped the sign-in goes before one the page may have waited for', () => {
    const hiding = blocked({ needed: false })
    const stopping = blocked({ refusedBy: 'write_gate' })
    assert.equal(kindOf({ showedNone: true, blockedRequests: [hiding, stopping] }), 'write_refused')
  })

  test('a page that did not load is that at every step that opens it, for any opening', () => {
    for (const step of ['open_sign_in', 'provider_control'] as const)
      for (const kind of ['failed', 'timed_out'] as const)
        assert.equal(kindOf({ step, opening: { kind } }), 'page_unanswered')
  })

  test('an error answer from before the password went out is told as that, and nobody refused the account', () => {
    const { cause, code, message } = serverSays(
      signInFacts({
        ...{ ...STAYED, secret: { kind: 'nothing_sent' } },
        errorResponses: [refusal({ status: 404 })],
      }),
    )
    assert.deepEqual([cause.kind, code], ['error_answer', 'AUTH_FAILED'])
    assert.match(
      message,
      /the app answered POST \S+\/api\/login with HTTP 404, and Kovo saw no answer/,
    )
    assert.doesNotMatch(message, /refused nobody/)
  })
})

test('a page that asked for `crypto.subtle` in vain is told so only where nothing else explains the failure', () => {
  const missed = (over: Partial<SignInFacts>) => {
    const facts = signInFacts({ subtleAskedAt: APP, pageError: 'Broken', ...over })
    const { cause } = serverSays(facts)
    // The page's own error counts there too, and also beside a script that the page lacks: it may name it.
    const isQuoted = pageErrorOf(cause, facts) !== null
    const lacks = facts.blockedRequests.length > 0
    assert.equal(
      isQuoted,
      lacks || subtleMissedAt(cause, { ...facts, subtleAskedAt: APP }) !== null,
    )
    return subtleMissedAt(cause, facts)
  }
  const unsent = { ...STAYED, secret: { kind: 'nothing_sent' } } as const
  const off = { step: 'password', stop: { kind: 'button_off', message: 'Off.' } } as const
  const took = { service: 'Firebase', answer: null }
  for (const seen of [{}, off, unsent, { ...STAYED, accepted: took }])
    assert.equal(missed(seen), APP, JSON.stringify(seen))
  assert.equal(missed({ subtleAskedAt: null }), null)
  for (const seen of [
    STAYED,
    { ...STAYED, accepted: ACCEPTED },
    { ...unsent, errorResponses: [refusal()] },
    { ...off, blockedRequests: [SCRIPT] },
    { opening: { kind: 'answered', status: 500 } },
    { step: 'password', stop: { kind: 'covered', message: 'A window.' } },
    { step: 'password', stop: { kind: 'browser_error', message: 'Closed.' } },
  ] as const)
    assert.equal(missed(seen), null, JSON.stringify(seen))
})

test('a cause of a newer server, and none of an older one, leaves the outcome its own advice', () => {
  for (const cause of [
    { kind: 'brand_new' },
    { kind: 'toString' },
    { kind: 'error_answer' },
    null,
  ]) {
    const { seen, fixes } = advised(signInFacts({}), cause)
    assert.deepEqual([seen.cause, fixes], [null, null])
  }
})

test('the record keeps every refusal of an attempt that led nowhere, whoever refused it', () => {
  const record = createSignInBlockRecorder()
  const announced = ['/api/a', '/api/b', '/api/c'].map(path => `${APP}${path}`)
  record.attach({
    on: (_event: string, listener: (request: unknown) => void) => {
      for (const url of announced) listener({ url: () => url, resourceType: () => 'fetch' })
    },
  } as unknown as Parameters<typeof record.attach>[0])
  const [proxied, routed, gated] = announced.map(url => new URL(url)) as [URL, URL, URL]
  const refuseAll = () => {
    record.onDenied({ url: proxied.href, origin: APP, code: 'scope_denied', reason: 'proxy' })
    record.onRefusedHop({
      ...{ url: routed, resourceType: 'fetch', reason: 'router', refusedBy: 'origin_limit' },
      ...{ carriesSecret: true, unresolvedNavigation: false, overHttps: false },
    })
    const redirect = { kind: 'redirect', refusedBy: 'kovo', overHttps: true } as const
    record.onRefusedWrite({ ...redirect, url: gated, reason: 'gate' })
  }
  const listed = () =>
    record.blockedRequests([]).map(({ reason, needed, ledNowhere }) => [reason, needed, ledNowhere])
  const ledNowhere = record.checkpoint()
  refuseAll()
  ledNowhere()
  record.openPage()({ kind: 'answered', status: 200 })
  assert.deepEqual(listed().sort(), [
    ['gate', false, true],
    ['proxy', false, true],
    ['router', false, true],
  ])
  const note = failedWindowsNote(record.failedWindows([]))
  for (const [at, reason] of [
    ['a', 'proxy'],
    ['b', 'router'],
    ['c', 'gate'],
  ])
    assert.ok(
      note.includes(`led to app-a-web:3000/api/${at}, but Kovo did not allow it (${reason})`),
    )
  // The same requests of the attempt that counts are what stopped it, and are listed once.
  refuseAll()
  assert.deepEqual(listed(), [
    ['router', true, false],
    ['proxy', true, false],
    ['gate', true, false],
  ])
  assert.equal(record.failedWindows([]).length, 0)
})

test('a kind that the server or the CLI has no words for breaks the build', t => {
  // The two modules that word a cause and the types they read, in a copy of their folders: whatever else they import is the
  // repository's own.
  const copy = mkdtempSync(join(tmpdir(), 'kovo-sign-in-causes-'))
  t.after(() => rmSync(copy, { recursive: true, force: true }))
  const seenTypes = `${AUTH}/sign-in-seen.ts`
  const copied = [seenTypes, `${AUTH}/sign-in-cause.ts`, `${AUTH}/sign-in-failure.ts`, CLI]
  for (const file of copied) {
    mkdirSync(dirname(join(copy, file)), { recursive: true })
    copyFileSync(join(ROOT, file), join(copy, file))
  }
  const config = join(copy, 'tsconfig.json')
  writeFileSync(
    config,
    JSON.stringify({
      extends: join(ROOT, 'packages/cli/tsconfig.json'),
      compilerOptions: { rootDirs: [copy, ROOT], typeRoots: [join(ROOT, 'node_modules/@types')] },
      include: [],
      files: [`${AUTH}/sign-in-failure.ts`, CLI],
    }),
  )
  const build = () => {
    const tsc = join(ROOT, 'node_modules/typescript/bin/tsc')
    return spawnSync(process.execPath, [tsc, '-p', config], { encoding: 'utf8' }).stdout
  }
  const errorsIn = (output: string, file: string) =>
    output.split('\n').filter(line => line.includes(`${file}(`))
  const words = ['sign-in-failure.ts', 'persona-sign-in-observed.mjs']
  const known = build()
  for (const file of words) assert.deepEqual(errorsIn(known, file), [], known)
  const types = readFileSync(join(copy, seenTypes), 'utf8')
  const grown = types.replace(
    'export type SignInCause =',
    "export type SignInCause =\n  | { readonly kind: 'brand_new' }",
  )
  assert.notEqual(grown, types)
  writeFileSync(join(copy, seenTypes), grown)
  const unknown = build()
  for (const file of words)
    assert.ok(
      errorsIn(unknown, file).some(line => /brand_new|never/.test(line)),
      `${file} compiles without words for a new kind:\n${unknown}`,
    )
})
