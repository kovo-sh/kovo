/**
 * A password the app refused stays refused when the browser drops a request because the network of the computer changed. What
 * tells a refusal from a form that the change spoiled is the order of the app's answers and the browser's drops. The first
 * cases run the production sign-in in real Chromium in a network namespace of its own (skipped, with the reason, where there
 * is none); the others replay recorded orders through the production recorder.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createCustodyExchangeRecorder } from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { describeSignInFailure } from '../src/server/boundary/auth/sign-in-failure.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { ownNetworkGap, signInWhileNetworkChanges } from './helpers/changing-network.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'

const REFUSED = ['credentials_refused', 'error_answer']
const CHANGED = ['not_completed', 'network_changed']

const skip = ownNetworkGap() ?? (await chromiumGap()) ?? false
const LOST_AFTER = ['GET /login', 'POST /login']
test(
  'in Chromium, a refusal before the drop is told as refused, and a form the drop spoiled is not',
  {
    skip,
  },
  async t => {
    const [refused, spoiled] = await Promise.all([
      signInWhileNetworkChanges(t, 'password_refused_before_drop'),
      signInWhileNetworkChanges(t, 'token_dropped'),
    ])
    for (const [seen, told] of [
      [refused, REFUSED],
      [spoiled, CHANGED],
    ] as const) {
      assert.ok(seen.changed, 'the request met the change')
      assert.deepEqual(seen.asked, LOST_AFTER)
      assert.ok(seen.ended.kind === 'failed')
      assert.deepEqual([seen.ended.code, seen.ended.cause], told)
    }
  },
)

test(
  'in Chromium, a password the app took before the drop is not told as refused',
  {
    skip,
  },
  async t => {
    const { changed, asked, ended } = await signInWhileNetworkChanges(
      t,
      'password_taken_before_drop',
    )
    assert.ok(changed, 'the request met the change')
    assert.deepEqual(asked, LOST_AFTER)
    assert.ok(ended.kind === 'failed')
    assert.deepEqual([ended.code, ended.cause], CHANGED)
  },
)

const [EMAIL, PASSWORD] = ['ada@app-a.test', 'loopback-pass-1']
const LOGIN = 'http://app-a.test/login'
type Event =
  | { readonly kind: 'answer'; readonly status: number; readonly error?: string }
  /** `needed`: the page made the dropped request before it sent the password. */
  | { readonly kind: 'drop'; readonly needed: boolean }
const answer = (status: number, error?: string): Event => ({
  ...{ kind: 'answer', status },
  ...(error === undefined ? {} : { error }),
})
const DROP: Event = { kind: 'drop', needed: false }
const DROP_NEEDED: Event = { kind: 'drop', needed: true }

/** What the server says of a form that stayed on its page after `events`: each answer is one to the password. */
async function told(events: readonly Event[]): Promise<readonly (string | undefined)[]> {
  const recorder = createCustodyExchangeRecorder()
  for (const event of events) {
    if (event.kind === 'drop') recorder.onNetworkChange()
    else
      recorder.onResponse({
        url: () => LOGIN,
        status: () => event.status,
        headers: () => ({}),
        text: async () => JSON.stringify({ error: event.error }),
        request: () => ({
          method: () => 'POST',
          resourceType: () => 'fetch',
          headers: () => ({ 'content-type': 'application/json' }),
          postData: () => JSON.stringify({ email: EMAIL, password: PASSWORD }),
        }),
      })
  }
  const drops = events.filter(event => event.kind === 'drop')
  const hidden = { first: () => hidden, count: async () => 0 }
  const field = { kind: 'default', selector: 'input' }
  const error = await describeSignInFailure({
    stopped: {
      kind: 'threw',
      error: new PersonaAuthError('INVALID_CREDENTIALS', 'The form stayed.'),
    },
    page: { url: () => LOGIN, locator: () => hidden },
    ...{ step: 'completion', codeTyped: false, mailed: false, cover: null, policy: {} },
    pageError: null,
    observer: { settleCustody: () => recorder.settle() },
    blocks: {
      opening: () => ({ kind: 'answered', status: 200 }),
      provider: () => 'not_asked',
      blockedRequests: () => [],
      failedWindows: () => [],
    },
    ...{ typed: [EMAIL, PASSWORD], typedSecrets: [PASSWORD], account: EMAIL },
    networkChanged: drops.length > 0,
    droppedBeforeSecret: drops.some(({ needed }) => needed),
    ...{ responderOf: () => 'app', secretsIn: () => [] },
    providerSearch: { signIn: { vendorRoutes: { kind: 'none' }, idpOrigins: [] } },
    ...{ emailField: field, passwordField: field, validatedLoginUrl: LOGIN },
  } as unknown as Parameters<typeof describeSignInFailure>[0])
  return [error.kind, error.observation?.cause.kind]
}

test('the order of answers and drops says whether the app refused the password', async () => {
  for (const [what, events, says] of [
    ['refused, then a drop', [answer(403), DROP], REFUSED],
    ['refused, then two drops', [answer(403), DROP, DROP], REFUSED],
    ['refused while an earlier request was still under way', [answer(403), DROP_NEEDED], REFUSED],
    ['sent again after a drop, refused, then a drop', [DROP, answer(403), DROP], REFUSED],
    ['a spoiled form refused', [DROP_NEEDED, answer(403)], CHANGED],
    ['a spoiled form refused, then a drop', [DROP_NEEDED, answer(403), DROP], CHANGED],
    [
      'a spoiled form, but the answer names the password',
      [DROP_NEEDED, answer(400, 'password_incorrect'), DROP],
      REFUSED,
    ],
    ['taken, then a drop', [answer(200), DROP], CHANGED],
    ['refused, sent again and taken, then a drop', [answer(403), answer(200), DROP], CHANGED],
    ['the server failed, then a drop', [answer(503), DROP], CHANGED],
  ] as const)
    assert.deepEqual(await told(events), says, what)
})
