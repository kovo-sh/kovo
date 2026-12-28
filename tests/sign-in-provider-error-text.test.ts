/**
 * What an app or its identity provider says in an error answer, as `kovo persona test` shows it: the fields of the published
 * error forms by name, and in any other JSON answer its own short texts, whatever they are called. A secret, a typed value,
 * a token or a stack trace is never among them.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signInErrorResponses } from '../src/server/boundary/auth/login-observation.ts'

const APP = 'http://app-a-web:3000'
const EMAIL = 'ada@app-a.test'
const PASSWORD = 'error text pass 51'

/** The codes and message shown for an error answer with this body. */
function shown(body: unknown, account = EMAIL): [readonly string[], string | null] {
  const [answer] = signInErrorResponses({
    exchanges: [
      {
        ...{ method: 'POST', url: `${APP}/api/login`, status: 401, responseHeaders: {} },
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: { kind: 'text', text: JSON.stringify({ email: account, password: PASSWORD }) },
        responseBody: JSON.stringify(body),
      },
    ],
    typed: [account, PASSWORD],
    responderOf: () => 'app',
    secrets: [PASSWORD],
  })
  assert.ok(answer && answer.responder !== 'kovo_proxy')
  return [answer.codes, answer.message]
}

describe('a published error form is read by its own fields', () => {
  test('OAuth 2.0 (RFC 6749): nothing beside `error` and `error_description` is shown', () => {
    const oauth = {
      error: 'mfa_required',
      error_description: 'Multifactor authentication required',
    }
    const words = [['mfa_required'], 'Multifactor authentication required']
    assert.deepEqual(shown(oauth), words)
    assert.deepEqual(shown({ ...oauth, mfa_token: 'abcdef', hint: 'Some other text' }), words)
  })

  test('problem details (RFC 9457): `detail` before `title`, and no extension member', () => {
    const problem = { type: 'about:blank', title: 'Unauthorized', status: 401 }
    assert.deepEqual(shown(problem), [[], 'Unauthorized'])
    const detailed = { ...problem, detail: 'The account is locked.', trace: 'some internal text' }
    assert.deepEqual(shown(detailed), [[], 'The account is locked.'])
  })
})

describe('any other JSON answer shows its own short texts, whatever their names', () => {
  const cases: ReadonlyArray<[string, unknown, [readonly string[], string | null]]> = [
    [
      "Supabase Auth's `error_code` and `msg`",
      { code: 400, error_code: 'invalid_credentials', msg: 'Invalid login credentials' },
      [['400', 'invalid_credentials'], 'Invalid login credentials'],
    ],
    [
      'names nobody uses',
      { blorp: 'account_locked', fnord: 'Your account is locked', zap: 'Ask an admin' },
      [['account_locked'], 'Your account is locked; Ask an admin'],
    ],
    [
      'a list of texts',
      { non_field_errors: ['Unable to log in with provided credentials.'] },
      [[], 'Unable to log in with provided credentials.'],
    ],
    [
      'texts one object further in',
      { ok: false, result: { why: 'Wrong password', what: 'bad_login' } },
      [['bad_login'], 'Wrong password'],
    ],
  ]
  for (const [name, body, words] of cases)
    test(name, () => {
      assert.deepEqual(shown(body), words)
    })

  test('a typed value and a secret in them are hidden, and a text that is nothing else is left out', () => {
    const [codes, message] = shown({
      ...{ who: `No account for ${EMAIL} here`, echo: PASSWORD, name: EMAIL },
      why: `Password ${PASSWORD} is wrong`,
    })
    assert.deepEqual(codes, [])
    assert.equal(message, 'No account for [redacted] here; Password [redacted] is wrong')
  })

  test('a username that is a word of a code leaves the code whole', () => {
    const body = { code: 'user_not_found', who: 'user', message: 'No user here' }
    assert.deepEqual(shown(body, 'user'), [['user_not_found'], 'No [redacted] here'])
  })

  test('a token, an id, a credential, a page and a stack trace are no words of the app', () => {
    const body = {
      ...{ session: 'eyJhbGciOiJIUzI1NiJ9.e30.x1', id: '0190b5c2-7a51-7c3e', at: '2026-12-28' },
      ...{ auth: 'Bearer q7Zx81Lm02Vt93Kd5Rw4', page: '<p>Some page here</p>', path: '/api/login' },
      stack: 'Error: no such user\n    at login (/app/server.js:1:1)',
    }
    assert.deepEqual(shown(body), [[], null])
    assert.deepEqual(shown({ ...body, why: 'No such user' }), [[], 'No such user'])
  })
})
