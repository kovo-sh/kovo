// Proof, at every boot of the lab, that this service lets the right ones in and nobody else. It runs in the service's own
// container (`docker exec`, `packages/cli/src/lab-sign-in-checks.mjs`), where the key is, so no key and no token leaves it. Each
// question goes the way the app's do: through the lab's gate, to WorkOS's host name, over the lab's certificate.
//
// An account of Kovo's own, made with the lab's key, signs in as a browser and an app's server do it, and at each step what is wrong
// is asked before what is right: a refusal proves something only where the right question then works. An organization of Kovo's own,
// without that account in it, is the foreign one: the app may have removed any other. Both go at the end with all they had, and what
// a stopped check left goes at the start.
// Start: `node check.mjs <settings.json>`, with `{ gate: { host, port }, caFile, timeoutMs }` on standard input. It prints one
// `Report` (`lab-sign-in/boot-check.mjs`) as JSON.
import { createHash, createPublicKey, randomBytes } from 'node:crypto'
import { readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { bootCheck, NotWorking, throughGate } from '../lab-sign-in/boot-check.mjs'
import { isObject, isSignedBy, readJwt } from '../lab-sign-in/jwt.mjs'
import { CHECK_ORGANIZATION, CHECK_ORGANIZATION_ID } from './organizations.mjs'
import { proofOf } from './page.mjs'
import { readSettings } from './settings.mjs'
import { CHECK_EMAIL, CHECK_ID } from './users.mjs'

/** How `authenticate` says no, where one word stands for several reasons. */
const SAYS = Object.freeze({
  code: 'The code has expired or is invalid.',
  verifier: 'Invalid code verifier.',
  key: 'Invalid client secret.',
  renewal: 'Invalid refresh token.',
})

/** The word an answer says no with, or its sentence when that is one of {@link SAYS}; never more of it. A page has none. */
const codeOf = (/** @type {import('../lab-sign-in/boot-check.mjs').Reply} */ { body }) => {
  if (!isObject(body)) return null
  const { error_description: sentence, error, code } = body
  const said = Object.values(SAYS).find(one => one === sentence) ?? error ?? code
  return typeof said === 'string' ? said : null
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, ask: import('../lab-sign-in/boot-check.mjs').Ask }} lab
 * @returns {Promise<import('../lab-sign-in/boot-check.mjs').Report>}
 */
export async function checkService({ settings, ask }) {
  const { host, clientId, apiKey } = settings
  const origin = `https://${host}`
  const madeUp = () => randomBytes(32).toString('base64url')
  const { expects, must, refuses, report } = bootCheck(codeOf)

  const get = (/** @type {string} */ path) =>
    ask({ host, method: 'GET', path, headers: {}, body: '' })
  const post = (/** @type {string} */ path, /** @type {object} */ body, headers = {}) =>
    ask({
      host,
      method: 'POST',
      path,
      headers: { ...headers, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
  const authenticate = (/** @type {object} */ fields) =>
    post('/user_management/authenticate', { client_id: clientId, ...fields })
  const renew = (/** @type {string} */ token, more = {}) =>
    authenticate({
      grant_type: 'refresh_token',
      refresh_token: token,
      client_secret: apiKey,
      ...more,
    })
  const makeAccount = (/** @type {string} */ password, /** @type {string} */ key) =>
    post(
      '/user_management/users',
      { email: CHECK_EMAIL, password, email_verified: true },
      { authorization: `Bearer ${key}` },
    )
  /** Where a browser is led. @param {string} tried @param {ReturnType<typeof get>} asked */
  const leadsTo = async (tried, asked) => {
    const { headers } = await expects(
      tried,
      asked,
      reply => reply.status === 302 && reply.headers.location !== undefined,
    )
    return new URL(String(headers.location), origin)
  }

  const remove = (/** @type {string} */ what, /** @type {string} */ path) =>
    expects(
      `the removal of Kovo's own ${what}`,
      ask({
        host,
        method: 'DELETE',
        path,
        headers: { authorization: `Bearer ${apiKey}` },
        body: '',
      }),
      reply =>
        [200, 202].includes(reply.status) ||
        (reply.status === 404 && codeOf(reply) === 'entity_not_found'),
    )
  const removeOwn = async () => {
    await remove('account', `/user_management/users/${CHECK_ID}`)
    await remove('organization', `/organizations/${CHECK_ORGANIZATION_ID}`)
  }

  /** Whether there may be something to remove. */
  let isMade = false

  async function askAll() {
    await removeOwn()
    const password = madeUp()
    isMade = true
    await refuses(
      "a call of the app's server with a made-up key",
      makeAccount(password, `sk_test_${madeUp()}`),
      401,
      'unauthorized',
    )
    const { id } = await must(
      "a call of the app's server with the lab's key",
      makeAccount(password, apiKey),
    )

    const verifier = madeUp()
    const [registered] = settings.redirectUris
    const authorize = (changes = {}) =>
      get(
        `/user_management/authorize?${new URLSearchParams({
          client_id: clientId,
          redirect_uri: registered,
          response_type: 'code',
          provider: 'authkit',
          code_challenge: createHash('sha256').update(verifier).digest('base64url'),
          code_challenge_method: 'S256',
          ...changes,
        })}`,
      )
    // The refusals of a browser are pages, which have no word.
    const onPage = /** @type {any} */ (null)
    await refuses(
      'a sign-in for an unknown client',
      authorize({ client_id: `client_${madeUp()}` }),
      400,
      onPage,
    )
    for (const [where, address] of [
      ['on another host', 'https://kovo-lab.invalid/callback'],
      ['that only begins like a registered one', `${registered}kovo`],
    ])
      await refuses(`a return address ${where}`, authorize({ redirect_uri: address }), 400, onPage)
    const page = await leadsTo("the way to the service's sign-in page", authorize())
    const request = String(page.searchParams.get('request'))
    const prove = (/** @type {string} */ withPassword) =>
      ask({
        host,
        method: 'POST',
        path: `${page.pathname}${page.search}`,
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          account: CHECK_EMAIL,
          proof: proofOf(withPassword, { origin, request }, CHECK_EMAIL),
        }).toString(),
      })
    await refuses('a wrong proof of an account', prove(madeUp()), 403, onPage)
    const back = await leadsTo('an account signing in', prove(password))

    const redeem = (/** @type {object} */ fields) =>
      authenticate({ grant_type: 'authorization_code', client_secret: apiKey, ...fields })
    const mine = { code: back.searchParams.get('code'), code_verifier: verifier }
    await refuses('a made-up code', redeem({ code: madeUp() }), 400, SAYS.code)
    await refuses(
      'a code with a wrong verifier',
      redeem({ ...mine, code_verifier: madeUp() }),
      400,
      SAYS.verifier,
    )
    await refuses(
      'a code with a made-up key',
      redeem({ ...mine, client_secret: `sk_test_${madeUp()}` }),
      400,
      SAYS.key,
    )
    const { access_token: token, refresh_token: renewal } = await must(
      "the exchange of an account's code",
      redeem(mine),
    )
    // With the code its challenge is gone, so its verifier fits nothing any more.
    await refuses('a code used twice', redeem(mine), 400, SAYS.verifier)

    // What the app's own server does with a token.
    const { keys } = await must('the published token keys', get(`/sso/jwks/${clientId}`))
    const jwt = readJwt(String(token))
    const key = Array.isArray(keys) ? keys.find(({ kid }) => kid === jwt?.header.kid) : undefined
    if (
      jwt === null ||
      key === undefined ||
      !isSignedBy(jwt, createPublicKey({ key, format: 'jwk' }))
    )
      throw new NotWorking(
        'the published token keys',
        'do not fit the token of a signed-in account',
      )
    if (jwt.claims.sub !== id)
      throw new NotWorking('the token of a signed-in account', 'is for another one')

    await refuses('a made-up renewal token', renew(madeUp()), 400, SAYS.renewal)
    const { id: organization } = await must(
      "a new organization of the app's server",
      post(
        '/organizations',
        { name: 'Kovo', external_id: CHECK_ORGANIZATION },
        { authorization: `Bearer ${apiKey}` },
      ),
    )
    await refuses(
      'a change to a foreign organization',
      renew(renewal, { organization_id: organization }),
      400,
      'organization_membership_not_found',
    )
    const { refresh_token: newest } = await must('the renewal of a session', renew(renewal))

    const signOut = `/user_management/sessions/logout?${new URLSearchParams({ session_id: String(jwt.claims.sid) })}`
    await leadsTo('the sign-out of an account', get(signOut))
    await refuses('a renewal after the sign-out', renew(newest), 400, SAYS.renewal)
  }

  return report(askAll, async () => {
    if (isMade) await removeOwn()
  })
}

if (
  process.argv[1] !== undefined &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const way = JSON.parse(readFileSync(0, 'utf8'))
  const report = await checkService({
    settings: readSettings(process.argv[2]),
    ask: throughGate(way),
  })
  console.log(JSON.stringify(report))
}
