// The way of a browser through a sign-in: from the app to `/user_management/authorize`, to the page that takes the account's proof,
// and back to the app with a code. A request that is not in order ends on a page and never leads anywhere.
import { seal, unseal } from '../lab-sign-in/sealed.mjs'
import { proofOf, redirectTo, refusalPage, SIGN_IN_PATH, signInPage } from './page.mjs'
import { CODE_MS } from './sessions.mjs'
import { isSameText, newNumber, newSecret } from './store.mjs'

/**
 * @typedef {{ id: string, clientId: string, redirectUri: string, state: string | null, codeChallenge: string | null,
 *   organizationId: string | null }} SignInRequest what the address of the sign-in page carries, sealed
 */

/** What this service reads of a request. The others (`login_hint`, `prompt`, ...) change nothing: nobody signs in without a proof. */
const READ = [
  'client_id',
  'redirect_uri',
  'response_type',
  'state',
  'code_challenge',
  'code_challenge_method',
  'organization_id',
  'provider',
  'connection_id',
  'invitation_token',
]
const PURPOSE = 'sign-in'

/** @param {{ settings: import('./settings.mjs').Settings, store: import('./store.mjs').Store, now: () => number }} lab */
export function createSignIn({ settings, store, now }) {
  const origin = `https://${settings.host}`
  const sealKey = Buffer.from(store.data().sealKey, 'base64url')

  /**
   * What is wrong with a request, as a code and a sentence; null: nothing.
   * @param {URLSearchParams} query @returns {[string, string] | null}
   */
  function problemOf(query) {
    const twice = READ.find(name => query.getAll(name).length > 1)
    if (twice !== undefined) return ['parameter_twice', `The request names ${twice} more than once.`]
    if (query.get('client_id') !== settings.clientId)
      return ['client_unknown', `The client_id of the request is not the one of this lab, ${settings.clientId}.`]
    if (!settings.redirectUris.includes(query.get('redirect_uri') ?? ''))
      return [
        'redirect_uri_not_registered',
        `The redirect_uri of the request is not registered, by its exact text. Registered: ${settings.redirectUris.join(', ') || 'none'}.`,
      ]
    if (query.get('response_type') !== 'code') return ['response_type', 'The response_type of the request must be code.']
    const challenge = query.get('code_challenge')
    const method = query.get('code_challenge_method')
    if (method !== null && method !== 'S256') return ['code_challenge_method', 'The code_challenge_method of the request must be S256.']
    if ((challenge === null) !== (method === null))
      return ['code_challenge', 'A request with a code_challenge needs a code_challenge_method, and the other way round.']
    // The base64url text of a SHA-256: no verifier could ever match anything else.
    if (challenge !== null && !/^[\w-]{43}$/.test(challenge))
      return ['code_challenge', 'The code_challenge of the request is no S256 challenge.']
    if (query.has('invitation_token')) return ['invitation_not_offered', 'This lab has no invitations.']
    const provider = query.get('provider')
    if (query.has('connection_id') || (provider !== null && provider !== 'authkit'))
      return ['provider_not_offered', 'This lab signs in with provider=authkit alone: it has no connection and no other provider.']
    if (query.has('organization_id') && provider === null)
      return [
        'provider_missing',
        'An organization_id without provider=authkit asks for single sign-on, and no organization of this lab has a connection for it.',
      ]
    return null
  }

  return {
    /** `GET /user_management/authorize`. @param {URLSearchParams} query */
    authorize(query) {
      const problem = problemOf(query)
      if (problem !== null) return refusalPage(400, ...problem)
      /** @type {SignInRequest} */
      const asked = {
        id: newNumber(),
        clientId: settings.clientId,
        redirectUri: String(query.get('redirect_uri')),
        state: query.get('state'),
        codeChallenge: query.get('code_challenge'),
        organizationId: query.get('organization_id'),
      }
      return redirectTo(`${SIGN_IN_PATH}?${new URLSearchParams({ request: seal(sealKey, PURPOSE, asked) })}`)
    },

    /** The sign-in page. @param {URLSearchParams} query @param {URLSearchParams | null} form what the page's own form sent */
    answer(query, form) {
      const request = query.get('request') ?? ''
      /** @type {SignInRequest | null} */
      const asked = unseal(sealKey, PURPOSE, request)
      // The settings may have changed since the request was sealed.
      const isOpen =
        asked !== null &&
        asked.clientId === settings.clientId &&
        settings.redirectUris.includes(asked.redirectUri) &&
        !store.data().answeredRequests.includes(asked.id)
      if (!isOpen) return refusalPage(400, 'request_not_open', 'This sign-in link is not valid any more. Start again from the app.')
      if (form === null) return signInPage()

      // An address names its account in any capitals; the proof is made with the ones that were typed.
      const typed = form.get('account') ?? ''
      const account = store.data().accounts.find(({ email }) => email.toLowerCase() === typed.toLowerCase())
      const password = account?.password ?? null
      if (account === undefined || password === null || !isSameText(form.get('proof'), proofOf(password, { origin, request }, typed)))
        return refusalPage(403, 'proof_wrong', 'No lab test account with this email and password.')
      // WorkOS mails a code first, and gives a session only for that.
      if (!account.emailVerified)
        return refusalPage(403, 'email_not_verified', "The account's email address is not verified. Set email_verified on it.")

      const active = store.data().memberships.filter(({ userId, status }) => userId === account.id && status === 'active')
      const organizationId = asked.organizationId ?? active[0]?.organizationId ?? null
      if (organizationId !== null && !active.some(own => own.organizationId === organizationId))
        return refusalPage(403, 'organization_not_own', 'The account is no active member of the organization that the app asked for.')

      const code = newSecret()
      const signedInAt = now()
      store.change(draft => {
        draft.answeredRequests.push(asked.id)
        draft.codes = draft.codes.filter(open => signedInAt - open.signedInAt < CODE_MS)
        draft.codes.push({
          code,
          clientId: asked.clientId,
          userId: account.id,
          organizationId,
          signedInAt,
          codeChallenge: asked.codeChallenge,
        })
      })
      const back = new URL(asked.redirectUri)
      back.searchParams.set('code', code)
      if (asked.state !== null) back.searchParams.set('state', asked.state)
      return redirectTo(back.href)
    },
  }
}
