// The steps WorkOS puts between the proof of an account and its session: to confirm the address (`codes.mjs`) and to choose an
// organization. Each refusal that asks for one brings a token, which fits that step alone and is used up with it. No document names
// an end for such a token, so it has none.
import { failed, Refusal, refused, required, userOf } from './sessions.mjs'
import { newSecret } from './store.mjs'

/**
 * @typedef {import('./store.mjs').Account} Account
 * @typedef {import('./store.mjs').Data} Data
 * @typedef {import('./store.mjs').Method} Method
 * @typedef {import('./sessions.mjs').Proven} Proven
 */

/** What could come with a proof and would change whose session it is or where, so that leaving it out unsaid would mislead the app. */
const NOT_TAKEN = ['link_authorization_code', 'pending_authentication_token']

/** @param {Record<string, unknown>} asked the fields of a grant that begins a sign-in */
export function assertNoMore(asked) {
  if ((asked.invitation_token ?? null) !== null) throw refused('invitation_invalid', 'This lab has no invitations.')
  const other = NOT_TAKEN.find(name => (asked[name] ?? null) !== null)
  if (other !== undefined) throw failed(422, `not_in_the_lab ${other}`, `The Kovo lab takes no ${other} with this grant.`)
}

/** @param {{ settings: import('./settings.mjs').Settings, store: import('./store.mjs').Store }} lab */
export function createSteps({ settings, store }) {
  const { clientId } = settings

  /**
   * Ask for a step. @param {import('./store.mjs').StepName} name @param {Account} account @param {Method} method
   * @param {(draft: Data) => void} edit what else changes with it @returns {string} its token
   */
  function begin(name, account, method, edit) {
    const token = `pending_${newSecret()}`
    store.change(draft => {
      edit(draft)
      draft.steps.push({ token, clientId, userId: account.id, name, method })
    })
    return token
  }

  /**
   * The account that a token stands for. One of another step is refused, and stays good for its own.
   * @param {string} token @param {import('./store.mjs').StepName} name
   */
  function take(token, name) {
    const step = store.data().steps.find(own => own.token === token && own.clientId === clientId)
    const account = store.data().accounts.find(({ id }) => id === step?.userId)
    if (step === undefined || account === undefined)
      throw failed(400, 'invalid_pending_authentication_token', 'Invalid pending authentication token')
    if (step.name !== name)
      // WorkOS's answer has no `code`.
      throw new Refusal(400, 'pending_authentication_reason_mismatch', {
        message: 'The pending_authentication_token is not valid for this request.',
      })
    const spend = (/** @type {Data} */ draft) => {
      draft.steps = draft.steps.filter(own => own.token !== token)
    }
    return { account, method: step.method, spend }
  }

  /**
   * The end of a proof: a session, in the one organization of the account or in none, or the question which of them.
   * @param {Account} account @param {Method} method @param {(draft: Data) => void} spend @returns {Proven}
   */
  function finish(account, method, spend) {
    const { memberships, organizations } = store.data()
    const own = memberships.filter(({ userId, status }) => userId === account.id && status === 'active')
    if (own.length < 2) return { userId: account.id, organizationId: own[0]?.organizationId ?? null, method, spend }
    const token = begin('OrganizationSelection', account, method, spend)
    const user = store.data().accounts.find(({ id }) => id === account.id) ?? account
    throw failed(403, 'organization_selection_required', 'The user must choose an organization to finish their authentication.', {
      pending_authentication_token: token,
      organizations: organizations
        .filter(({ id }) => own.some(({ organizationId }) => organizationId === id))
        .map(({ id, name }) => ({ id, name })),
      user: userOf(user),
    })
  }

  return {
    begin,
    take,
    finish,
    /** The grant of the second step. A wrong choice leaves the token for a right one. @param {Record<string, unknown>} asked @returns {Proven} */
    chooseOrganization(asked) {
      const organizationId = required(asked, 'organization_id')
      const { account, method, spend } = take(required(asked, 'pending_authentication_token'), 'OrganizationSelection')
      if (!store.data().organizations.some(({ id }) => id === organizationId))
        throw failed(404, 'entity_not_found', 'Organization not found.')
      if (store.activeMembership(account.id, organizationId) === null)
        throw failed(400, 'organization_membership_not_found', 'The user is not an active member of the selected organization')
      return { userId: account.id, organizationId, method, spend }
    },
  }
}

/** @typedef {ReturnType<typeof createSteps>} Steps */
