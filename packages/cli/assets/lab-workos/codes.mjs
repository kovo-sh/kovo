// The codes that travel by mail: Magic Auth, which signs in without a password, and the one that confirms an address. Both follow one
// rule: six digits, good for ten minutes and once, and only the newest of an account counts. After three wrong ones it is closed.
import { randomInt } from 'node:crypto'
import { addressIn } from './mail.mjs'
import { assertKey, CODE_MS, failed, fieldsOf, refused, required } from './sessions.mjs'
import { assertNoMore } from './steps.mjs'
import { isSameText, newNumber } from './store.mjs'

/**
 * @typedef {import('./store.mjs').Account} Account
 * @typedef {import('./store.mjs').Data} Data
 * @typedef {import('./store.mjs').MailedCode} MailedCode
 * @typedef {import('./store.mjs').MailedKind} MailedKind
 * @typedef {import('./sessions.mjs').Proven} Proven
 */

/** WorkOS's own number of wrong codes. */
const MISSES = 3
/** @type {Record<MailedKind, { subject: string, line: string }>} */
const MAILS = {
  magic_auth: { subject: 'Your sign-in code', line: 'Type this code to sign in:' },
  email_verification: { subject: 'Confirm your email address', line: 'Type this code to confirm your email address:' },
}

/** @param {MailedCode} mailed */
const codeOf = ({ id, kind, userId, email, code, createdAt }) => ({
  object: kind,
  id,
  user_id: userId,
  email,
  expires_at: new Date(createdAt + CODE_MS).toISOString(),
  code,
  created_at: new Date(createdAt).toISOString(),
  updated_at: new Date(createdAt).toISOString(),
})

/**
 * @param {{ settings: import('./settings.mjs').Settings, store: import('./store.mjs').Store, now: () => number,
 *   send: import('./mail.mjs').Send, steps: import('./steps.mjs').Steps }} lab
 */
export function createCodes({ settings, store, now, send, steps }) {
  /** @param {MailedKind} kind @param {Account} account @returns {MailedCode} */
  const newCode = (kind, { id, email }) => ({
    id: `${kind}_${newNumber()}`,
    kind,
    userId: id,
    email,
    code: String(randomInt(100_000, 1_000_000)),
    createdAt: now(),
    misses: 0,
    isUsed: false,
  })
  /** The new one takes the place of the one before. @param {Data} draft @param {MailedCode} mailed */
  const keep = (draft, mailed) => {
    draft.mailedCodes = draft.mailedCodes.filter(({ kind, userId }) => kind !== mailed.kind || userId !== mailed.userId)
    draft.mailedCodes.push(mailed)
  }
  /** @param {MailedCode} mailed */
  const mail = ({ kind, email, code }) => send(email, MAILS[kind].subject, [MAILS[kind].line, code, 'It is good for 10 minutes.'])

  /**
   * Hold a code against the newest one of the account. A right one is used up only with the change that this gives back.
   * @param {MailedKind} kind @param {Account} account @param {string} given @returns {(draft: Data) => void}
   */
  function check(kind, account, given) {
    const mailed = store.data().mailedCodes.find(own => own.kind === kind && own.userId === account.id && own.email === account.email)
    if (mailed === undefined) throw failed(404, 'entity_not_found', 'Authentication Factor not found.')
    /** @param {(own: MailedCode) => void} edit @returns {(draft: Data) => void} */
    const editing = edit => draft => draft.mailedCodes.filter(({ id }) => id === mailed.id).forEach(edit)
    if (mailed.isUsed) throw failed(400, 'one_time_code_previously_used', 'The one-time code was previously used.')
    if (mailed.misses >= MISSES) throw failed(400, 'one_time_code_too_many_attempts', 'The one-time code has had too many failed attempts.')
    if (now() - mailed.createdAt >= CODE_MS) throw failed(400, 'one_time_code_expired', 'The one-time code has expired.')
    if (!isSameText(given, mailed.code)) {
      store.change(editing(own => void own.misses++))
      throw failed(400, 'invalid_one_time_code', 'Invalid one-time code')
    }
    return editing(own => void (own.isUsed = true))
  }

  /** Whoever has the code has the mailbox. @param {Data} draft @param {string} userId */
  const confirm = (draft, userId) => {
    for (const account of draft.accounts) if (account.id === userId) account.emailVerified = true
  }

  return {
    /** `POST /user_management/magic_auth`. An address without an account gets one. @param {string} authorization @param {string} body @param {string} contentType */
    createMagicAuth(authorization, body, contentType) {
      assertKey(settings.apiKey, authorization)
      const asked = fieldsOf(body, contentType)
      if ((asked.invitation_token ?? null) !== null) throw refused('invitation_invalid', 'This lab has no invitations.')
      const email = addressIn(asked)
      const there = store.accountWith(email)
      /** @type {Account} */
      const account = there ?? {
        ...{ id: `user_${newNumber()}`, email, emailVerified: false, password: null },
        ...{ firstName: null, lastName: null, createdAt: now(), lastSignInAt: null },
      }
      const mailed = newCode('magic_auth', account)
      store.change(draft => {
        if (there === null) draft.accounts.push(account)
        keep(draft, mailed)
      })
      mail(mailed)
      return codeOf(mailed)
    },

    /** `GET /user_management/<kind>/<id>`. @param {MailedKind} kind @param {string} authorization @param {string} id */
    get(kind, authorization, id) {
      assertKey(settings.apiKey, authorization)
      const mailed = store.data().mailedCodes.find(own => own.kind === kind && own.id === id)
      if (mailed === undefined) throw failed(404, 'entity_not_found', 'The code was not found.')
      return codeOf(mailed)
    },

    /** The first step after a right password: a mail to the address that nobody confirmed. @param {Account} account @returns {never} */
    askToConfirm(account) {
      const mailed = newCode('email_verification', account)
      const token = steps.begin('EmailVerification', account, 'Password', draft => keep(draft, mailed))
      mail(mailed)
      throw failed(403, 'email_verification_required', 'Email ownership must be verified before authentication.', {
        pending_authentication_token: token,
        email_verification_id: mailed.id,
        email: account.email,
      })
    },

    /** The grant of that step. @param {Record<string, unknown>} asked @returns {Proven} */
    confirmAddress(asked) {
      const code = required(asked, 'code')
      const step = steps.take(required(asked, 'pending_authentication_token'), 'EmailVerification')
      const use = check('email_verification', step.account, code)
      return steps.finish(step.account, step.method, draft => {
        use(draft)
        step.spend(draft)
        confirm(draft, step.account.id)
      })
    },

    /** The grant of Magic Auth. @param {Record<string, unknown>} asked @returns {Proven} */
    magicAuth(asked) {
      assertNoMore(asked)
      const code = required(asked, 'code')
      const account = store.accountWith(addressIn(asked))
      if (account === null) throw failed(404, 'entity_not_found', 'User not found.')
      const use = check('magic_auth', account, code)
      return steps.finish(account, 'MagicAuth', draft => {
        use(draft)
        confirm(draft, account.id)
      })
    },
  }
}

/** @typedef {ReturnType<typeof createCodes>} Codes */
