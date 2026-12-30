// The codes that travel by mail: to reset a password, to confirm an address, to sign in without a password. A link may lead
// back only to a page on one of the allowed domains, by exact name.
import { Refusal } from './answers.mjs'
import { deliver } from '../emulate-compat/resend/smtp.mjs'

/** @typedef {import('./store.mjs').CodeType} CodeType */

/** @type {Record<CodeType, { mode: string, subject: string }>} */
const KINDS = {
  PASSWORD_RESET: { mode: 'resetPassword', subject: 'Reset your password' },
  VERIFY_EMAIL: { mode: 'verifyEmail', subject: 'Verify your email' },
  EMAIL_SIGNIN: { mode: 'signIn', subject: 'Sign in' },
}

/** @param {string} type @returns {type is CodeType} */
export const isCodeType = type => Object.hasOwn(KINDS, type)

/** @param {string} address @param {string[]} allowed */
export function checkContinueUrl(address, allowed) {
  const url = URL.canParse(address) ? new URL(address) : null
  if (url === null || !['http:', 'https:'].includes(url.protocol))
    throw new Refusal('INVALID_CONTINUE_URI', { detail: 'Missing domain in continue url' })
  if (!allowed.includes(url.hostname)) throw new Refusal('UNAUTHORIZED_DOMAIN', { detail: 'Domain not allowlisted by project' })
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, keys: import('./keys.mjs').LabKeys, store: import('./store.mjs').Store,
 *   now: () => number, log: (line: string) => void }} lab
 */
export function createCodes({ settings, keys, store, now, log }) {
  const { smtp, project } = settings

  /** @param {CodeType} type @param {string} oobCode @param {string | undefined} continueUrl */
  function linkOf(type, oobCode, continueUrl) {
    const mode = { mode: KINDS[type].mode, oobCode }
    const apiKey = { apiKey: keys.webKey }
    const query = new URLSearchParams({
      ...(type === 'EMAIL_SIGNIN' ? { ...apiKey, ...mode } : { ...mode, ...apiKey }),
      ...(continueUrl === undefined ? {} : { continueUrl }),
      lang: 'en',
    })
    return `https://${project}.firebaseapp.com/__/auth/action?${query}`
  }

  /** @param {CodeType} type @param {string} email @param {string} link */
  function mailWith(type, email, link) {
    const from = `noreply@${project}.firebaseapp.com`
    const text = `Hello,\r\n\r\nFollow this link:\r\n\r\n${link}\r\n\r\nIf you did not ask for it, you can ignore this email.\r\n`
    const head = [
      `From: ${project} <${from}>`,
      `To: ${email}`,
      `Subject: ${KINDS[type].subject}`,
      `Date: ${new Date(now()).toUTCString().replace('GMT', '+0000')}`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64',
    ]
    const body = Buffer.from(text).toString('base64').match(/.{1,76}/g) ?? []
    return { from, to: [email], raw: [...head, '', ...body].join('\r\n') }
  }

  return {
    /** What must hold for a code of this kind, whoever the address belongs to. @param {string} type @param {string | undefined} continueUrl */
    checkRequest(type, continueUrl) {
      if (!isCodeType(type)) throw new Refusal('INVALID_REQ_TYPE', { detail: 'Unsupported request parameters.' })
      const method = type === 'EMAIL_SIGNIN' ? 'emailLink' : 'password'
      if (!settings.signInMethods.includes(method)) throw new Refusal('OPERATION_NOT_ALLOWED')
      if (continueUrl !== undefined) checkContinueUrl(continueUrl, settings.allowedDomains)
      else if (type === 'EMAIL_SIGNIN') throw new Refusal('MISSING_CONTINUE_URI')
      return type
    },

    /** A new code and its link. @param {CodeType} type @param {string} email @param {string | undefined} continueUrl */
    make(type, email, continueUrl) {
      const oobCode = store.newCode(type, email)
      return { oobCode, oobLink: linkOf(type, oobCode, continueUrl) }
    },

    canMail: smtp !== null,
    /** Nobody waits for the mail: how long it takes would tell whether the address has an account. @param {CodeType} type @param {string} email @param {string} link */
    mail(type, email, link) {
      if (smtp === null) throw new Error('no mail server is set')
      deliver(smtp, [mailWith(type, email, link)]).catch(error =>
        log(`lab-firebase mail=failed kind=${type} cause=${JSON.stringify(error instanceof Error ? error.message : String(error))}`),
      )
    },
  }
}

/** @typedef {ReturnType<typeof createCodes>} Codes */
