// The mail Neon Auth sends for an app, to the lab's mail catcher: codes, and the link for a new password. Sender and words are Kovo's
// own: Neon's documents show neither its subjects nor its texts, and an app sees neither.
import { deliver } from '../emulate-compat/resend/smtp.mjs'
import { CHECK_ACCOUNTS } from './settings.mjs'

const FROM = 'neon-auth@kovo-lab.invalid'
/** The kinds of a code in Neon's documents (docs/auth/guides/customize-emails, "send.otp"). */
const CODES = {
  'sign-in': { subject: 'Your sign-in code', line: 'Your code to sign in is' },
  'email-verification': { subject: 'Confirm your email address', line: 'Your code to confirm this address is' },
  'forget-password': { subject: 'Your code for a new password', line: 'Your code for a new password is' },
}
const LINK = { subject: 'Set a new password', line: 'Open this link to set a new password:' }

/**
 * @param {string} to @param {{ subject: string, line: string }} words @param {string} secret on a line to itself, where Kovo's browser
 *   finds it
 */
function mailWith(to, { subject, line }, secret) {
  const text = [line, secret, 'If you did not ask for it, you can ignore this email.', ''].join('\r\n\r\n')
  const raw = [
    `From: ${FROM}`,
    `To: ${to}`,
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    ...(Buffer.from(text).toString('base64').match(/.{1,76}/g) ?? []),
  ]
  return { from: FROM, to: [to], raw: raw.join('\r\n') }
}

/**
 * As at Neon the answer to the app is the same when a mail cannot be sent (docs/auth/guides/webhooks, "send.otp and send.magic_link").
 * @param {{ smtp: import('./settings.mjs').Address, onFailure: (error: unknown) => void }} lab
 */
export function createMail({ smtp, onFailure }) {
  /** @param {string} to @param {{ subject: string, line: string }} words @param {string} secret */
  const send = async (to, words, secret) => {
    // Kovo's check at a boot reads no mail, and the catcher is there for the app's.
    if (CHECK_ACCOUNTS.includes(to)) return
    await deliver(smtp, [mailWith(to, words, secret)]).catch(onFailure)
  }
  return {
    /** @param {{ email: string, otp: string, type: string }} code */
    sendCode: ({ email, otp, type }) => send(email, CODES[type], otp),
    /** @param {{ email: string, link: string }} mail */
    sendPasswordLink: ({ email, link }) => send(email, LINK, link),
  }
}
