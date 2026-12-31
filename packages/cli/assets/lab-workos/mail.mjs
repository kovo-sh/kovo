// The mail WorkOS sends for an app: codes and links, in words of Kovo's own. It goes to the lab's mail catcher.
import { deliver } from '../emulate-compat/resend/smtp.mjs'
import { wrongField } from './sessions.mjs'

/** An address SMTP can carry: printable ASCII around one `@`, without spaces or angle brackets. */
const ADDRESS = /^[!-;=?A-~]+@[!-;=?A-~]+$/

/** The address of a person in a request. @param {Record<string, unknown>} asked @returns {string} */
export function addressIn({ email }) {
  if (typeof email !== 'string' || !ADDRESS.test(email)) throw wrongField('email_required', 'Email must be a valid email address.')
  return email
}

/**
 * Nobody waits for a mail: how long it takes would tell the app something that WorkOS does not.
 * @param {{ settings: import('./settings.mjs').Settings, now: () => number, log: (line: string) => void }} lab
 */
export function createMail({ settings, now, log }) {
  const from = `no-reply@${settings.host}`
  /**
   * @param {string} to @param {string} subject @param {string[]} lines what the reader needs. A code or a link has a line to itself,
   *   where Kovo's own browser finds it
   */
  return function send(to, subject, lines) {
    const raw = [
      `From: ${from}`,
      `To: ${to}`,
      `Subject: ${subject}`,
      `Date: ${new Date(now()).toUTCString().replace('GMT', '+0000')}`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64',
      '',
      ...(Buffer.from([...lines, 'If you did not ask for this, you can ignore it.', ''].join('\r\n\r\n')).toString('base64').match(/.{1,76}/g) ??
        []),
    ].join('\r\n')
    // Without the catcher's own words, which may repeat the address.
    deliver(settings.smtp, [{ from, to: [to], raw }]).catch(error =>
      log(`lab-workos mail=failed subject=${JSON.stringify(subject)} cause=${error?.code ?? 'refused'}`),
    )
  }
}

/** @typedef {ReturnType<typeof createMail>} Send */
