/**
 * The secret step of an account that signs in by mail (`signInVia: 'mail-link' | 'mail-code'`): the newest message the app
 * sent to the account's address after Kovo asked for it, read from the lab's own mail catcher (`core/ports/lab-mail.ts`),
 * and the one link or code in it. Kovo never guesses: a message that offers several, or a link that leaves the lab, is
 * refused with what to name in the lab file (`signIn.mail[].hint`).
 */
import type { LabMail } from '../../core/ports/lab-mail.ts'
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { err, ok, type Result } from '../../core/fx/result.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { VendorSecret } from '../egress/lab-vendor-route.ts'
import type { SignInEmailCode } from '../custody/lab-sign-in-providers.ts'
import { comparableAddress } from './account-address.ts'
import { bearerCredentialValue, isTokenLike } from './credential-values.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { StopOf } from './sign-in-cause.ts'
import { sanitizedOriginPath } from './session-liveness-refusal.ts'
import type { SignInTimers } from './sign-in-page-activity.ts'
import { fragmentValues } from './sign-in-write-surface.ts'

/** How the account's mail is read: the lab's catcher, what the mail holds, and the lab file's hint. */
export type SignInMail = Extract<SignInEmailCode, { kind: 'lab_mail' }>

export type MailedSecret =
  | { readonly kind: 'link'; readonly url: string }
  | { readonly kind: 'code'; readonly code: string }

type MailReading = MailedSecret | { readonly kind: 'refused'; readonly reason: string }

/** Each part of a mailed link that is a token. */
export function linkTokens(link: string): string[] {
  const { pathname, searchParams, hash } = new URL(link)
  const parts = [...pathname.split('/'), ...searchParams.values(), ...fragmentValues(hash)]
  return parts.filter(part => {
    const value = bearerCredentialValue(part)
    return value !== null && isTokenLike(value)
  })
}

/** What of a mailed secret no text may show: the code, or the link and its tokens. */
export const mailedSecrets = (mailed: MailedSecret): string[] =>
  mailed.kind === 'code' ? [mailed.code] : [mailed.url, ...linkTokens(mailed.url)]

/** The one-time secrets of a sign-in: the codes Kovo `typed`, all for the same receiver, and what the app mailed, as no vendor host gets them. */
export const oneTimeSecrets = (
  typed: { readonly codes: readonly string[]; readonly areFor: 'app' | 'provider' },
  mailed: MailedSecret | null,
): VendorSecret[] => [
  ...(mailed?.kind === 'link' ? mailedSecrets(mailed) : []),
  ...(mailed?.kind === 'code' ? [{ wholeValue: mailed.code, isFor: 'app' } as const] : []),
  ...typed.codes.map(wholeValue => ({ wholeValue, isFor: typed.areFor })),
]

export const NO_LAB_MAIL =
  'This account signs in by a mailed link or code, which Kovo reads from the mail catcher of a lab it booted: it cannot ' +
  'sign in anywhere else.'

/** The app took the link or code of the newest message and still asks who is there. */
export const refusedMailMessage = (account: string, secret: MailedSecret['kind']): string =>
  `Kovo ${secret === 'link' ? 'opened the link' : 'typed the code'} of the newest message the app sent to ${account}, but the ` +
  'app did not sign the account in: its log says why, or the message holds another one, which the `hint` of this account ' +
  'in `signIn.mail` of .kovo/lab.json names.'

const NAME_IT = 'as the `hint` of this account in `signIn.mail` of .kovo/lab.json'

/** The app's front page: a mail's logo or footer links there, and it signs nobody in. */
const isFrontPage = ({ pathname, search, hash }: URL): boolean =>
  pathname === '/' && search === '' && hash === ''

/** The one link of `mail` that leads to the app in the lab; with a `hint`, the one that contains it. */
function mailedLink(
  mail: LabMail,
  hint: string | null,
  isLabOrigin: (origin: string) => boolean,
): MailReading {
  const refused = (reason: string) => ({ kind: 'refused', reason }) as const
  const links = mail.links
    .filter(link => hint === null || link.includes(hint))
    .map(link => new URL(link))
  if (links.length === 0)
    return refused(hint === null ? 'it has no link' : `none of its links contains "${hint}"`)
  const own = links.filter(link => isLabOrigin(link.origin))
  if (own.length === 0) {
    const origins = [...new Set(links.map(link => link.origin))].join(', ')
    return refused(
      `it links only to ${origins}, which is no lab origin of this account, so Kovo does not open it; ` +
        "the app builds that link from its own public URL, which must be the lab's",
    )
  }
  const offered = hint === null ? own.filter(link => !isFrontPage(link)) : own
  const [only, ...others] = new Set(offered.map(link => link.href))
  if (only === undefined) return refused("its only link to the app is the app's front page")
  if (others.length > 0) {
    const paths = [only, ...others].map(link => sanitizedOriginPath(link) ?? 'a link')
    return refused(
      `it has several links to the app (${paths.join(', ')}): put a part of the one that signs in, such as its ` +
        `path, ${NAME_IT}`,
    )
  }
  return { kind: 'link', url: only }
}

const ALPHANUMERIC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
const DIGITS = '0123456789'

/** The words of `text`, without the punctuation around each. */
function wordsOf(text: string): string[] {
  return text.split(/\s+/).flatMap(word => {
    const chars = [...word]
    const start = chars.findIndex(char => ALPHANUMERIC.includes(char))
    const end = chars.findLastIndex(char => ALPHANUMERIC.includes(char))
    return start === -1 ? [] : [chars.slice(start, end + 1).join('')]
  })
}

/** A one-time code as people type one: 4 to 10 letters and digits, with at least one digit. */
function isCodeShaped(word: string): boolean {
  const chars = [...word]
  return (
    chars.length >= 4 &&
    chars.length <= 10 &&
    chars.every(char => ALPHANUMERIC.includes(char)) &&
    chars.some(char => DIGITS.includes(char))
  )
}

/**
 * The one code `mail` presents: the first word after the `hint`, else the only code-shaped word that has a line to itself,
 * else the only one at all.
 */
function mailedCode(mail: LabMail, hint: string | null): MailReading {
  if (hint !== null) {
    const spaced = (text: string) => text.split(/\s+/).join(' ')
    const text = spaced(mail.lines.join(' '))
    const wanted = spaced(hint)
    const at = text.indexOf(wanted)
    const code = at === -1 ? undefined : wordsOf(text.slice(at + wanted.length))[0]
    return code === undefined
      ? { kind: 'refused', reason: `it has no code after "${hint}"` }
      : { kind: 'code', code }
  }
  const lines = mail.lines.map(wordsOf)
  const alone = new Set(
    lines
      .filter(words => words.length === 1)
      .flat()
      .filter(isCodeShaped),
  )
  const all = new Set(lines.flat().filter(isCodeShaped))
  const [code, ...others] = alone.size === 1 ? alone : all
  if (code === undefined)
    return { kind: 'refused', reason: 'it has no word that looks like a code' }
  if (others.length > 0) {
    const reason = `it has ${others.length + 1} words that could be the code: put the words right before it ${NAME_IT}`
    return { kind: 'refused', reason }
  }
  return { kind: 'code', code }
}

function readMail(
  mail: LabMail,
  { secret, hint }: SignInMail,
  isLabOrigin: (origin: string) => boolean,
): MailReading {
  switch (secret) {
    case 'link':
      return mailedLink(mail, hint, isLabOrigin)
    case 'code':
      return mailedCode(mail, hint)
    default:
      return assertNever(secret)
  }
}

/**
 * Wait up to `timeoutMs` for a message to `email` that came after message `sinceId` and gives the secret. The newest such
 * message counts first; an older one after `sinceId` is read only when a newer one (a welcome mail) holds none.
 */
export async function awaitMailedSecret(input: {
  readonly mail: SignInMail
  readonly email: string
  /** What the account is called: its address is hidden wherever Kovo shows a message. */
  readonly account: string
  /** Why the app was never asked for a message, or null. */
  readonly notRequested: () => StopOf<'mail_not_requested'> | null
  readonly sinceId: number
  readonly isLabOrigin: (origin: string) => boolean
  readonly timeoutMs: number
  readonly timers: SignInTimers
  readonly assertLive: () => void
}): Promise<Result<MailedSecret, StopOf<'mail_not_requested'>>> {
  const { mail, email, account, timers, timeoutMs } = input
  const { mailPollMs } = SIGN_IN_STEP_BUDGET
  const address = comparableAddress(email)
  for (let waitedMs = 0; ; waitedMs += mailPollMs) {
    input.assertLive()
    const came = await mail.mailbox.after(input.sinceId)
    const own = came.filter(({ to }) => to.some(at => comparableAddress(at) === address))
    let refusal: string | null = null
    for (const message of own) {
      const read = readMail(message, mail, input.isLabOrigin)
      if (read.kind !== 'refused') return ok(read)
      refusal ??= read.reason
    }
    if (waitedMs >= timeoutMs) {
      const unasked = came.length === 0 ? input.notRequested() : null
      if (unasked !== null) return err(unasked)
      const elsewhere = came.length === 0 ? '' : ` (it did send ${came.length} to another address)`
      throw new PersonaAuthError(
        'AUTH_FAILED',
        refusal === null
          ? `The app sent no message to ${account} after Kovo asked its sign-in page for one${elsewhere}. A message from ` +
              'before that never counts.'
          : `Kovo cannot sign in with the newest message the app sent to ${account}: ${refusal}.`,
      )
    }
    await new Promise<void>(resolve => void timers.schedule(mailPollMs, resolve, 'ref'))
  }
}
