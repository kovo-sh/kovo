/**
 * By what the account of a browser sign-in proved itself. Kovo knows what it typed, sent and opened, so it is never read off the
 * page: a page without a password field may be one that never asked for it, and an app gives cookies to every visitor. The end
 * of a sign-in takes this value, and none of its paths gets there without one.
 *
 * There is no kind for a browser that was signed in without any of these: it was empty when it opened the sign-in page, so
 * nothing shows that such a session is this account's.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { PersonaAuthError, type PersonaAuthErrorCode } from './persona-auth-types.ts'
import { pathOf } from './provider-control.ts'
import type { StopOf } from './sign-in-cause.ts'
import { refusedMailMessage, type MailedSecret } from './sign-in-mail.ts'

/**
 * What is left for an account that Kovo's browser cannot sign in: the one place that says it. `labFirebase`: in such a lab
 * Google's addresses lead to Kovo's service inside the lab alone, and the user's own browser asks the real Google, which knows
 * none of the lab's accounts.
 */
export const signInByHand = (labFirebase: boolean): string =>
  labFirebase
    ? 'tell the user that Kovo cannot sign in to this account: a session made by hand does not help, because the ' +
      "lab's Firebase answers nobody's own browser."
    : 'sign in by hand and add the account with `--storage-state <file>`.'

export type SignInProof =
  /** The password was typed, and its form submitted. A code the app asked for after it adds nothing. */
  | { readonly kind: 'password' }
  /** The app asked for a one-time code instead of a password, and got it. */
  | { readonly kind: 'one_time_code' }
  /** The link the app mailed was opened, or the code it mailed was typed. */
  | { readonly kind: 'mailed'; readonly secret: MailedSecret['kind'] }
  /** The lab's own sign-in provider took the account. */
  | { readonly kind: 'lab_provider' }
  /** The password or code was given on the page of the provider the account belongs to (`signInVia`). */
  | { readonly kind: 'provider_page' }

/** `<name>-<8 hex digits>` at the start of a lab name such as `shop-0123abcd-web`: which folder's lab it is. */
// @syntactic-regex: wire-grammar `labProjectName` of packages/cli/src/lab-engine.mjs — the form Kovo itself gives these names
const LAB_OF_FOLDER = /-[0-9a-f]{8}(?=-)/g

/**
 * What to add when a sign-in in a lab led to an address of the lab in another folder: the lab file names it, and neither the
 * account nor its origins are the cause. '' for every other address. Kovo names each container after the path of the app's
 * folder (`labAlias` of the CLI), so the start of the sign-in page's own name says which lab this is.
 */
export function otherFolderNote(loginUrl: string, refused: string | null): string {
  const own = URL.parse(loginUrl)?.hostname ?? ''
  const other = refused === null ? null : URL.parse(refused)
  const labs = (host: string) =>
    [...host.matchAll(LAB_OF_FOLDER)].map(at => host.slice(0, at.index + at[0].length))
  if (other === null || labs(own).length === 0 || labs(other.hostname).length === 0) return ''
  if (labs(own).some(lab => other.hostname.startsWith(`${lab}-`))) return ''
  return (
    ` ${other.origin} is the address of a lab in another folder, so the cause is the lab file, not the account: write ` +
    "Kovo's variable, such as `${KOVO_APP_URL}`, in place of that address in .kovo/lab.compose.yml, and boot the lab again."
  )
}

/** What a sign-in has until its end: a proof, or the reason why there is none yet. */
export type SoFar =
  | SignInProof
  | {
      readonly kind: 'none'
      readonly because: 'password_not_asked' | 'password_not_sent' | 'mailed_code_not_typed'
    }

/** The proof after a one-time code was typed: it is one by itself only when nothing proved the account before. */
export function withCode(soFar: SoFar, viaProvider: boolean): SignInProof {
  if (soFar.kind !== 'none') return soFar
  if (soFar.because === 'mailed_code_not_typed') return { kind: 'mailed', secret: 'code' }
  return { kind: viaProvider ? 'provider_page' : 'one_time_code' }
}

/** The proof the end of the sign-in needs; without one it fails here, and says so. */
export function provenSignIn(
  soFar: SoFar,
  /** `page`: the address the browser stands on. `byHand`: {@link signInByHand}. */
  at: {
    readonly account: string
    readonly loginUrl: string
    readonly page: string
    readonly byHand: string
  },
): SignInProof {
  if (soFar.kind !== 'none') return soFar
  const { account, loginUrl, byHand } = at
  const page = pathOf(at.page) ?? 'a page without a web address'
  const failed = (what: string) =>
    new PersonaAuthError('AUTH_FAILED', `The sign-in of ${account} on ${loginUrl} ${what}`)
  switch (soFar.because) {
    case 'password_not_asked':
      throw failed(
        `never asked for its password, so Kovo does not take it for signed in, whatever cookies the app set: ${page} showed ` +
          'neither a password field nor one for a one-time code. What helps: open the sign-in page in your own browser and see ' +
          'where it asks for the password. Give the address of that page as the sign-in URL, or, when the app asks for none, ' +
          byHand,
      )
    case 'password_not_sent':
      throw failed(
        `did not send its password: the form went away from ${page} while its button was still switched off, so the app refused ` +
          'nobody. What helps: test again, and if it happens again, see in your own browser what that page does while it loads.',
      )
    case 'mailed_code_not_typed':
      throw failed(
        `did not take the code the app mailed: the field for it went away from ${page} before Kovo could type it.`,
      )
    default:
      return assertNever(soFar.because)
  }
}

/** The account gave its proof, and the app then asked again or left no session: by itself that says nothing of the proof. */
export const noSession = (code: PersonaAuthErrorCode, message: string): StopOf<'told'> => ({
  kind: 'told',
  ended: 'without_session',
  code,
  message,
})

/** The page changed the account's own record in the lab's Firestore, and nobody knows whether that is still to be made. */
export const UNANSWERED_CHANGE: StopOf<'change_unanswered'> = {
  kind: 'change_unanswered',
  message:
    "The page changed the account's own record in the lab's Firestore, and the answer to that never came. The change may still be " +
    'made, so Kovo does not count the account as signed in: test it again. `kovo lab logs kovo-firestore --json` shows what the ' +
    'lab answered.',
}

/** Whether a sign-in that left no session may be a refusal of the account's password. */
export function refusalCode({ kind }: SignInProof): PersonaAuthErrorCode {
  return kind === 'password' || kind === 'one_time_code' ? 'INVALID_CREDENTIALS' : 'AUTH_FAILED'
}

/** The page asks to sign in again although the account gave its proof. */
export function askedAgain(
  proof: SignInProof,
  /** `otherwise`: what helps an account whose form Kovo cannot get past. `atProvider`: the page that asks is a provider's own. */
  at: {
    readonly account: string
    readonly loginUrl: string
    readonly otherwise: string
    readonly atProvider: boolean
  },
): StopOf<'told'> {
  const { account, loginUrl, otherwise, atProvider } = at
  switch (proof.kind) {
    case 'mailed':
      return noSession(refusalCode(proof), refusedMailMessage(account, proof.secret))
    case 'lab_provider':
    case 'provider_page':
      return noSession(
        refusalCode(proof),
        atProvider
          ? `The sign-in of ${account} on ${loginUrl} did not complete: the provider's own page still asks to sign in.`
          : `The lab's sign-in provider signed the account in, but the app came back to its sign-in page ${loginUrl}: the app ` +
              "refused the provider's answer (its log says why).",
      )
    case 'password':
    case 'one_time_code':
      return noSession(
        refusalCode(proof),
        `Browser login on ${loginUrl} did not complete (credentials rejected or an interactive challenge blocked the submit; ` +
          `${otherwise}).`,
      )
    default:
      return assertNever(proof)
  }
}
