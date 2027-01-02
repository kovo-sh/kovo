/**
 * What the app answered where the sign-in provider sent the browser back to. The app makes its session from the provider's answer
 * there, so a server error at that address signed nobody in, whatever cookies the app gives to every visitor.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { wasSentAsNone } from '../custody/lab-cookie-origin.ts'
import type { PersonaSignIn } from '../custody/lab-sign-in-providers.ts'
import { custodySetCookieLines } from '../custody/set-cookie-lines.ts'
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { bearerCredentialValue } from './credential-values.ts'
import { signInProviderOrigin } from './lab-idp-sign-in.ts'
import { SET_SECURE_ADDRESS } from './lab-secure-cookie.ts'
import {
  answerShown,
  appWords,
  quotedWords,
  unansweredSignInMessage,
  type HiddenValues,
} from './login-observation.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'
import { pathOf } from './provider-control.ts'
import { pageText } from './sign-in-observation.ts'
import { NoSessionError } from './sign-in-proof.ts'
import type { SignInResponderError } from './sign-in-seen.ts'

const originOf = (url: string): string => URL.parse(url)?.origin ?? ''
const nameOf = (pair: string): string => pair.split('=', 1)[0]!.trim()

/**
 * Whether `returned` is a form that came without a `SameSite=None` cookie the app had set. Kovo hands such a cookie on as `Lax`
 * at the usual address of a lab (`keepLabSecureCookies`), and a browser adds none of those to another site's form.
 */
function lacksItsCookie(before: readonly CapturedExchange[], returned: CapturedExchange): boolean {
  if (returned.method !== 'POST') return false
  const sent = new Set(headerCI(returned.requestHeaders, 'cookie').split(';').map(nameOf))
  return before
    .filter(({ url }) => originOf(url) === originOf(returned.url))
    .flatMap(({ responseHeaders }) => Object.entries(responseHeaders))
    .filter(([name]) => name.toLowerCase() === 'set-cookie')
    .flatMap(([, value]) => custodySetCookieLines(value))
    .some(line => wasSentAsNone(line) && !sent.has(nameOf(line)))
}

/** What the provider handed over with the browser that may be a code or a token: an app may repeat it in its error. */
function handedOver(returned: CapturedExchange): string[] {
  const inAddress = [...(URL.parse(returned.url)?.searchParams.values() ?? [])]
  const inForm = requestBodySlots(returned).map(([, value]) => value)
  return [...inAddress, ...inForm].filter(value => bearerCredentialValue(value) !== null)
}

/** The provider signed the account in, and the app failed at the address it was sent back to. */
export class FailedReturnError extends NoSessionError {
  /** Null when the app gave no answer at all: then the message says why. */
  readonly answer: SignInResponderError | null

  constructor(message: string, answer: SignInResponderError | null) {
    super('AUTH_FAILED', message)
    this.answer = answer
  }
}

/** Why the app has signed nobody in, for a browser that stands on `page`: the app failed at its return address. Null when it did not. */
export async function failedReturn(seen: {
  readonly exchanges: readonly CapturedExchange[]
  readonly page: Pick<AuthBrowserPage, 'url' | 'evaluate'>
  readonly signIn: PersonaSignIn
  readonly isApp: (origin: string) => boolean
  readonly hidden: HiddenValues
}): Promise<FailedReturnError | null> {
  const { exchanges, page, signIn, isApp } = seen
  const isDocument = ({ resourceType }: CapturedExchange) => resourceType === 'document'
  const left = exchanges.findLastIndex(
    exchange => isDocument(exchange) && signInProviderOrigin(signIn, exchange.url) !== null,
  )
  const at = left === -1 ? -1 : exchanges.findIndex((one, i) => i > left && isDocument(one))
  const returned = exchanges[at]
  // A page that went on from there answers for itself.
  if (returned === undefined || pathOf(page.url()) !== pathOf(returned.url)) return null
  if ((returned.status ?? 0) < 500 || !isApp(originOf(returned.url))) return null
  // RFC 6749 §4.1.2.1: the provider itself says that it signed nobody in.
  if (URL.parse(returned.url)?.searchParams.has('error')) return null
  const { everywhere, asWords } = seen.hidden
  const hidden = { everywhere: [...handedOver(returned), ...everywhere], asWords }
  const answer = answerShown(returned, 'app', hidden)
  const failed =
    answer.responder === 'kovo_proxy'
      ? unansweredSignInMessage(answer)
      : `The app answered ${answer.method} ${answer.url ?? 'a request'}, the address it was sent back to, with HTTP ` +
        // Only JSON has words here: a page for developers may show the request with its cookies.
        `${answer.status}${quotedWords(' and said ', appWords(await pageText(page), hidden))}.`
  const cookie = lacksItsCookie(exchanges.slice(0, at), returned)
    ? ' That request was a form of the provider, and it came without a `SameSite=None` cookie that the app had set: a browser ' +
      `adds one only at a secure address. If the app needs it there, ${SET_SECURE_ADDRESS}.`
    : ''
  return new FailedReturnError(
    `The lab's sign-in provider signed the account in, but the app signed nobody in. ${failed}${cookie}`,
    answer.responder === 'kovo_proxy' ? null : answer,
  )
}
