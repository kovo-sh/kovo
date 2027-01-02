/**
 * What a browser sign-in typed and what has to stay hidden of it (`layer: boundary`): the values and where they went, every
 * secret of the sign-in, and the texts and addresses that may be shown without them.
 */
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import { isLabFirebaseOrigin } from '../egress/lab-firebase-service.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import type { SignInPass } from './issued-session-custody.ts'
import { issuedSessionHeaders } from './issued-session-headers.ts'
import { hiddenValues, hideValues } from './login-observation.ts'
import { isOriginInScope } from './persona-auth-cookies.ts'
import type { CredentialAuthRequest } from './persona-auth-types.ts'
import { candidateHeaders, candidateValues } from './session-header-settlement.ts'
import type { SignInBrowser } from './sign-in-browser.ts'
import { mailedSecrets, oneTimeSecrets, type MailedSecret } from './sign-in-mail.ts'
import type { SignInResponder } from './sign-in-seen.ts'
import { signedInPageGets } from './signed-in-page-gets.ts'

export type SignInRecord = ReturnType<typeof signInRecord>

/** The record of one sign-in. The browser may be another one at each use, so it is asked for anew each time. */
export function signInRecord(of: {
  readonly request: Pick<CredentialAuthRequest, 'persona' | 'email' | 'password' | 'signIn'>
  readonly pass: SignInPass
  /** Empty for none. */
  readonly totpSeed: string
  /** The headers the operator declared for the account. */
  readonly declared: Readonly<Record<string, string>>
  /** The browser that is open, or was last; null before the first one. */
  readonly last: () => SignInBrowser | null
  /** The same, where there has to be one. */
  readonly opened: () => SignInBrowser
  /** What the app mailed the account, or null. */
  readonly mailed: () => MailedSecret | null
}) {
  const { pass, totpSeed, declared, last, opened, mailed } = of
  const { persona, email, password, signIn: labSignIn } = of.request
  // Every value typed into the page, so the observation can name the app's or IdP's error answer to it.
  const typed: string[] = []
  // The origins of the pages it was typed into.
  const typedAt = new Set<string>()
  const typedSecrets = () => typed.filter(value => value !== email)
  const isLabFirebase = whenCanonicalOrigin(origin =>
    isLabFirebaseOrigin(labSignIn.vendorRoutes, origin),
  )
  const responderOf = (origin: string): SignInResponder | null => {
    const normalized = normalizeScopeOrigin(origin)
    if (!normalized) return null
    const { policy } = opened()
    if (policy.personaOrigins.has(normalized)) return 'app'
    if (policy.idpOrigins.has(normalized)) return 'identity_provider'
    return isLabFirebase(normalized) ? 'identity_provider' : null
  }
  const mailedParts = (): string[] => {
    const secret = mailed()
    return secret === null ? [] : mailedSecrets(secret)
  }
  // Never sent to a faked vendor page; the lab's own Firebase sign-in service gets the password (`lab-firebase-service.ts`).
  const ownSecrets = [password, totpSeed, ...Object.values(declared)]
  const areFor = !totpSeed && labSignIn.emailCode.kind === 'vendor_test_code' ? 'provider' : 'app'
  const typedCodes = () => typedSecrets().filter(value => value !== password)
  const codes = () => oneTimeSecrets({ codes: typedCodes(), areFor }, mailed())
  const vendorSecrets = () => [...ownSecrets, ...codes()]
  // The app's own token headers, as its signed-in page sent them: candidates until the app's answers prove them.
  const receivesCredentials = whenCanonicalOrigin(origin =>
    isOriginInScope(origin, persona.originAllowlist),
  )
  const candidatesIn = (exchanges: readonly CapturedExchange[]) =>
    issuedSessionHeaders({
      exchanges,
      signIn: { kind: 'typed_credentials', typed },
      issuesSessions: origin => responderOf(origin) !== null,
      receivesCredentials,
    })
  /** Every secret the sign-in handled so far, and what `exchanges` issued. */
  const secretsIn = (exchanges: readonly CapturedExchange[]): string[] => [
    ...ownSecrets,
    ...(pass.kind === 'second' ? candidateValues(pass.first.byOrigin) : []),
    ...candidateValues(candidateHeaders(candidatesIn(exchanges))),
    ...mailedParts(),
    ...(last()?.writes.serviceTokens() ?? []),
    ...(last()?.writes.proof.hidden() ?? []),
  ]
  /** What no address of this sign-in may show, in a message or a log. */
  const hiddenNow = (exchanges: readonly CapturedExchange[]) =>
    hiddenValues(secretsIn(exchanges), typed).everywhere
  const everythingHidden = () => hiddenValues(secretsIn([]), typed)
  /** A text of the page as Kovo may show it. */
  const shown = (text: string): string => {
    const { everywhere, asWords } = everythingHidden()
    return hideValues(text, everywhere, asWords)
  }
  const isApp = (origin: string): boolean => responderOf(origin) === 'app'
  // The mailed link works once and is itself a credential: neither it nor what its token went to is a page to ask for again.
  const isForOnce = (url: string): boolean =>
    mailed()?.kind === 'link' && mailedParts().some(part => url.includes(part))
  const signedInGets = (exchanges: readonly CapturedExchange[]): string[] =>
    signedInPageGets(exchanges, typed).filter(url => !isForOnce(url))
  return {
    ...{ typed, typedAt, typedSecrets, vendorSecrets, responderOf, isApp, isLabFirebase },
    ...{ receivesCredentials, candidatesIn, secretsIn, hiddenNow, everythingHidden, shown },
    ...{ isForOnce, signedInGets },
  }
}
