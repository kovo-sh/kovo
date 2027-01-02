/**
 * Failed sign-ins given as what was seen: the production order chooses the cause, and the production words follow from it.
 */
import { signInCause, type SignInFacts } from '../../src/server/boundary/auth/sign-in-cause.ts'
import { describeCause } from '../../src/server/boundary/auth/sign-in-failure.ts'
import { noSession } from '../../src/server/boundary/auth/sign-in-proof.ts'
import type {
  SignInBlockedRequest,
  SignInObservation,
} from '../../src/server/boundary/auth/sign-in-seen.ts'

export const LOGIN_URL = 'http://app-a-web:3000/login'
const NOTHING_SHOWN = { identifier: false, password: false, oneTimeCode: false, ssoLink: false }

/** A page that opened and showed no sign-in input, but for what `over` says. */
export const signInFacts = (over: Partial<SignInFacts>): SignInFacts => ({
  ...{ step: 'open_sign_in', opening: { kind: 'answered', status: 200 }, inputs: NOTHING_SHOWN },
  stop: { kind: 'told', ended: 'on_the_way', code: 'AUTH_FAILED', message: 'It stopped.' },
  ...{
    notRunning: null,
    networkChanged: false,
    refusedDespiteChange: false,
    showedNone: false,
    errorResponses: [],
    blockedRequests: [],
  },
  ...{
    limited: null,
    secret: { kind: 'nothing_sent' },
    accepted: null,
    passwordAskedAlone: false,
    codeTyped: false,
    mailed: false,
  },
  ...{ provider: 'not_asked', whereabouts: { kind: 'not_at_provider' }, otherWayIn: null },
  ...{ subtleAskedAt: null, pageError: null, providerRefusal: null },
  ...over,
})

/** The cause the server chooses for these facts, its code and its message. */
export function serverSays(facts: SignInFacts) {
  const cause = signInCause(facts)
  const beside = {
    ...{ loginUrl: LOGIN_URL, inLab: true, cover: null, windows: [] },
    unansweredPage: 'The app closed the connection before it answered GET the sign-in page.',
  }
  return { cause, ...describeCause(cause, facts, beside) }
}

/** What the server says of a form that stayed on its page when Kovo refused `blocked`; null when they cost it nothing. */
export function blockedSignInReason(blocked: readonly SignInBlockedRequest[]): string | null {
  const stop = noSession('INVALID_CREDENTIALS', 'It stayed.')
  const { cause, message } = serverSays(
    signInFacts({ step: 'completion', stop, blockedRequests: blocked }),
  )
  return 'refused' in cause ? message : null
}

/** An observation as a server sends it: `raw`, given as an older one wrote it, with the cause chosen from it. */
export function withCause<Raw extends object>(raw: Raw): Raw & Pick<SignInObservation, 'cause'> {
  const seen = raw as Partial<SignInObservation>
  const { httpStatus = 200, pageLoad = 'finished', inputs = NOTHING_SHOWN } = seen
  const blockedRequests = (seen.blockedRequests ?? []).map(blocked => ({
    ...{ method: null, refusedBy: 'kovo' as const, overHttps: false, ledNowhere: false },
    ...blocked,
  }))
  const cause = signInCause(
    signInFacts({
      ...{ step: seen.step ?? 'completion', inputs, blockedRequests },
      opening:
        pageLoad === 'finished' ? { kind: 'answered', status: httpStatus } : { kind: pageLoad },
      errorResponses: seen.errorResponses ?? [],
      notRunning: seen.notRunning ?? null,
      otherWayIn: seen.providerControl ?? null,
    }),
  )
  return { ...raw, cause }
}
