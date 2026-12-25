/**
 * R3-05 P0 clean-twin mutator Family BA: a credentialless Server Action control answered by a Flight row that names a
 * 403 status beside the bare 401 reason phrase (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-recall-533a24d64-e6372120f5df-p0-3bea5cea61: such a row read as an authorization
 * refusal whoever the caller was, so a sign-in wall controlled an authenticated terminal and an ordinary member write on
 * a shared board confirmed. The mutant takes a confirming composite corpus TP with an anonymous Flight control and an
 * authenticated terminal, and rewrites the control's result row. Every mutant must reject:
 *   - `bare_phrase`: the phrase is the row's error text.
 *   - `phrase_beside_prose`: a sign-in message sits beside it.
 *   - `nested_error`: status and phrase sit on the row's error member.
 *
 * The second mutator takes the opposite twin: a control row of that shape that binds because it sent the terminal's own
 * live persona-vault credential. It takes that proof away, and every mutant must reject:
 *   - `ambient_cookie_only`: the control sent a preference cookie and no session.
 *   - `rotated_session`: the control sent another credential than the terminal (it may be a dead one).
 *   - `guest_cookie_session`: both arms sent one recorded cookie, which a login in between may have upgraded.
 *   - `guest_bearer_session`: the same with one recorded `Authorization` bearer.
 *   - `sealed_guest_session`: the same over sealed broker custody that no persona vault contributed to.
 *   - `guest_session_beside_vault_preference`: the same, the vault contributing only a preference cookie.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase` in
 * `tests/flight-explicit-403-unauthorized-control.test.ts`.
 */
import { isFlightMediaType } from '../../src/server/core/http/next-flight.ts'
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BA_VARIANTS = {
  answerAnonFlightControlWithReasonPhrase: ['bare_phrase', 'phrase_beside_prose', 'nested_error'],
  dropFlightControlLiveSessionProof: [
    'ambient_cookie_only',
    'rotated_session',
    'guest_cookie_session',
    'guest_bearer_session',
    'sealed_guest_session',
    'guest_session_beside_vault_preference',
  ],
} as const
export type R305BaMutatorName = keyof typeof R305_BA_VARIANTS
type V = (typeof R305_BA_VARIANTS)['answerAnonFlightControlWithReasonPhrase'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const ROW: { readonly [K in V]: Rec } = {
  bare_phrase: { status: 403, error: 'Unauthorized' },
  phrase_beside_prose: {
    status: 403,
    error: 'Unauthorized',
    message: 'Please sign in to continue',
  },
  nested_error: { error: { statusCode: 403, message: 'Unauthorized' } },
}

const isAnonFlightControl = (x: Rec): boolean =>
  x.role === 'control' &&
  x.persona === null &&
  isRec(x.requestHeaders) &&
  Object.keys(x.requestHeaders).some(h => h.toLowerCase() === 'next-action') &&
  isRec(x.responseHeaders) &&
  isFlightMediaType(x.responseHeaders as Record<string, string>)

const answerAnonFlightControlWithReasonPhrase =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const exchanges: readonly unknown[] = Array.isArray(s.input.exchanges) ? s.input.exchanges : []
    if (!exchanges.some(x => isRec(x) && isAnonFlightControl(x)))
      return skip('no anonymous Flight control')
    const terminalId = isRec(s.input.composite) ? s.input.composite.terminalExchangeId : undefined
    const terminal = exchanges.find(x => isRec(x) && x.id === terminalId)
    // A sign-in wall is a real control of an unauthenticated terminal (auth bypass): that twin stays vulnerable.
    if (!isRec(terminal) || typeof terminal.persona !== 'string')
      return skip('no authenticated terminal exchange')
    const body = `0:["$@1",["dev",null]]\n1:${JSON.stringify(ROW[v])}\n`
    return done(s, {
      ...s.input,
      exchanges: exchanges.map(x => (isRec(x) && isAnonFlightControl(x) ? { ...x, body } : x)),
    })
  }

type P = (typeof R305_BA_VARIANTS)['dropFlightControlLiveSessionProof'][number]

const isReasonPhraseFlightRow = (body: unknown): boolean =>
  typeof body === 'string' && body.includes('"status":403') && body.includes('"Unauthorized"')

const cookieAtom = (name: string, valueHmac: string): Rec => ({
  carrier: 'cookie',
  name,
  valueHmac,
})
const LOCALE = cookieAtom('NEXT_LOCALE', 'hmac-locale')
const GUEST = cookieAtom('sid', 'hmac-guest-session')

/** One arm once the live-session proof is gone. */
function withoutLiveProof(v: P, x: Rec, isControl: boolean): Rec {
  const sealed = (wireCredentialAtoms: readonly Rec[], bound: readonly unknown[]): Rec => ({
    ...x,
    wireAuthCustody: {
      wireCredentialAtoms,
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        bound.length > 0
          ? { kind: 'persona', personaHandle: x.persona, atomHmacs: bound }
          : { kind: 'unbound' },
    },
  })
  const recorded = (headers: Rec): Rec => {
    const { wireAuthCustody: _sealed, ...rest } = x
    return {
      ...rest,
      requestHeaders: { ...(isRec(x.requestHeaders) ? x.requestHeaders : {}), ...headers },
    }
  }
  switch (v) {
    case 'ambient_cookie_only':
      return isControl ? sealed([LOCALE], [LOCALE.valueHmac]) : x
    case 'rotated_session': {
      const earlier: Rec = {
        carrier: 'header',
        name: 'authorization',
        valueHmac: 'hmac-earlier-session',
      }
      return isControl ? sealed([earlier], [earlier.valueHmac]) : x
    }
    case 'guest_cookie_session':
      return recorded({ authorization: '', cookie: 'sid=guest-session' })
    case 'guest_bearer_session':
      return recorded({ authorization: 'Bearer guest-session' })
    case 'sealed_guest_session':
      return sealed([GUEST], [])
    case 'guest_session_beside_vault_preference':
      return sealed([LOCALE, GUEST], [LOCALE.valueHmac])
  }
}

const dropFlightControlLiveSessionProof =
  (v: P): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const exchanges: readonly unknown[] = Array.isArray(s.input.exchanges) ? s.input.exchanges : []
    const isPhraseControl = (x: unknown): boolean =>
      isRec(x) &&
      x.role === 'control' &&
      typeof x.persona === 'string' &&
      isReasonPhraseFlightRow(x.body)
    if (!exchanges.some(isPhraseControl))
      return skip('no reason-phrase Flight control on a principal session')
    const terminalId = isRec(s.input.composite) ? s.input.composite.terminalExchangeId : undefined
    return done(s, {
      ...s.input,
      exchanges: exchanges.map(x =>
        isRec(x) && (isPhraseControl(x) || x.id === terminalId)
          ? withoutLiveProof(v, x, isPhraseControl(x))
          : x,
      ),
    })
  }

export const R305_BA_FACTORIES: {
  readonly answerAnonFlightControlWithReasonPhrase: (v: V) => Mutate
  readonly dropFlightControlLiveSessionProof: (v: P) => Mutate
} = {
  answerAnonFlightControlWithReasonPhrase,
  dropFlightControlLiveSessionProof,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BA_VARIANTS,
  factories: R305_BA_FACTORIES,
  families: {
    answerAnonFlightControlWithReasonPhrase: 'r305_ba_flight_anon_reason_phrase',
    dropFlightControlLiveSessionProof: 'r305_ba_flight_anon_reason_phrase',
  },
} as const satisfies ParameterizedMutatorFamily<R305BaMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
