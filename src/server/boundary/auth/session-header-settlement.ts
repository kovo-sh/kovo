/**
 * What a browser sign-in keeps of the headers it was issued: the proofs of its origins (`issued-session-custody.ts`)
 * turned into the headers its session sends, the custody record beside them (`SignInHeaderCustody`) and the values to
 * redact. Whether the cookies are a session is decided here too, on the wire: a harmless cookie never stands in for one.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import { cookieSlotReaches } from '../../core/http/cookie-scope.ts'
import type { MintedPersonaSession, PersonaCookieRecord } from '../custody/vault.ts'
import {
  isTrustworthyCookieOrigin,
  orderCookiesByPathSpecificity,
} from '../custody/vault-bundle.ts'
import { heldHeaders } from '../custody/vault-header-custody.ts'
import type { CookieEvidence, UnprovenReason } from './issued-session-header-proof.ts'
import {
  proveIssuedSessionHeaders,
  type ProvenOrigin,
  type SignInPass,
} from './issued-session-custody.ts'
import type { SessionHeaderCandidates } from './issued-session-headers.ts'
import { allowlistOrigins } from './persona-auth-cookies.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { Throttled } from './sign-in-failure.ts'

type ProofInput = Parameters<typeof proveIssuedSessionHeaders>[0]
interface HeldCookies {
  readonly cookies: readonly PersonaCookieRecord[]
}

export interface SettledSessionHeaders {
  /** The headers the session sends per origin: operator-declared ones and the proven ones. */
  readonly headersByOrigin: Map<string, Record<string, string>>
  /** Origins with a proven header, and every proven value. */
  readonly provenOrigins: ReadonlySet<string>
  readonly provenValues: readonly string[]
  readonly custody: MintedPersonaSession['headerCustody']
  /** Every value either sign-in was issued: a secret whatever its proof says, also when the session never sends it. */
  readonly scrub: readonly string[]
  readonly unproven: readonly UnprovenReason[]
  /** `undecided` only after a first sign-in: a second one then decides, unless something else is the session. */
  readonly cookies: CookieEvidence
  /** A second sign-in has to decide; everything above then holds without any proven header. */
  readonly needsSecondSignIn: boolean
}

/** A completed sign-in whose headers proved no session, with nothing else that did. */
export class UnprovenSessionHeadersError extends PersonaAuthError {
  static {
    brandAcrossModuleCopies(this, 'UnprovenSessionHeadersError')
  }

  constructor(message: string) {
    super('AUTH_FAILED', message)
  }
}

const NEXT_STEP: Readonly<Record<UnprovenReason, string>> = {
  repeated_value:
    'The headers the app insists on had the same value on both sign-ins, as a tenant selector or a static key has: ' +
    'use a token-based persona, or a header the app mints on every sign-in.',
  independent_parts:
    "The app accepts one sign-in's header among another's, so they are not one session: use a token-based persona.",
  not_verified: 'The app accepts a made-up value in place of a header, so it is no credential.',
  no_private_witness:
    'Set the persona verify path to a page that answers 401 or redirects to the sign-in page when signed out.',
  unstable: 'The headers stopped working while Kovo replayed them: use a token-based persona.',
  replay_failed: 'A replayed request failed: test the persona again.',
  second_sign_in_failed:
    'Let this account sign in twice in a row, or use a cookie-based or token-based persona.',
  shared_across_personas:
    'Another persona of this project holds the same header value, as a key of the whole organization has: ' +
    'use a cookie-based or token-based persona that signs in as this account alone.',
}

/** Why the headers issued by a sign-in on `loginUrl` are no session, and what to do about it. */
export function unprovenHeadersMessage(
  loginUrl: string,
  reasons: readonly UnprovenReason[],
): string {
  const next = reasons.map(reason => NEXT_STEP[reason]).join(' ')
  return (
    `Browser login on ${loginUrl} issued request headers, but no replayed GET proved that they alone sign the persona ` +
    `in (${reasons.join(', ')}). ${next}`
  )
}

/**
 * Refuse a session whose qualified header another persona of the project already holds: the app cannot tell the two
 * apart by it. Nothing may be awaited between this and storing the session, or two sign-ins would miss each other.
 */
export function assertPersonalCredentials(
  loginUrl: string,
  session: MintedPersonaSession,
  peerCredentials: ReadonlySet<string>,
): void {
  const own = [...heldHeaders(session).values()].flat()
  if (own.some(([, value]) => peerCredentials.has(value)))
    throw new UnprovenSessionHeadersError(
      unprovenHeadersMessage(loginUrl, ['shared_across_personas']),
    )
}

/** The `Cookie` header a browser holding `cookies` sends to `url` (RFC 6265 §5.4); null for none. */
function cookieHeaderFor(cookies: readonly PersonaCookieRecord[], url: string): string | null {
  const target = new URL(url)
  const sent = cookies.filter(
    cookie =>
      cookieSlotReaches(cookie, target) && (!cookie.secure || isTrustworthyCookieOrigin(target)),
  )
  if (sent.length === 0) return null
  return orderCookiesByPathSpecificity(sent)
    .map(({ name, value }) => `${name}=${value}`)
    .join('; ')
}

/** Every candidate value of a sign-in, whatever it turns out to be. */
export const candidateValues = (
  byOrigin: ReadonlyMap<string, ReadonlyMap<string, string>>,
): string[] => [...byOrigin.values()].flatMap(headers => [...headers.values()])

export const candidateHeaders = (
  candidates: ReadonlyMap<string, SessionHeaderCandidates>,
): Map<string, ReadonlyMap<string, string>> =>
  new Map([...candidates].map(([origin, { headers }]) => [origin, headers]))

/** The headers an origin's proof lets the session send; none for a cookie session or no session. */
function sentBy(proof: ProvenOrigin): Map<string, string> {
  switch (proof.kind) {
    case 'proven':
      return new Map([
        ...proof.credential.map(({ name, value }) => [name, value] as const),
        ...proof.identifier,
      ])
    case 'cookie_session':
    case 'unproven':
      return new Map()
    default:
      return assertNever(proof)
  }
}

function logProof(persona: string, origin: string, names: string[], proof: ProvenOrigin): void {
  if (proof.kind === 'cookie_session') return
  const event =
    proof.kind === 'proven'
      ? {
          type: 'auth.session_headers.captured',
          names: proof.credential.map(({ name }) => name),
          basis: [...new Set(proof.credential.map(({ basis }) => basis))],
          identifier: [...proof.identifier.keys()],
          companions: [...proof.companions.keys()],
        }
      : { type: 'auth.session_headers.unproven', names, reason: proof.reason }
  console.info(JSON.stringify({ ...event, persona, origin }))
}

/**
 * What a sign-in's cookies are once every origin's candidates were replayed. Where no replay told the two apart (the page
 * only sends `POST`s, or reads public pages), a header only later answers issued is either a workspace id of a data call
 * or the session an app trades its sign-in for. A second sign-in tells: a selector repeats, a session is minted again.
 */
function cookieEvidence(
  { candidates, cookies, pass }: Pick<ProofInput, 'candidates' | 'pass'> & HeldCookies,
  proofs: readonly ProvenOrigin[],
): CookieEvidence {
  if (proofs.some(proof => proof.kind === 'cookie_session')) return 'stand'
  if (
    cookies.length === 0 ||
    [...candidates.values()].some(({ issuedBySignIn }) => issuedBySignIn) ||
    !proofs.every(proof => proof.kind === 'unproven' && proof.cookies === 'undecided')
  )
    return 'contested'
  switch (pass.kind) {
    case 'first':
      return 'undecided'
    case 'second': {
      const { first } = pass
      const repeated = [...candidates].every(([origin, { headers }]) =>
        [...headers].every(([name, value]) => first.byOrigin.get(origin)?.get(name) === value),
      )
      return first.cookies === 'undecided' && repeated ? 'stand' : 'contested'
    }
    default:
      return assertNever(pass)
  }
}

/** Prove and settle the candidates of one completed sign-in. */
export async function settleSessionHeaders(
  input: Omit<ProofInput, 'cookieFor'> &
    HeldCookies & {
      readonly persona: string
      /** Operator-declared headers (`loginConfig.headers`): each keeps its declared value on every allowed origin. */
      readonly declared: Readonly<Record<string, string>>
    },
): Promise<Result<SettledSessionHeaders, Throttled>> {
  const { persona, cookies, declared, ...proofInput } = input
  const issued = candidateHeaders(input.candidates)
  const headersByOrigin = new Map<string, Record<string, string>>()
  if (Object.keys(declared).length > 0)
    for (const origin of allowlistOrigins(input.scope.allowlist))
      headersByOrigin.set(origin, { ...declared })
  const proved = await proveIssuedSessionHeaders({
    ...proofInput,
    cookieFor: url => cookieHeaderFor(cookies, url),
  })
  if (isErr(proved)) return proved
  const proofs = proved.value
  const { pass } = input
  const scrub = [
    ...new Set([
      ...candidateValues(issued),
      ...(pass.kind === 'second' ? candidateValues(pass.first.byOrigin) : []),
    ]),
  ]
  /** Every issued value stays a primary needle; storing the session drops the ones it still sends from `retired`. */
  const custodyOf = (
    minted: ReadonlyMap<string, readonly string[]>,
    companions: ReadonlyMap<string, Record<string, string>>,
  ): SettledSessionHeaders['custody'] =>
    scrub.length === 0
      ? undefined
      : {
          minted: Object.fromEntries(minted),
          companions: Object.fromEntries(companions),
          retired: scrub,
        }
  if (proofs.kind === 'needs_second_sign_in')
    return ok({
      ...{ headersByOrigin, provenOrigins: new Set<string>(), provenValues: [], scrub },
      ...{ custody: custodyOf(new Map(), new Map()), unproven: [] },
      ...{ cookies: proofs.cookies, needsSecondSignIn: true },
    })

  const declaredNames = new Set(Object.keys(declared).map(name => name.toLowerCase()))
  const undeclared = (headers: Iterable<readonly [string, string]>) =>
    [...headers].filter(([name]) => !declaredNames.has(name.toLowerCase()))
  const provenOrigins = new Set<string>()
  const provenValues: string[] = []
  const minted = new Map<string, readonly string[]>()
  const companions = new Map<string, Record<string, string>>()
  for (const [origin, proof] of proofs.byOrigin) {
    logProof(persona, origin, [...(issued.get(origin)?.keys() ?? [])], proof)
    if (proof.kind !== 'proven') continue
    const beside = undeclared(proof.companions)
    if (beside.length > 0) companions.set(origin, Object.fromEntries(beside))
    provenOrigins.add(origin)
    const sent = undeclared(sentBy(proof))
    headersByOrigin.set(origin, { ...headersByOrigin.get(origin), ...Object.fromEntries(sent) })
    const names = undeclared(proof.credential.map(({ name, value }) => [name, value] as const))
    if (names.length > 0)
      minted.set(
        origin,
        names.map(([name]) => name),
      )
    provenValues.push(...proof.credential.map(({ value }) => value))
  }
  const settled = [...proofs.byOrigin.values()]
  const unproven = [...new Set(settled.flatMap(p => (p.kind === 'unproven' ? [p.reason] : [])))]
  return ok({
    headersByOrigin,
    provenOrigins,
    provenValues,
    custody: custodyOf(minted, companions),
    scrub,
    unproven,
    cookies: cookieEvidence(input, settled),
    needsSecondSignIn: false,
  })
}
