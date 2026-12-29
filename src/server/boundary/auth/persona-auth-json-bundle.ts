// @closed-union
import type { JsonTokenCarrier } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isAuthRedirectTarget } from '../../core/http/next-flight.ts'
import { extractScrubbableCookieMapNeedles } from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaCredentialBundle,
} from '../custody/vault.ts'
import { bearerOf, cookieCodec, earliestJwtExpMs, getJsonPath } from './auth-credential-codec.ts'
import { challengedTokenScheme } from './http-auth-challenge.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import {
  selectLoginToken,
  discoverLoginTokenCandidates,
  isRefusal,
  sameDocument,
  type TokenReplayPurpose,
} from './persona-token-discovery.ts'

const BEARER_CARRIER: JsonTokenCarrier = { kind: 'authorization', scheme: 'Bearer' }

const isBearer = (carrier: JsonTokenCarrier): boolean =>
  carrier.kind === 'authorization' && carrier.scheme.toLowerCase() === 'bearer'

/** The one request header that carries `token`. */
export function tokenHeader(
  carrier: JsonTokenCarrier,
  token: string,
): { readonly name: string; readonly value: string } {
  switch (carrier.kind) {
    case 'authorization':
      return { name: 'Authorization', value: `${carrier.scheme} ${token}` }
    case 'header':
      return { name: carrier.name, value: token }
    default:
      return assertNever(carrier)
  }
}

/** `wwwAuthenticate` is the answer's challenge; `redirectTo` is where a `3xx` leads (never followed), else `null`. */
interface JsonLoginReplayAnswer {
  readonly status: number
  readonly body: string
  readonly wwwAuthenticate: string | null
  readonly redirectTo: URL | null
}

/**
 * Allowlist-bound replay of a GET on the probe target; `credential` is the header under test and `cookies` (when set) is
 * scoped to that target by the caller.
 */
export type JsonLoginReplayProbe = (
  credential: ReturnType<typeof tokenHeader> | null,
  cookies: PersonaCredentialBundle | undefined,
  purpose: TokenReplayPurpose,
) => Promise<JsonLoginReplayAnswer | null>

function buildJsonTokenSession(
  token: string,
  carrier: JsonTokenCarrier,
  refreshToken: string | null,
  scrubTokens: readonly string[],
  bundle?: PersonaCredentialBundle,
): MintedPersonaSession {
  const { name, value } = tokenHeader(carrier, token)
  return {
    ...(isBearer(carrier)
      ? { headerType: 'bearer' as const, value: token }
      : { headerType: 'header' as const, headerName: name, value }),
    expiresAt: earliestJwtExpMs([token]) ?? undefined,
    adapterUsed: 'json',
    scrubTokens: [token, ...(refreshToken ? [refreshToken] : []), ...scrubTokens],
    ...(bundle ? { bundle: { ...bundle, headers: { ...bundle.headers, [name]: value } } } : {}),
  }
}

/** A cookie session over its scoped jar (domain/path/Secure/expiry): `value` stays as the flat legacy view. */
function buildJsonCookieSession(
  bundle: PersonaCredentialBundle,
  priorScrubTokens: readonly string[],
): MintedPersonaSession {
  const cookies = new Map((bundle.cookies ?? []).map(({ name, value }) => [name, value]))
  return {
    headerType: 'cookie',
    value: cookieCodec.serializeCookieHeader(cookies),
    adapterUsed: 'json',
    scrubTokens: [...new Set([...extractScrubbableCookieMapNeedles(cookies), ...priorScrubTokens])],
    bundle,
  }
}

/** Where a login handed out its token, which is where its refresh hands out the next one. */
export type JsonTokenSource =
  | { readonly kind: 'authorization_header' }
  | { readonly kind: 'json_path'; readonly path: string }
  /** The session is its cookies: there is no token to read. */
  | { readonly kind: 'cookie_only' }

/** The token an accepted login or refresh response holds at `source`; `null` when it has none there. */
export function readSourcedToken(
  source: JsonTokenSource,
  headers: Headers,
  body: unknown,
): string | null {
  switch (source.kind) {
    case 'authorization_header':
      return bearerOf(headers.get('authorization'))
    case 'json_path':
      return getJsonPath(body, source.path)
    case 'cookie_only':
      return null
    default:
      return assertNever(source)
  }
}

/** What an accepted refresh response handed back: its `Set-Cookie` lines and its tokens. */
export interface JsonRefreshRotation {
  readonly headers: Headers
  readonly url: URL
  readonly accessToken: string | null
  /** The header the login proved or the operator declared: a rotated token is sent the same way. */
  readonly carrier: JsonTokenCarrier
  readonly refreshToken: string | null
}

/**
 * The session after an accepted refresh: rotated `Set-Cookie` records overlay the held jar (deletions included). A
 * token session needs a new access token and a cookie session a new cookie; without it the refresh fails closed.
 */
export function rotateJsonSession(
  current: MintedPersonaSession,
  rotation: JsonRefreshRotation,
): MintedPersonaSession {
  const rotated = cookieCodec.readSetCookie(rotation.headers, rotation.url)
  const bundle = rotated.length ? cookieCodec.merge(current.bundle, rotated) : current.bundle
  const priorScrubTokens = current.scrubTokens ?? []
  if (current.headerType === 'cookie') {
    if (!bundle || !rotated.some(cookie => !cookieCodec.isTombstone(cookie)))
      throw new PersonaAuthError('AUTH_FAILED', 'JSON refresh response set no session cookie.')
    return buildJsonCookieSession(bundle, priorScrubTokens)
  }
  if (!rotation.accessToken)
    throw new PersonaAuthError('AUTH_FAILED', 'JSON refresh response missing access token.')
  const cookies = new Map(rotated.map(({ name, value }) => [name, value]))
  const scrubTokens = [
    ...new Set([...extractScrubbableCookieMapNeedles(cookies), ...priorScrubTokens]),
  ]
  return buildJsonTokenSession(
    rotation.accessToken,
    rotation.carrier,
    rotation.refreshToken,
    scrubTokens,
    bundle,
  )
}

export interface JsonLoginSessionInputs {
  readonly loginUrl: URL
  readonly csrfCookies: readonly PersonaCookieRecord[]
  readonly tokenJsonPath: string | undefined
  /** Operator-declared token header; `undefined` = what the app's own `401` challenge names, then `Bearer`. */
  readonly tokenCarrier: JsonTokenCarrier | undefined
  readonly refreshToken: string | null
  /** Submitted secrets that must never be mistaken for a minted credential. */
  readonly submittedSecrets: readonly string[]
  /** Allowlist-bound replay probe: every discovered candidate (a lone one included) must pass it. */
  readonly probe: JsonLoginReplayProbe | null
}

/** Minted JSON-login session plus where its token came from and how it is sent (both drive its refresh). */
export interface JsonLoginSessionResult {
  readonly session: MintedPersonaSession
  readonly tokenSource: JsonTokenSource
  readonly carrier: JsonTokenCarrier
}

/** Why an accepted JSON login counts as signed in; `cookie_unproven` never mints a session. */
export type JsonLoginStanding =
  | { readonly kind: 'configured_token'; readonly path: string }
  | { readonly kind: 'response_header_token' }
  | { readonly kind: 'replay_confirmed_token'; readonly path: string }
  | { readonly kind: 'cookie_differs_from_anonymous' }
  | {
      readonly kind: 'cookie_unproven'
      readonly reason: 'same_as_anonymous' | 'probe_unavailable' | 'probe_error'
    }

type CookieStanding = Extract<
  JsonLoginStanding,
  { kind: 'cookie_differs_from_anonymous' | 'cookie_unproven' }
>

interface LoginToken {
  readonly token: string
  readonly standing: Exclude<JsonLoginStanding, CookieStanding>
  readonly carrier: JsonTokenCarrier
}

/** The page a redirect leads to. Its query is left out: it carries per-request `state` and return paths. */
const landingPage = ({ redirectTo }: JsonLoginReplayAnswer): string | null =>
  redirectTo && `${redirectTo.origin}${redirectTo.pathname}${redirectTo.hash}`

/** The cookie is sent to another page than an anonymous visitor, and that page is not a sign-in page. */
function landsElsewhere(
  anonymous: JsonLoginReplayAnswer,
  signedIn: JsonLoginReplayAnswer,
): boolean {
  const { redirectTo } = signedIn
  if (!redirectTo || !anonymous.redirectTo) return false
  return (
    landingPage(signedIn) !== landingPage(anonymous) &&
    !isAuthRedirectTarget(redirectTo.href, redirectTo.origin)
  )
}

/**
 * A 2xx login that sets a cookie may be an error envelope with a locale or anti-forgery cookie: its jar is a session only
 * when the probe target accepts it and answers it differently from an anonymous visitor.
 */
async function cookieStanding(
  probe: JsonLoginReplayProbe | null,
  bundle: PersonaCredentialBundle,
): Promise<CookieStanding> {
  if (!probe) return { kind: 'cookie_unproven', reason: 'probe_unavailable' }
  const anonymous = await probe(null, undefined, 'token_baseline')
  const signedIn = await probe(null, bundle, 'token_replay')
  if (!anonymous || !signedIn) return { kind: 'cookie_unproven', reason: 'probe_error' }
  if (anonymous.status === signedIn.status && sameDocument(anonymous, signedIn)) {
    if (!landsElsewhere(anonymous, signedIn))
      return { kind: 'cookie_unproven', reason: 'same_as_anonymous' }
    // A target that changes on every request differs without any session: anonymous visitors must share theirs.
    const again = await probe(null, undefined, 'token_baseline')
    if (!again || landingPage(again) !== landingPage(anonymous))
      return { kind: 'cookie_unproven', reason: 'probe_error' }
  }
  // An error answer to the cookie, or a throttled or failing baseline, says nothing about the session.
  if (signedIn.status >= 400 || (anonymous.status >= 400 && !isRefusal(anonymous.status)))
    return { kind: 'cookie_unproven', reason: 'probe_error' }
  return { kind: 'cookie_differs_from_anonymous' }
}

/** Where the refresh reads its next token, decided by what proved the login; an unproven cookie fails closed. */
function provenTokenSource(standing: JsonLoginStanding): JsonTokenSource {
  switch (standing.kind) {
    case 'response_header_token':
      return { kind: 'authorization_header' }
    case 'configured_token':
    case 'replay_confirmed_token':
      return { kind: 'json_path', path: standing.path }
    case 'cookie_differs_from_anonymous':
      return { kind: 'cookie_only' }
    case 'cookie_unproven':
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `JSON login set a cookie, but nothing proves it signed the account in (${standing.reason}). Set verifyPath to a ` +
          'page or API route that answers a signed-in account differently from an anonymous visitor.',
      )
    default:
      return assertNever(standing)
  }
}

async function readLoginToken(
  res: Response,
  body: unknown,
  inputs: JsonLoginSessionInputs,
  bundle: PersonaCredentialBundle | undefined,
): Promise<LoginToken | null> {
  const declared = inputs.tokenCarrier
  const headerSource = { kind: 'authorization_header' } as const
  const headerToken = readSourcedToken(headerSource, res.headers, body)
  if (headerToken)
    return {
      token: headerToken,
      standing: { kind: 'response_header_token' },
      carrier: declared ?? BEARER_CARRIER,
    }
  const { tokenJsonPath } = inputs
  // A configured tokenJsonPath is authoritative: a non-JSON/empty body (`body === null`) fails closed instead of
  // silently falling through to token discovery or a cookie-only session.
  if (tokenJsonPath) {
    const token = getJsonPath(body, tokenJsonPath)
    if (!token) {
      const shape = body === null ? 'a non-JSON or empty body' : 'a JSON body without it'
      throw new PersonaAuthError(
        'AUTH_FAILED',
        `JSON login succeeded (${res.status}) but tokenJsonPath "${tokenJsonPath}" was not found in response (${shape}).`,
      )
    }
    return {
      token,
      standing: { kind: 'configured_token', path: tokenJsonPath },
      carrier: declared ?? BEARER_CARRIER,
    }
  }
  const exclude = [
    ...inputs.submittedSecrets,
    ...(inputs.refreshToken ? [inputs.refreshToken] : []),
  ]
  const discovery = discoverLoginTokenCandidates(body, exclude)
  const hasCookieSession = Boolean(bundle?.cookies?.length)
  const { probe } = inputs
  let carrier = declared ?? BEARER_CARRIER
  let followsChallenge = declared === undefined
  const replay =
    probe &&
    (async (bearer: string | null, withSession: boolean, purpose: TokenReplayPurpose) => {
      const credential = bearer === null ? null : tokenHeader(carrier, bearer)
      const answer = await probe(credential, withSession ? bundle : undefined, purpose)
      // The baseline opens every pass, so decoys and candidate alike go under the scheme its own refusal asked for.
      if (followsChallenge && bearer === null && answer?.status === 401) {
        const scheme = challengedTokenScheme({
          'www-authenticate': answer.wwwAuthenticate ?? undefined,
        })
        if (scheme !== null) carrier = { kind: 'authorization', scheme }
      }
      return answer
    })
  // A candidate replay cannot confirm never becomes the bearer: with login cookies the login stands or falls by them
  // (`cookieStanding`); without any it fails closed.
  let selection = await selectLoginToken(discovery, { hasCookieSession, probe: replay })
  // A challenge may name only the gateway's scheme (`Negotiate`) while the API behind it takes `Bearer`: a scheme that
  // confirmed nothing gives way to it. This is a whole selection of its own, with its own baseline and decoys.
  if (!selection.token && followsChallenge && !isBearer(carrier)) {
    followsChallenge = false
    carrier = BEARER_CARRIER
    selection = await selectLoginToken(discovery, { hasCookieSession, probe: replay })
  }
  if (selection.token) {
    const { value: token, path } = selection.token
    return { token, standing: { kind: 'replay_confirmed_token', path }, carrier }
  }
  if (selection.verdict !== 'none' && !hasCookieSession) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      `JSON login returned HTTP ${res.status} with ${discovery.candidates.length} credential-shaped fields ` +
        `but none could be confirmed (${selection.reason}). Specify tokenJsonPath or verifyPath.`,
    )
  }
  return null
}

export async function assembleJsonLoginSession(
  res: Response,
  body: unknown,
  inputs: JsonLoginSessionInputs,
): Promise<JsonLoginSessionResult> {
  const loginCookies = cookieCodec.readSetCookie(res.headers, inputs.loginUrl)
  // Prefetch cookies accompany a session cookie minted by login. They cannot establish a session on their own.
  const bundle = cookieCodec.merge(undefined, loginCookies)?.cookies?.length
    ? cookieCodec.merge(undefined, [...inputs.csrfCookies, ...loginCookies])
    : undefined
  const found = await readLoginToken(res, body, inputs, bundle)
  if (found) {
    const cookies = new Map((bundle?.cookies ?? []).map(({ name, value }) => [name, value]))
    const scrubTokens = extractScrubbableCookieMapNeedles(cookies)
    const { token, standing, carrier } = found
    const { refreshToken } = inputs
    const session = buildJsonTokenSession(token, carrier, refreshToken, scrubTokens, bundle)
    return { session, tokenSource: provenTokenSource(standing), carrier }
  }
  // The scoped jar keeps `frameForSessionOrigin` from widening a login-host cookie to every allowlisted origin.
  if (bundle?.cookies?.length)
    return {
      tokenSource: provenTokenSource(await cookieStanding(inputs.probe, bundle)),
      session: buildJsonCookieSession(bundle, []),
      carrier: inputs.tokenCarrier ?? BEARER_CARRIER,
    }
  throw new PersonaAuthError(
    'AUTH_FAILED',
    `JSON login returned HTTP ${res.status} without Set-Cookie headers or a recognizable token field. ` +
      'Specify tokenJsonPath or verify the login endpoint.',
  )
}
