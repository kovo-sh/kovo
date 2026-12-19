/**
 * Whole-request host-custody judge of the isolated-session exemption: a run-isolated persona session (its own minted
 * login) may end ITSELF without bricking the shared persona, but only when no carrier of the request can address any
 * other session or principal. Every carrier is judged, by value, against host custody:
 *
 *  - path ROUTE segments (before the session segment): fail closed on a dynamic id shape (`path-shape.ts`, the shared
 *    route-shape primitive) or a host-custody value, unless the value is the session's own minted credential value;
 *  - path MEMBER segments (after the session segment) and `;param` values, every query value, every body value (decoded
 *    by its declared wire codec) and every caller header outside the RFC transport framing set: default-deny, admitted
 *    ONLY when the value is the isolated session's own minted credential value (or, for a header, exactly the value the
 *    isolated session itself sends under that name);
 *  - the whole request (path, query, body, every caller header): fail closed when it carries any OTHER host-custody
 *    credential value (a shared persona's or a sibling isolated session's token / cookie).
 *
 * A hop riding exactly its round's own isolated login generation (`isolated_generation` account) also admits a value
 * proven by that login's own provenance (`isolated-login-provenance.ts`); every other judge passes no provenance.
 *
 * A principal id is never admitted as a member, even the persona's own: the isolated session shares its principal with
 * the shared persona session, so a principal-addressed end can reach the shared session too.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  isPrincipalCredentialHeader,
} from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { HOP_BY_HOP_HEADERS } from '../../core/http/hop-by-hop.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  type AccountCustody,
  roundOwnedRotatableAccount,
  SHARED_IMMUTABLE_ACCOUNT,
  type SharedPrincipalAddress,
  sessionOwnSecrets,
} from './broker-session-generations.ts'
import {
  type CarrierBody,
  type CarrierRequest,
  carriedValues,
  carriesAnyValue,
} from './session-end-carrier-values.ts'
import { sessionEndPathCarriers } from './session-destructive-vocabulary.ts'
import {
  loginForeignValues,
  loginProvenAdmits,
  NO_ROUND_LOGIN_PROVENANCE,
  type RoundLoginProvenance,
} from './isolated-login-provenance.ts'
import { credentialBareForms } from '../../core/http/auth-credentials.ts'

/**
 * Which session a persona request rides, as the session-end shield sees it:
 *  - `shared`: the shared persona session (never exempt);
 *  - `isolated_declared`: admission saw a DECLARED isolated session whose minted custody is not resolved yet, so only
 *    the path shape is judged there; the exchange stage, before every wire hop, re-judges with the minted custody;
 *  - `isolated_minted`: the EFFECTIVE isolated session with its own minted credential values and the run's other
 *    host-custody credential values.
 */
export type SessionEndCustody =
  | { readonly kind: 'shared' }
  | { readonly kind: 'isolated_declared' }
  | {
      readonly kind: 'isolated_minted'
      /** The isolated session's own minted credential values, provenance-masked (`sessionOwnSecrets`). */
      readonly ownValues: ReadonlySet<string>
      /** Typed identity of the principal the session-end request may present (never the request's own headers). */
      readonly principal: SessionEndPrincipal
      /** Every other host-custody credential value of the run (shared personas, sibling isolated sessions). */
      readonly foreignValues: readonly string[]
    }

/**
 * The principal a minted session-end custody admits on caller credential headers, by host-typed identity:
 *  - `isolated_session`: the run-isolated session the request rides; a caller header is its own only when it is
 *    exactly what that host-minted session sends itself under that name (`ownHeaderDigests`: the SHA-256 of each
 *    minted header value, so the custody never holds a credential value beyond `ownValues`);
 *  - `round_owned_generation`: one round-owned isolated login generation a cross-principal revocation targets (C104a
 *    E4). Its minted headers are not replayed, so a caller principal-credential header is attributed to it only by
 *    provenance (the header carries one of that generation's own minted values); the caller's own raw header values
 *    are never compared against themselves.
 */
export type SessionEndPrincipal =
  | { readonly kind: 'isolated_session'; readonly ownHeaderDigests: ReadonlyMap<string, string> }
  | { readonly kind: 'round_owned_generation'; readonly generation: GenerationId }

export const SHARED_SESSION_END_CUSTODY: SessionEndCustody = { kind: 'shared' }
export const DECLARED_ISOLATED_SESSION_END_CUSTODY: SessionEndCustody = {
  kind: 'isolated_declared',
}

/**
 * Minted custody of the effective isolated session: its own values from its minted headers, and every host-custody
 * value (`hostCustody`: vault personas, registered run secrets, principal custody, exchange-minted secrets) that is
 * not its own.
 */
export function mintedSessionEndCustody(input: {
  readonly personaHandle: string
  readonly sessionHeaders: HeaderBag
  readonly hostCustody: readonly NamedSecret[]
}): SessionEndCustody {
  const own = sessionOwnSecrets(`isolated:${input.personaHandle}`, { ...input.sessionHeaders })
  const ownValues = new Set(own.map(secret => secret.value))
  const foreign = new Set<string>()
  for (const { value } of input.hostCustody) {
    const trimmed = value.trim()
    if (trimmed.length > 0 && !ownValues.has(trimmed)) foreign.add(trimmed)
  }
  const ownHeaderDigests = new Map(
    Object.entries(input.sessionHeaders ?? {}).map(([name, value]) => [
      name.toLowerCase(),
      headerValueDigest(value),
    ]),
  )
  return {
    kind: 'isolated_minted',
    ownValues,
    principal: { kind: 'isolated_session', ownHeaderDigests },
    foreignValues: [...foreign],
  }
}

/** SHA-256 hex of one trimmed header value (minted-header identity without holding the value). */
function headerValueDigest(value: string): string {
  return createHash('sha256').update(value.trim(), 'utf8').digest('hex')
}

/** A request body as the exemption judges it: absent, text under a decodable wire codec, or opaque (never proven). */
export type SessionEndBody = CarrierBody

export const NO_SESSION_END_BODY: SessionEndBody = { kind: 'none' }

function headerValue(headers: HeaderBag, name: string): string | undefined {
  return Object.entries(headers ?? {}).find(([key]) => key.toLowerCase() === name)?.[1]
}

/**
 * The body the request actually carries, by its declared wire codec: JSON (`application/json`, `+json`, or no
 * content type, the broker's JSON-document default), `application/x-www-form-urlencoded`, else opaque. A non-identity
 * `content-encoding` or structured multipart parts are opaque. An empty body is none.
 */
export function sessionEndBodyOf(
  body: string | Buffer | undefined,
  headers: HeaderBag,
  hasMultipartParts: boolean,
): SessionEndBody {
  const text = typeof body === 'string' ? body : (body?.toString('latin1') ?? '')
  if (hasMultipartParts) return { kind: 'opaque', text }
  if (text.length === 0) return NO_SESSION_END_BODY
  const encoding = headerValue(headers, 'content-encoding')?.trim().toLowerCase()
  if (encoding && encoding !== 'identity') return { kind: 'opaque', text }
  const mediaType = headerValue(headers, 'content-type')?.split(';', 1)[0]?.trim().toLowerCase()
  if (mediaType === undefined || mediaType === 'application/json' || mediaType.endsWith('+json'))
    return { kind: 'json', text }
  if (mediaType === 'application/x-www-form-urlencoded') return { kind: 'form', text }
  return { kind: 'opaque', text }
}

/**
 * One session-end request as the exemption judges it: every carrier the caller controls (`callerHeaders` are the
 * caller-supplied headers, never the host-injected persona credential headers).
 */
export type SessionEndRequest = CarrierRequest

/**
 * RFC transport framing a caller header may carry without naming a target: hop-by-hop framing, representation /
 * negotiation metadata, request provenance and anti-forgery replay (the shared wire vocabularies). Every other caller
 * header is a potential session / principal selector and is default-deny.
 */
// @syntactic-regex: wire-grammar
const TRANSPORT_FRAMING_HEADERS: ReadonlySet<string> = new Set([
  ...HOP_BY_HOP_HEADERS,
  ...ANTI_FORGERY_HEADER_NAMES,
  'accept',
  'accept-language',
  'content-type',
  'user-agent',
  'origin',
  'referer',
  'cache-control',
  'pragma',
  'x-requested-with',
])

/** Every urlencoded value of `text` (keys are field names); no pairs = no values. */
function formValues(text: string): string[] {
  return [...new URLSearchParams(text)].map(([, value]) => value)
}

/**
 * Every leaf of a JSON document, `null` when it cannot be proven: undecodable JSON, a non-string leaf (number,
 * boolean, null) or a nested empty container. An empty top-level object / array carries no value. Iterative walk,
 * linear in the already-bounded request body.
 */
function jsonStringLeaves(text: string): string[] | null {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch {
    return null // an undecodable body is never proven to carry only the session's own id
  }
  const children = (value: object): unknown[] =>
    Array.isArray(value) ? value : Object.values(value as Record<string, unknown>)
  if (doc !== null && typeof doc === 'object' && children(doc).length === 0) return []
  const leaves: string[] = []
  const pending: unknown[] = [doc]
  while (pending.length > 0) {
    const value = pending.pop()
    if (typeof value === 'string') leaves.push(value)
    else if (value === null || typeof value !== 'object') return null
    else {
      const nested = children(value)
      if (nested.length === 0) return null
      pending.push(...nested)
    }
  }
  return leaves
}

/** Every value the body carries (`null` = an opaque or undecodable body, never proven). */
function bodyValues(body: SessionEndBody): string[] | null {
  switch (body.kind) {
    case 'none':
      return []
    case 'json':
      return jsonStringLeaves(body.text)
    case 'form':
      return formValues(body.text)
    case 'opaque':
      return null
    default:
      return assertNever(body, 'SessionEndBody')
  }
}

/**
 * Per-hop account custody of a session-end request that rides NO persona (`broker-session-generations.ts`):
 * `shared_immutable` when any carrier holds a host-custody credential value by EXACT value (`carriedValues`; an opaque
 * body may hold one, so it fails closed), else `round_owned_rotatable` carrying whether its target names a shared
 * scan persona's attested own principal (`sharedPrincipal`, `persona-self-principal.ts`).
 */
export function unboundRequestAccountCustody(
  request: SessionEndRequest,
  hostCustody: readonly NamedSecret[],
  sharedPrincipal: SharedPrincipalAddress,
): AccountCustody {
  const carriesCustody = carriesAnyValue(
    carriedValues(request),
    hostCustody.map(secret => secret.value),
  )
  return carriesCustody ? SHARED_IMMUTABLE_ACCOUNT : roundOwnedRotatableAccount(sharedPrincipal)
}

/** A dynamic id shape (UUID / numeric / long hex) per the shared route-shape normalizer. */
function isDynamicIdShape(segment: string): boolean {
  return normalizePathTemplate(`/${segment}`) === '/:id'
}

/**
 * True when every carrier of a structurally single-session end (`isSessionScopedEndRequest`) is proven to address
 * ONLY the minted isolated session (module doc). `custody` must be the EFFECTIVE minted isolated session.
 */
export function sessionEndCarriersAreOwn(
  request: SessionEndRequest,
  custody: Extract<SessionEndCustody, { kind: 'isolated_minted' }>,
  login: RoundLoginProvenance,
): boolean {
  const foreign = loginForeignValues(custody.foreignValues, login)
  const isOwn = (value: string): boolean =>
    value.length > 0 && (custody.ownValues.has(value) || loginProvenAdmits(login, value, foreign))
  if (carriesAnyValue(carriedValues(request), foreign)) return false
  for (const { position, value } of sessionEndPathCarriers(request.pathAndQuery)) {
    if (isOwn(value)) continue
    if (position === 'member' || isDynamicIdShape(value)) return false
  }
  const query = request.pathAndQuery.split('#', 1)[0] ?? ''
  const queryAt = query.indexOf('?')
  if (queryAt >= 0 && !formValues(query.slice(queryAt + 1)).every(isOwn)) return false
  const values = bodyValues(request.body)
  if (values === null || !values.every(isOwn)) return false
  return Object.entries(request.callerHeaders ?? {}).every(([rawName, rawValue]) => {
    const name = rawName.trim().toLowerCase()
    const value = rawValue.trim()
    return (
      TRANSPORT_FRAMING_HEADERS.has(name) ||
      isOwn(value) ||
      credentialBareForms(value).some(bare => loginProvenAdmits(login, bare, foreign)) ||
      headerPresentsPrincipal(name, value, custody)
    )
  })
}

/** True when caller header `name: value` presents the custody's own typed principal ({@link SessionEndPrincipal}). */
function headerPresentsPrincipal(
  name: string,
  value: string,
  custody: Extract<SessionEndCustody, { kind: 'isolated_minted' }>,
): boolean {
  const { principal } = custody
  switch (principal.kind) {
    case 'isolated_session':
      return principal.ownHeaderDigests.get(name) === headerValueDigest(value)
    case 'round_owned_generation':
      return (
        isPrincipalCredentialHeader(name, NO_ATTESTED_HEADER_NAMES) &&
        headerCarriesAny(value, custody.ownValues)
      )
    default:
      return assertNever(principal, 'SessionEndPrincipal')
  }
}

/**
 * C104a E4: one round-owned isolated login generation, host-minted by {@link isolatedGenerationId} from the isolated
 * session cache (never a shared scan persona session, which has no generation there).
 */
export type GenerationId = string & { readonly __brand: 'IsolatedGenerationId' }

/** The generation id of one cached isolated login: persona, opaque cache-entry handle and login ordinal label. */
export function isolatedGenerationId(input: {
  readonly personaHandle: string
  readonly entryHandle: string
  readonly label: string
}): GenerationId {
  return `${input.personaHandle}@${input.entryHandle}#${input.label}` as GenerationId
}

/** The caller round's own isolated login generations, each with its own minted credential values (`ownSecrets`). */
export type RoundOwnedGenerations = ReadonlyMap<GenerationId, ReadonlySet<string>>

/**
 * Pre-send host custody of a cross-principal session-revocation probe (C104a E4): `held` ONLY when the hop rides no
 * persona (anonymous or a round-owned wire-minted account) and re-enters a live exclusive `EXCLUSIVE_PROVE` hold of its
 * caller's round, carrying that round's own generations and every other host-custody credential value of the run.
 */
export type IsolatedRevocationCustody =
  | { readonly kind: 'unheld' }
  | {
      readonly kind: 'held'
      readonly roundOwnedGenerations: RoundOwnedGenerations
      readonly hostCustody: readonly NamedSecret[]
    }

export const UNHELD_ISOLATED_REVOCATION: IsolatedRevocationCustody = Object.freeze({
  kind: 'unheld',
})

/** True when any carrier of `request` holds any credential value of a round-owned generation (exact value). */
export function carriesRoundOwnedGeneration(
  request: SessionEndRequest,
  generations: RoundOwnedGenerations,
): boolean {
  const carried = carriedValues(request)
  return [...generations.values()].some(values => carriesAnyValue(carried, values))
}

/** True when one caller header value holds any of `values` by exact value under the header wire grammar. */
function headerCarriesAny(value: string, values: ReadonlySet<string>): boolean {
  const header = carriedValues({
    pathAndQuery: '',
    body: NO_SESSION_END_BODY,
    callerHeaders: { value },
  })
  return carriesAnyValue(header, values)
}

/**
 * The ONE round-owned generation a cross-principal single-session end addresses, or `null` (fail closed): exactly one
 * round-owned generation's credential values ride the carriers, no other host-custody value (a shared scan persona's,
 * a sibling generation's) rides any carrier, and every carrier is proven against that generation by
 * {@link sessionEndCarriersAreOwn} under the typed `round_owned_generation` principal (a caller credential header is
 * attributed to the target only when it carries that generation's own minted value).
 */
export function isolatedRevocationTarget(
  request: SessionEndRequest,
  held: Extract<IsolatedRevocationCustody, { kind: 'held' }>,
): GenerationId | null {
  const carried = carriedValues(request)
  const targets = [...held.roundOwnedGenerations].filter(([, values]) =>
    carriesAnyValue(carried, values),
  )
  const [target] = targets
  if (targets.length !== 1 || target === undefined) return null
  const [targetGen, ownValues] = target
  const foreign = new Set<string>()
  const addForeign = (value: string): void => {
    const trimmed = value.trim()
    if (trimmed.length > 0 && !ownValues.has(trimmed)) foreign.add(trimmed)
  }
  for (const { value } of held.hostCustody) addForeign(value)
  for (const [id, values] of held.roundOwnedGenerations)
    if (id !== targetGen) for (const value of values) addForeign(value)
  const custody = {
    kind: 'isolated_minted' as const,
    ownValues,
    principal: { kind: 'round_owned_generation' as const, generation: targetGen },
    foreignValues: [...foreign],
  }
  return sessionEndCarriersAreOwn(request, custody, NO_ROUND_LOGIN_PROVENANCE) ? targetGen : null
}

const NO_ATTESTED_HEADER_NAMES: ReadonlySet<string> = new Set()
