/**
 * Round-isolated login provenance of a session-end hop (`AccountCustody` `isolated_generation`).
 *
 * A round that rides its OWN minted isolated login generation of a scan persona may end that one session carrying a
 * selector value the login itself handed it, beyond the minted header credential (a refresh token or a storage /
 * intercepted token of that login's own response). Every such value is admitted ONLY when all three hold:
 *  (a) the hop's effective persona headers are EXACTLY one cached isolated login generation's own minted headers (never
 *      a shared vault persona session, a re-auth refresh or a failed mint: those stay `shared_immutable`);
 *  (b) the value was first observed in THAT generation's own login (`SessionGeneration.loginObserved`), or it is an
 *      unverified, duplicate-key-free compact JWS (`alg: none`, or a signature the host never checks) whose string or
 *      safe-integer `sub` exactly equals a principal id that generation's own login (a login JWT `sub`, or an id its
 *      own isolated responses differentially attest: an opaque login's `/me`-style read), or
 *      another persona's isolated login generation cached under the SAME round session key and origin (a
 *      forced-session-invalidation subject), attests;
 *  (c) no carrier holds any other host-custody credential value (shared persona, sibling round generation, registered
 *      secret) or any foreign principal id (a foreign JWT `sub` outside this round's isolated generations, a shared
 *      persona's attested own principal id). A login value that collides with foreign custody is never admitted as own, and a generation principal id that collides
 *      with a foreign principal id never admits a JWT.
 * Anything else (an arbitrary query value, a sibling session id, `{all:true}`, a numeric user id) stays denied: the
 * shield's default-deny carrier judge (`sessionEndCarriersAreOwn`) only gains these proven values.
 */
import type { NamedSecret } from '../../redact.ts'
import {
  type AccountCustody,
  type SessionGeneration,
  SHARED_IMMUTABLE_ACCOUNT,
  sessionOwnSecrets,
} from './broker-session-generations.ts'
import { parseCompactJws } from './broker-wire-custody.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'

/** Login provenance a single-session end may draw own carrier values from (module doc). */
export type RoundLoginProvenance =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'round_isolated_login'
      /** Values first observed in the generation's own login that no foreign custody holds. */
      readonly ownValues: ReadonlySet<string>
      /**
       * `sub` claims of the generation's and same-round isolated generations' login JWTs plus the round's isolated
       * attested own principal ids, minus foreign principal ids (empty when a foreign JWS's claims repeat a key).
       */
      readonly principalIds: ReadonlySet<string>
      /** Foreign principal ids: foreign custody JWT `sub` claims and shared personas' attested own principal ids. */
      readonly foreignPrincipalIds: ReadonlySet<string>
    }

export const NO_ROUND_LOGIN_PROVENANCE: RoundLoginProvenance = Object.freeze({ kind: 'none' })

/** The login provenance an account custody grants: only an `isolated_generation` account carries one. */
export function roundLoginProvenanceOf(account: AccountCustody): RoundLoginProvenance {
  return account.kind === 'isolated_generation' ? account.login : NO_ROUND_LOGIN_PROVENANCE
}

/** Canonical (unpadded, re-encodable) base64url JSON object segment; `null` otherwise. */
function jsonObjectSegment(segment: string): Record<string, unknown> | null {
  const bytes = Buffer.from(segment, 'base64url')
  if (bytes.toString('base64url') !== segment) return null
  try {
    const parsed: unknown = JSON.parse(bytes.toString('utf8'))
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null // not a JSON object segment: never a JWT
  }
}

/**
 * Decoded header + claims of a structurally valid compact JWS whose header AND claims bodies are duplicate-key free
 * (`parseCompactJws` `claimKeys === null` on a duplicate claim key at any depth), else `null`: a duplicated key's
 * last-wins `JSON.parse` would erase an earlier value (`{"sub":<shared>,"sub":<subject>}`) before the leaf scan.
 */
function decodeCompactJws(
  value: string,
): { readonly header: Record<string, unknown>; readonly claims: Record<string, unknown> } | null {
  const parsed = parseCompactJws(value)
  if (parsed === null || parsed.claimKeys === null) return null
  const [h = '', p = ''] = value.split('.')
  const header = jsonObjectSegment(h)
  const claims = jsonObjectSegment(p)
  return header && claims ? { header, claims } : null
}

/** A `sub` claim as a principal id: a non-blank string (trimmed) or a safe integer (`String`), else `null`. */
function subjectId(sub: unknown): string | null {
  if (typeof sub === 'number') return Number.isSafeInteger(sub) ? String(sub) : null
  return typeof sub === 'string' && sub.trim().length > 0 ? sub.trim() : null
}

/** The normalized `sub` claim ({@link subjectId}) of a duplicate-key-free compact JWS value, else `null`. */
function jwsSubject(value: string): string | null {
  return subjectId(decodeCompactJws(value)?.claims.sub)
}

/** A compact JWS whose claims body repeats a key: its attested `sub` set is ambiguous (fail closed). */
function ambiguousJws(value: string): boolean {
  return parseCompactJws(value)?.claimKeys === null
}

/** Every scalar leaf of a decoded JSON object (strings verbatim, numbers / booleans by JSON spelling). */
function scalarLeaves(doc: Record<string, unknown>): string[] {
  const out: string[] = []
  const pending: unknown[] = [doc]
  while (pending.length > 0) {
    const value = pending.pop()
    if (typeof value === 'string') out.push(value.trim())
    else if (typeof value === 'number' || typeof value === 'boolean')
      out.push(JSON.stringify(value))
    else if (Array.isArray(value)) pending.push(...value)
    else if (value !== null && typeof value === 'object') pending.push(...Object.values(value))
  }
  return out
}

/**
 * Account custody of a hop riding persona credentials (module doc (a)): `isolated_generation` with the generation's
 * login provenance when its effective `sessionHeaders` are exactly `generation`'s own minted headers, else
 * `shared_immutable`. `hostCustody` is every host-custody credential value of the run (the generation's own entries are
 * recognised by identity); `sharedPrincipalIds` are the shared personas' attested own principal ids; `roundGenerations`
 * are the OTHER personas' isolated login generations cached under the same round session key and origin. Their
 * credential values stay foreign carriers; only the principal ids their login JWTs attest join `principalIds`, and only
 * when no shared persona, sibling round or other foreign custody attests the same id. `roundPrincipalIds` are the own
 * principal ids the round's isolated generations' OWN responses differentially attest (`isolated-self-principal.ts`,
 * a JWT-free opaque login's `/me`-style read); they join `principalIds` under the same subtraction.
 */
export function personaHopAccountCustody(input: {
  readonly generation: SessionGeneration | null
  readonly personaHandle: string
  readonly sessionHeaders: HeaderBag | undefined
  readonly hostCustody: readonly NamedSecret[]
  readonly sharedPrincipalIds: ReadonlySet<string>
  readonly roundPrincipalIds: ReadonlySet<string>
  readonly roundGenerations: readonly SessionGeneration[]
}): AccountCustody {
  const { generation } = input
  if (generation === null || input.sessionHeaders === undefined) return SHARED_IMMUTABLE_ACCOUNT
  const minted = new Set(generation.ownSecrets.map(secret => secret.value))
  const riding = sessionOwnSecrets(`isolated:${input.personaHandle}`, { ...input.sessionHeaders })
  const ridesExactly =
    minted.size > 0 && riding.length === minted.size && riding.every(s => minted.has(s.value))
  if (!ridesExactly) return SHARED_IMMUTABLE_ACCOUNT
  const generationEntries = new Set<NamedSecret>([
    ...generation.ownSecrets,
    ...generation.loginObserved,
  ])
  const foreign = new Set<string>()
  for (const secret of input.hostCustody) {
    const value = secret.value.trim()
    if (value.length > 0 && !generationEntries.has(secret) && !minted.has(value)) foreign.add(value)
  }
  const roundEntries = new Set<NamedSecret>(
    input.roundGenerations.flatMap(g => [...g.ownSecrets, ...g.loginObserved]),
  )
  const nonRoundForeign = new Set<string>()
  for (const secret of input.hostCustody) {
    const value = secret.value.trim()
    if (foreign.has(value) && !roundEntries.has(secret)) nonRoundForeign.add(value)
  }
  const foreignPrincipalIds = new Set(input.sharedPrincipalIds)
  let ambiguousForeign = false
  for (const value of nonRoundForeign) {
    const sub = jwsSubject(value)
    if (sub !== null) foreignPrincipalIds.add(sub)
    ambiguousForeign ||= ambiguousJws(value)
  }
  const roundValues = [...roundEntries]
    .map(s => s.value.trim())
    .filter(v => !nonRoundForeign.has(v))
  const ownValues = new Set<string>()
  for (const { value } of generation.loginObserved) if (!foreign.has(value)) ownValues.add(value)
  // A foreign JWS with a duplicate-key claims body hides which principal ids it attests: no JWT is admitted at all.
  const candidates = ambiguousForeign
    ? []
    : [
        ...[...minted, ...ownValues, ...roundValues].flatMap(value => jwsSubject(value) ?? []),
        ...input.roundPrincipalIds,
      ]
  const principalIds = new Set<string>()
  for (const id of candidates)
    if (!foreignPrincipalIds.has(id) && !foreign.has(id)) principalIds.add(id)
  return Object.freeze({
    kind: 'isolated_generation',
    login: Object.freeze({
      kind: 'round_isolated_login',
      ownValues,
      principalIds,
      foreignPrincipalIds,
    }),
  })
}

/** `foreignValues` minus the login provenance's own values (a proven own login value is never foreign here). */
export function loginForeignValues(
  foreignValues: readonly string[],
  login: RoundLoginProvenance,
): readonly string[] {
  if (login.kind === 'none') return foreignValues
  return foreignValues.filter(value => !login.ownValues.has(value.trim()))
}

/**
 * True when carrier `value` is proven by the login provenance (module doc (b) + (c)): a value first observed in the
 * generation's own login, or an unverified compact JWS (`alg: none` with an empty signature, or any `alg` with a
 * signature the host never verifies) whose normalized `sub` ({@link subjectId}) is one of the generation's own
 * principal ids and none of whose header / claim leaves or signature segment is a foreign value or principal id.
 * Admission rests only on the attested `sub` and the absence of foreign custody, never on the signature.
 */
export function loginProvenAdmits(
  login: RoundLoginProvenance,
  value: string,
  foreignValues: readonly string[],
): boolean {
  if (login.kind === 'none') return false
  const trimmed = value.trim()
  if (trimmed.length === 0) return false
  if (login.ownValues.has(trimmed)) return true
  const decoded = decodeCompactJws(trimmed)
  if (decoded === null) return false
  const sub = subjectId(decoded.claims.sub)
  if (sub === null || !login.principalIds.has(sub)) return false
  const signature = trimmed.slice(trimmed.lastIndexOf('.') + 1)
  const foreign = new Set(foreignValues.map(v => v.trim()))
  return [
    ...(signature ? [signature] : []),
    ...scalarLeaves(decoded.header),
    ...scalarLeaves(decoded.claims),
  ].every(leaf => !foreign.has(leaf) && !login.foreignPrincipalIds.has(leaf))
}
