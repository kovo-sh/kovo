/**
 * C92 M1 / M4 (Seam Edge E1, E7): pre-redaction wire-auth custody the broker computes per exchange, plus the run-scoped
 * host derivation ledger request admission consults for signed caller-presented JWS credentials.
 *
 * - `wireCredentialAtoms`: one atom per credential value the request carried — principal credential headers (RFC
 *   carriers + broker/vault-attested names), every `Cookie` pair, and query parameters by PROVENANCE only (the value
 *   equals a host-custody secret). Each atom binds its value through a run-scoped broker HMAC (`WireBindingHmac`): the
 *   key is minted per run inside the broker and never leaves it, so atoms compare equal within one run (the same token
 *   on baseline and probe, a rotated cookie) while a recorded atom can never be brute-forced back to a short secret.
 * - PGI M2 `vaultOrigin` (per atom, per persona): `pre_run_vault` only when the atom's exact value is the one the
 *   hop's persona vault put on the wire on that carrier name (`VaultCredentialValues`); every other atom (a session-jar
 *   value, a caller-supplied credential, a jar rotation that superseded the vault value, a duplicate same-name pair, a
 *   query atom, or an unstamped plane) is `in_run_jar`, except `renewed_persona_jar`: the server's own renewal of that
 *   vault session cookie, attested link by link (`renewed-cookie-lineage.ts`) and never read as the vault value. Stamped inside the ONE broker custody instance under the run's
 *   HMAC key, so a vault atom compares equal to the same value on any other hop of the run.
 * - `setCookieTransitions`: every response `Set-Cookie` as `minted` (value HMAC) or `cleared` (empty value or an
 *   RFC 6265 expiry at/before the exchange instant).
 * - DJ-7 S2 `jarOrigin` (per atom, by wire PROVENANCE only, never a cookie name): `ephemeral_guest` only for a cookie
 *   sent on a host-minted round-ephemeral jar (`control` / `closure`) whose exact value a `Set-Cookie` minted on a
 *   guest-only request of that same jar (no vault credential, no caller auth header, no auth mutation, and every
 *   outbound atom itself guest), and which never rode or was minted on any principal-bearing request of the run
 *   (`#principal`). Every other atom is `other`.
 * - `DerivedJwsLedger`: SHA-256 digests of compact JWS values the HOST derived from persona custody (tampering inside
 *   the broker, never exposing vault bytes). Admission admits a signed caller `Authorization` only when its digest is
 *   in this ledger; every other signed token stays denied.
 *
 * Both registries are run-keyed and released by the broker's `disposeRun`.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import {
  setCookieAttributes,
  setCookieExpiresAt,
  setCookieLines,
} from '../../core/http/html-wire-codec.ts'
import type { NamedSecret } from '../../redact.ts'
import { joinedHeaderValue } from '../egress/wire-header-value.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'
import { cookieCodec } from '../auth/auth-credential-codec.ts'
import type { CookieSlotScope } from './broker-hop-cookies.ts'
import type { PersonaHopStanding } from './persona-session-window.ts'
import {
  type PersonaRequest,
  type PersonaStoreHop,
  RenewedCookieLedger,
  type ScopedCookieMint,
} from './renewed-cookie-lineage.ts'
import type { HmacDomainId } from '../../core/ports/arm-identity-port.ts'

import type {
  CompanionRenewal,
  HostPersonaBinding,
  HostWireAuthCustody,
  RefusalProof,
  SetCookieTransition,
  WireBindingHmac,
  WireCredentialAtom,
  WireCredentialCarrier,
  WireCredentialProvenance,
} from '../../core/ports/kernel-host-ports.ts'

export type { SetCookieTransition, WireBindingHmac, WireCredentialAtom, WireCredentialCarrier }

/**
 * PGI M2: where one wire credential atom's value came from. `pre_run_vault`: the exact value the hop's persona vault
 * transmitted on that carrier name. `renewed_persona_jar`: a session cookie the server renewed from that vault value
 * (`RenewedCookieLedger`). `in_run_jar`: anything else (never proven to be the persona's own custody).
 */
export type VaultOrigin = 'pre_run_vault' | 'renewed_persona_jar' | 'in_run_jar'

/** The renewed session cookies one hop carried for its persona, and the vault values they descend from. */
export interface RenewedPersonaCustody {
  readonly personaHandle: string
  readonly atomHmacs: readonly WireBindingHmac[]
  readonly rootHmacs: readonly WireBindingHmac[]
  readonly jarId: WireBindingHmac
  readonly cookieScopes: readonly string[]
  readonly refusalProofs: readonly RefusalProof[]
  /** The app signs the persona in by these cookies alone and not by the vault cookies beside them. */
  readonly companionProven: boolean
}

/**
 * DJ-7 S2: where one cookie atom's value came from by jar provenance. `ephemeral_guest`: minted by the server onto a
 * guest-only request of the same host-minted round-ephemeral jar and never seen on a principal-bearing request of the
 * run. `other`: everything else (never credited as a guest session).
 */
export type JarOrigin = 'ephemeral_guest' | 'other'

/**
 * One broker atom with its {@link VaultOrigin} and {@link JarOrigin} stamps (the stamps never reach the kernel-typed
 * atoms; `hostWireAuthCustodyOf` carries the guest stamp as `guestAtomHmacs`).
 */
export type VaultStampedAtom = WireCredentialAtom & {
  readonly vaultOrigin: VaultOrigin
  readonly jarOrigin: JarOrigin
}

export interface WireAuthCustody {
  readonly wireCredentialAtoms: readonly VaultStampedAtom[]
  readonly setCookieTransitions: readonly SetCookieTransition[]
  /** The one credential the host left out of the hop (`hostOmitCredentialAtoms`); absent: none, or several. */
  readonly livenessAblatedAtomHmac?: WireBindingHmac
  /**
   * Whether no header, cookie, URL or body value of the exchange was a persona vault secret (`vaultSecretAbsentFrom`).
   * Absent: the plane was never scanned (a WebSocket upgrade), so nothing is attested.
   */
  readonly vaultSecretAbsent?: boolean
  /** Absent: the hop carried no attested renewed session cookie. */
  readonly renewedPersona?: RenewedPersonaCustody
}

/**
 * The exact credential values one hop's persona vault put on the wire, keyed by carrier name (lowercased header name,
 * verbatim cookie name). `no_vault_credential`: the hop transmitted no persona-vault credential, or the plane is not
 * vault-stamped (a WebSocket upgrade's Plane-1 attestation reads only the atoms), so every atom is `in_run_jar`.
 */
export type VaultCredentialValues =
  | {
      readonly kind: 'persona_vault'
      readonly personaHandle: string
      readonly headers: ReadonlyMap<string, string>
      readonly cookies: ReadonlyMap<string, string>
    }
  | { readonly kind: 'no_vault_credential' }

const NO_VAULT_CREDENTIAL: VaultCredentialValues = Object.freeze({ kind: 'no_vault_credential' })

/**
 * The {@link VaultCredentialValues} of one broker hop: the persona headers it injected on the broker-attested vault
 * header names, and the vault cookie values on the vault cookie names that won the jar merge. A hop that included no
 * persona, or carried no vault-contributed carrier, has none.
 */
export function vaultCredentialValuesOf(hop: {
  readonly includePersona: boolean
  readonly personaHandle: string | null | undefined
  /** Case-insensitive read of the persona header the hop injected (`headerCI` semantics: `''` when absent). */
  readonly personaHeaderValue: (name: string) => string
  readonly vaultCookies: ReadonlyMap<string, string>
  readonly provenance: Pick<WireCredentialProvenance, 'vaultHeaderNames' | 'vaultCookieNames'>
}): VaultCredentialValues {
  const personaHandle = hop.personaHandle ?? null
  if (!hop.includePersona || personaHandle === null) return NO_VAULT_CREDENTIAL
  const headers = new Map<string, string>()
  for (const raw of hop.provenance.vaultHeaderNames) {
    const name = raw.trim().toLowerCase()
    const value = hop.personaHeaderValue(name).trim()
    if (value !== '') headers.set(name, value)
  }
  const cookies = new Map<string, string>()
  for (const name of hop.provenance.vaultCookieNames) {
    const value = hop.vaultCookies.get(name)
    if (value !== undefined) cookies.set(name, value.trim())
  }
  if (headers.size === 0 && cookies.size === 0) return NO_VAULT_CREDENTIAL
  return Object.freeze({ kind: 'persona_vault', personaHandle, headers, cookies })
}

/** The {@link VaultOrigin} of one atom value on `(carrier, name)` against the hop's vault values. */
function vaultOriginOf(
  vault: VaultCredentialValues,
  carrier: WireCredentialCarrier,
  name: string,
  value: string,
): VaultOrigin {
  if (vault.kind === 'no_vault_credential') return 'in_run_jar'
  const own =
    carrier === 'header'
      ? vault.headers.get(name)
      : carrier === 'cookie'
        ? vault.cookies.get(name)
        : undefined
  return own !== undefined && own === value ? 'pre_run_vault' : 'in_run_jar'
}

/** Storage event: one exchange's wire-auth atoms were projected (E1 live-trace counter). */
export const WIRE_AUTH_ATOMS_PROJECTED_EVENT = 'broker.wire_auth_atoms.projected'

/** Storage event: request admission admitted a host-derived (ledger) signed JWS on the caller plane (E7 counter). */
export const DERIVED_JWT_HANDLE_ADMITTED_EVENT = 'broker.admission.derived_jwt_handle_admitted'

const HMAC_DOMAIN = 'kovo-wire-auth-atom:v1\0'
/** Separation tag of the {@link HmacDomainId} commitment (distinct from every value HMAC's tag). */
const ARM_DOMAIN = 'kovo-arm-identity-hmac-domain:v1\0'

/**
 * Run-scoped broker custody: per-run HMAC keys, the host JWS derivation ledger, and the DJ-7 S2 guest / principal
 * provenance ledgers (module doc).
 */
export class BrokerWireAuthCustody {
  readonly #keys = new Map<string, Buffer>()
  readonly #derived = new Map<string, Set<string>>()
  /** run -> round-ephemeral jar session -> value HMACs a guest-only request of that jar was minted. */
  readonly #guest = new Map<string, Map<string, Set<WireBindingHmac>>>()
  /** run -> value HMACs that rode or were minted on any principal-bearing (non-guest-only) request. */
  readonly #principal = new Map<string, Set<WireBindingHmac>>()

  /**
   * COUNCIL-ARM-IDENTITY W1: run -> observation clock + value HMAC -> the clock tick it first rode or was minted on
   * this run's wire (`observedBefore`).
   */
  readonly #seen = new Map<string, { tick: number; readonly first: Map<WireBindingHmac, number> }>()

  readonly #renewed = new Map<string, RenewedCookieLedger>()

  /** The run's renewed session cookie lineage. */
  renewed(runKey: string): RenewedCookieLedger {
    let ledger = this.#renewed.get(runKey)
    if (!ledger) {
      ledger = new RenewedCookieLedger()
      this.#renewed.set(runKey, ledger)
    }
    return ledger
  }

  #keyOf(runKey: string): Buffer {
    let key = this.#keys.get(runKey)
    if (!key) {
      key = randomBytes(32)
      this.#keys.set(runKey, key)
    }
    return key
  }

  /** HMAC of one wire value under the run's key (minted on first use; never exported). */
  bind(runKey: string, value: string): WireBindingHmac {
    return createHmac('sha256', this.#keyOf(runKey))
      .update(HMAC_DOMAIN)
      .update(value, 'utf8')
      .digest('hex') as WireBindingHmac
  }

  /**
   * COUNCIL-ARM-IDENTITY W1: the run key's {@link HmacDomainId}, a one-way commitment to the key (never the key): two
   * atoms' HMACs compare only when their domains are equal, so atoms of two broker instances never read as distinct.
   */
  domain(runKey: string): HmacDomainId {
    return createHash('sha256')
      .update(ARM_DOMAIN)
      .update(this.#keyOf(runKey))
      .digest('hex') as HmacDomainId
  }

  #seenOf(runKey: string): { tick: number; readonly first: Map<WireBindingHmac, number> } {
    let seen = this.#seen.get(runKey)
    if (!seen) {
      seen = { tick: 0, first: new Map() }
      this.#seen.set(runKey, seen)
    }
    return seen
  }

  /** Open one exchange's observation tick (before it projects): `observedBefore` reads atoms noted at earlier ticks. */
  openObservation(runKey: string): number {
    const seen = this.#seenOf(runKey)
    seen.tick += 1
    return seen.tick
  }

  /** Whether `hmac` rode or was minted on this run's wire before the exchange that opened `tick`. */
  observedBefore(runKey: string, hmac: WireBindingHmac, tick: number): boolean {
    const at = this.#seen.get(runKey)?.first.get(hmac)
    return at !== undefined && at < tick
  }

  #noteSeen(runKey: string, hmacs: readonly WireBindingHmac[]): void {
    const seen = this.#seenOf(runKey)
    for (const h of hmacs) if (!seen.first.has(h)) seen.first.set(h, seen.tick)
  }

  /**
   * Record a host-derived compact JWS. Refused (`false`) when it is byte-identical to the custody token it was derived
   * from: an unchanged persona credential is custody, never a derivation.
   */
  registerDerivedJws(runKey: string, derived: string, source: string): boolean {
    if (derived === source || derived.length === 0) return false
    let digests = this.#derived.get(runKey)
    if (!digests) {
      digests = new Set()
      this.#derived.set(runKey, digests)
    }
    digests.add(createHash('sha256').update(derived, 'utf8').digest('hex'))
    return true
  }

  /** Whether `digestSha256` (hex SHA-256 of a compact JWS) is a host derivation of this run. */
  isDerivedJws(runKey: string, digestSha256: string): boolean {
    return this.#derived.get(runKey)?.has(digestSha256) === true
  }

  /** Whether `hmac` was minted on a guest-only request of the round-ephemeral jar `session` (and never principal). */
  isGuestMinted(runKey: string, session: string, hmac: WireBindingHmac): boolean {
    return (
      this.#guest.get(runKey)?.get(session)?.has(hmac) === true &&
      this.#principal.get(runKey)?.has(hmac) !== true
    )
  }

  /** Record value HMACs a guest-only request of the round-ephemeral jar `session` was minted. */
  noteGuestMinted(runKey: string, session: string, hmacs: readonly WireBindingHmac[]): void {
    if (hmacs.length === 0) return
    this.#noteSeen(runKey, hmacs)
    let jars = this.#guest.get(runKey)
    if (!jars) {
      jars = new Map()
      this.#guest.set(runKey, jars)
    }
    const set = jars.get(session) ?? new Set<WireBindingHmac>()
    for (const h of hmacs) set.add(h)
    jars.set(session, set)
  }

  /** Record value HMACs that rode or were minted on a principal-bearing request (never a guest value again). */
  notePrincipal(runKey: string, hmacs: readonly WireBindingHmac[]): void {
    if (hmacs.length === 0) return
    this.#noteSeen(runKey, hmacs)
    const set = this.#principal.get(runKey) ?? new Set<WireBindingHmac>()
    for (const h of hmacs) set.add(h)
    this.#principal.set(runKey, set)
  }

  disposeRun(runKey: string): void {
    this.#keys.delete(runKey)
    this.#derived.delete(runKey)
    this.#guest.delete(runKey)
    this.#principal.delete(runKey)
    this.#seen.delete(runKey)
    this.#renewed.delete(runKey)
  }
}

/**
 * DJ-7 S2: the cookie jar one exchange rode. `round_ephemeral`: a host-minted round `control` / `closure` jar
 * (`isRoundEphemeralJarSessionKey` over the broker session handle); `persona_store`: a persona hop on its own session
 * jar; `visitor`: a hop that includes no persona; `other`: an unjarred or unstamped plane (a WebSocket upgrade).
 * Only `round_ephemeral` is ever a guest session, and only `persona_store` ever carries a renewed session cookie.
 */
export type WireAuthJar =
  | { readonly kind: 'round_ephemeral'; readonly session: string }
  | {
      readonly kind: 'persona_store'
      readonly personaHandle: string
      readonly jarId: string
      /** The persona vault's cookies for this hop, those a jar rotation superseded included. */
      readonly vaultCookies: ReadonlyMap<string, string>
      /** Custody scope of each vault cookie whose scope is known. */
      readonly vaultCookieScopes: ReadonlyMap<string, CookieSlotScope>
      readonly jarCookieNames: readonly string[]
      /** The host withheld or isolated a credential of the hop. */
      readonly credentialsWithheld: boolean
      /** What this hop sent (a followed redirect may have rewritten the exchange's own request). */
      readonly request: PersonaRequest
      readonly status: number
      /** `PersonaStoreResponse.sessionVerifiedAlive`. */
      readonly sessionVerifiedAlive: boolean
      /** The hop answered, or was reached by, a followed redirect. */
      readonly inRedirectChain: boolean
      /** Every cookie name the persona's vault or the jar held when the hop was sent, whatever its path. */
      readonly heldCookieNames: ReadonlySet<string>
      readonly standing: PersonaHopStanding
    }
  | { readonly kind: 'visitor' }
  | { readonly kind: 'other' }

export interface WireAuthCustodyInput {
  /** Pre-redaction outbound request headers as sent. */
  readonly outboundHeaders: HeaderBag
  /** Header names the broker / vault attested as this exchange's credentials. */
  readonly attestedHeaderNames: readonly string[]
  /** Final request URL (query plane). */
  readonly url: URL
  /** Host-custody secrets of the exchange (query atoms are selected by value provenance only). */
  readonly secrets: readonly NamedSecret[]
  /** Pre-redaction response headers (Node lowercases names; `set-cookie` is always an array). */
  readonly rawResponseHeaders: IncomingHttpHeaders
  /** Exchange completion instant (epoch ms) a `Set-Cookie` expiry is judged against. */
  readonly nowMs: number
  /** PGI M2: the exact values the hop's persona vault transmitted (stamps each atom's {@link VaultOrigin}). */
  readonly vault: VaultCredentialValues
  /** DJ-7 S2: the jar the exchange rode (stamps each atom's {@link JarOrigin}). */
  readonly jar: WireAuthJar
  /** DJ-7 S2: lowercased caller-supplied auth-bearing header names (any one makes the request principal-bearing). */
  readonly callerAuthHeaderNames: readonly string[]
  /** DJ-7 S2: broker `authMutation` mutated the transmitted credential (principal-bearing). */
  readonly authMutated: boolean
  /** DJ-AFL S2.5: the host swapped one jar cookie's value for a stand-in (`hostCookieSlotSwap`; principal-bearing). */
  readonly hostCookieSlotSwapped: boolean
}

/** The hop as the renewed cookie ledger reads it; `null`: it rode no persona session jar. */
function personaStoreHopOf(
  custody: BrokerWireAuthCustody,
  runKey: string,
  { jar, url }: Pick<WireAuthCustodyInput, 'jar' | 'url'>,
  altered: boolean,
): PersonaStoreHop | null {
  if (jar.kind !== 'persona_store') return null
  return {
    ...{ personaHandle: jar.personaHandle, jarId: jar.jarId, origin: url.origin, altered },
    vaultCookies: new Map(
      [...jar.vaultCookies].map(([name, value]) => [name, custody.bind(runKey, value.trim())]),
    ),
    vaultCookieScopes: jar.vaultCookieScopes,
    jarCookieNames: new Set(jar.jarCookieNames),
    heldCookieNames: jar.heldCookieNames,
  }
}

/** Every cookie the response minted, with the slot a browser stores it in (`null`: a browser drops the line). */
function scopedMints(
  { cookies }: ReturnType<typeof setCookiesOf>,
  input: WireAuthCustodyInput,
): ScopedCookieMint[] {
  return cookies.flatMap(({ line, transition }) => {
    if (transition.kind !== 'minted') return []
    const { name, valueHmac } = transition
    const slot = cookieCodec.parseSetCookieRecord(line, input.url)
    // A CHIPS cookie lives in a jar of its own, beside the vault's.
    const scope =
      slot === null || slot.partitioned === true ? null : { path: slot.path, domain: slot.domain }
    return [{ name, valueHmac, scope }]
  })
}

/** Whether the host or the caller changed what the persona's own session would have sent. */
const isAlteredHop = (input: WireAuthCustodyInput): boolean =>
  input.callerAuthHeaderNames.length > 0 ||
  input.authMutated ||
  input.hostCookieSlotSwapped ||
  (input.jar.kind === 'persona_store' && input.jar.credentialsWithheld)

const withoutVault = (a: VaultStampedAtom): VaultStampedAtom =>
  a.vaultOrigin === 'pre_run_vault' ? { ...a, vaultOrigin: 'in_run_jar' } : a

/**
 * Whether the vault values of a hop without a renewed session cookie sign nobody in: the session they belong to is over,
 * or each of them is a cookie the app named nobody by (a theme that outlived the session). One other vault value keeps
 * them all: it may be the login. A hop the host changed, or one that may end the session itself, is read as sent.
 */
function ridesNoLogin(
  ledger: RenewedCookieLedger,
  hop: PersonaStoreHop,
  standing: PersonaHopStanding,
  atoms: readonly VaultStampedAtom[],
): boolean {
  if (hop.altered || standing === 'declared') return false
  if (standing === 'ended') return true
  return atoms
    .filter(a => a.vaultOrigin === 'pre_run_vault')
    .every(a => a.carrier === 'cookie' && ledger.isNonAuthSteady(hop, a.valueHmac))
}

/**
 * Stamp the hop's renewed session cookies, then file what the hop carried and what its response minted or ended. Runs
 * once per wire hop, followed redirects included, so a sign-out on an intermediate hop ends the lineage too.
 */
export function noteRenewedCookies(
  custody: BrokerWireAuthCustody,
  runKey: string,
  input: WireAuthCustodyInput,
  atoms: readonly VaultStampedAtom[],
): {
  readonly atoms: VaultStampedAtom[]
  readonly renewedPersona: RenewedPersonaCustody | null
} {
  const ledger = custody.renewed(runKey)
  const issued = setCookiesOf(custody, runKey, input)
  const transitions = issued.cookies.map(({ transition }) => transition)
  const hop = personaStoreHopOf(custody, runKey, input, isAlteredHop(input))
  if (hop === null || input.jar.kind !== 'persona_store') {
    const isVisitor =
      input.jar.kind === 'visitor' ||
      (input.jar.kind === 'round_ephemeral' && isGuestOnlyRequest(input, atoms))
    if (isVisitor)
      ledger.noteVisitorHop([
        ...atoms.map(a => a.valueHmac),
        ...transitions.flatMap(t => (t.kind === 'minted' ? [t.valueHmac] : [])),
      ])
    return { atoms: [...atoms], renewedPersona: null }
  }
  const renewed = ledger.renewedOn(hop, atoms)
  ledger.notePersonaHop(hop, atoms, {
    request: input.jar.request,
    status: input.jar.status,
    sessionVerifiedAlive: input.jar.sessionVerifiedAlive,
    inRedirectChain: input.jar.inRedirectChain,
    setCookieUnparseable: issued.unparseable,
    clearedNames: transitions.flatMap(t => (t.kind === 'cleared' ? [t.name] : [])),
    mints: scopedMints(issued, input),
  })
  if (renewed.size === 0) {
    const isSignedOut = ridesNoLogin(ledger, hop, input.jar.standing, atoms)
    return { atoms: isSignedOut ? atoms.map(withoutVault) : [...atoms], renewedPersona: null }
  }
  const links = [...renewed]
  const steady = atoms.filter(a => a.vaultOrigin === 'pre_run_vault').map(a => a.valueHmac)
  const roots = links.map(([, link]) => link.root)
  const { personaHandle, origin } = hop
  const standing = ledger.companionStanding({ personaHandle, origin, steady, roots })
  return {
    atoms: atoms.map(a => (renewed.has(a) ? { ...a, vaultOrigin: 'renewed_persona_jar' } : a)),
    renewedPersona: {
      personaHandle,
      companionProven: steady.length > 0 && standing === 'proven',
      atomHmacs: links.map(([atom]) => atom.valueHmac),
      rootHmacs: [...new Set(links.map(([, link]) => link.root))].sort(),
      jarId: custody.bind(runKey, JSON.stringify(['jar_id', hop.jarId])),
      cookieScopes: links
        .map(([atom, { scope }]) => JSON.stringify([atom.name, scope.path, scope.domain]))
        .sort(),
      refusalProofs: links.flatMap(([{ name, valueHmac }, { proof }]) =>
        proof === null
          ? []
          : [
              {
                ...{ name, valueHmac, mintedHmac: proof.mintedHmac },
                ...(proof.exchangeId === null ? {} : { proofExchangeId: proof.exchangeId }),
              },
            ],
      ),
    },
  }
}

const byAtom = (a: VaultStampedAtom, b: VaultStampedAtom): number =>
  a.carrier.localeCompare(b.carrier) ||
  a.name.localeCompare(b.name) ||
  a.valueHmac.localeCompare(b.valueHmac)

/**
 * The exchange's pre-redaction wire credential atoms (sorted), read-only on custody: the per-hop arm identity mint of a
 * followed redirect hop reads them without the projection's provenance notes or event.
 */
export function wireCredentialAtomsOf(
  custody: BrokerWireAuthCustody,
  runKey: string,
  input: Pick<
    WireAuthCustodyInput,
    'outboundHeaders' | 'attestedHeaderNames' | 'url' | 'secrets' | 'vault' | 'jar'
  >,
): VaultStampedAtom[] {
  const attested = new Set(input.attestedHeaderNames.map(n => n.trim().toLowerCase()))
  const atoms: VaultStampedAtom[] = []
  const stamp = (carrier: WireCredentialCarrier, name: string, value: string): VaultStampedAtom => {
    const valueHmac = custody.bind(runKey, value)
    const guest =
      carrier === 'cookie' &&
      input.jar.kind === 'round_ephemeral' &&
      custody.isGuestMinted(runKey, input.jar.session, valueHmac)
    return {
      carrier,
      name,
      valueHmac,
      vaultOrigin: vaultOriginOf(input.vault, carrier, name, value),
      jarOrigin: guest ? 'ephemeral_guest' : 'other',
    }
  }
  for (const [rawName, rawValue] of Object.entries(input.outboundHeaders ?? {})) {
    if (rawValue === undefined) continue
    const name = rawName.trim().toLowerCase()
    const value = joinedHeaderValue(rawValue)
    if (name === 'cookie') {
      for (const pair of value.split(';')) {
        const eq = pair.indexOf('=')
        const cookieName = eq <= 0 ? '' : pair.slice(0, eq).trim()
        if (cookieName === '') continue
        atoms.push(stamp('cookie', cookieName, pair.slice(eq + 1).trim()))
      }
    } else if (isPrincipalCredentialHeader(name, attested) && value.trim() !== '') {
      atoms.push(stamp('header', name, value.trim()))
    }
  }
  const custodyValues = new Set(input.secrets.map(s => s.value.trim()).filter(v => v.length > 0))
  for (const [name, value] of input.url.searchParams) {
    if (custodyValues.has(value.trim())) atoms.push(stamp('query', name, value.trim()))
  }
  return atoms.sort(byAtom)
}

const cookieTransitions = (...args: Parameters<typeof setCookiesOf>): SetCookieTransition[] =>
  setCookiesOf(...args).cookies.map(({ transition }) => transition)

/**
 * Every readable `Set-Cookie` line of the response and what it did. The lines are the raw ones, at any length: the
 * display clip of the recorded headers never reaches them. `unparseable`: some line names no cookie.
 */
function setCookiesOf(
  custody: BrokerWireAuthCustody,
  runKey: string,
  input: WireAuthCustodyInput,
): {
  readonly cookies: readonly { readonly line: string; readonly transition: SetCookieTransition }[]
  readonly unparseable: boolean
} {
  const raw = input.rawResponseHeaders['set-cookie'] ?? []
  const lines = (Array.isArray(raw) ? raw : [raw]).flatMap(header => {
    const split = setCookieLines(header)
    return split.length > 0 ? split : [header]
  })
  let unparseable = false
  const out: { readonly line: string; readonly transition: SetCookieTransition }[] = []
  for (const line of lines) {
    const cookie = setCookieAttributes(line)
    if (!cookie) {
      unparseable = true
      continue
    }
    const expiresAt = setCookieExpiresAt(cookie, input.nowMs)
    const transition: SetCookieTransition =
      cookie.value === '' || (expiresAt !== undefined && expiresAt <= input.nowMs)
        ? { kind: 'cleared', name: cookie.name }
        : { kind: 'minted', name: cookie.name, valueHmac: custody.bind(runKey, cookie.value) }
    out.push({ line, transition })
  }
  return { cookies: out, unparseable }
}

/**
 * DJ-7 S2: whether one exchange was guest-only: it carried no persona-vault credential, no caller auth header, no
 * broker auth mutation and no host cookie slot swap, and every outbound atom is an `ephemeral_guest` cookie (zero atoms included).
 */
const isGuestOnlyRequest = (input: WireAuthCustodyInput, atoms: readonly VaultStampedAtom[]) =>
  input.vault.kind === 'no_vault_credential' &&
  input.callerAuthHeaderNames.length === 0 &&
  !input.authMutated &&
  !input.hostCookieSlotSwapped &&
  atoms.every(a => a.jarOrigin === 'ephemeral_guest')

/**
 * DJ-7 S2 ledger update after one exchange: a guest-only request on a round-ephemeral jar files its minted `Set-Cookie`
 * values as that jar's guest values; any other request files its minted values and every outbound atom (persona vault,
 * caller-supplied, or any atom on a non-ephemeral jar) as principal, which no later guest stamp ever reads past.
 */
function noteJarProvenance(
  custody: BrokerWireAuthCustody,
  runKey: string,
  input: WireAuthCustodyInput,
  atoms: readonly VaultStampedAtom[],
  transitions: readonly SetCookieTransition[],
): void {
  const minted = transitions.flatMap(t => (t.kind === 'minted' ? [t.valueHmac] : []))
  if (input.jar.kind === 'round_ephemeral' && isGuestOnlyRequest(input, atoms)) {
    custody.noteGuestMinted(runKey, input.jar.session, minted)
    return
  }
  custody.notePrincipal(runKey, [...atoms.map(a => a.valueHmac), ...minted])
}

/**
 * E1 producer: project one exchange's pre-redaction wire-auth custody under the run's broker HMAC and emit
 * `broker.wire_auth_atoms.projected` (atom / transition counts only) when anything was projected. A closed or failing
 * event sink never alters the exchange. It reads only what was sent: `projectHopWireAuth` adds a credential left out.
 */
export function projectWireAuthCustody(
  custody: BrokerWireAuthCustody,
  store: SecondOrderStore | undefined,
  runKey: string,
  input: WireAuthCustodyInput,
): WireAuthCustody {
  const { atoms: wireCredentialAtoms, renewedPersona } = noteRenewedCookies(
    custody,
    runKey,
    input,
    wireCredentialAtomsOf(custody, runKey, input),
  )
  const setCookieTransitions = cookieTransitions(custody, runKey, input)
  noteJarProvenance(custody, runKey, input, wireCredentialAtoms, setCookieTransitions)
  if (store?.event && (wireCredentialAtoms.length > 0 || setCookieTransitions.length > 0)) {
    const count = (carrier: WireCredentialCarrier) =>
      wireCredentialAtoms.filter(a => a.carrier === carrier).length
    try {
      store.event(
        runKey === 'default' ? null : runKey,
        WIRE_AUTH_ATOMS_PROJECTED_EVENT,
        'Wire-auth atoms projected.',
        {
          runId: runKey,
          headerAtoms: count('header'),
          cookieAtoms: count('cookie'),
          queryAtoms: count('query'),
          preRunVaultAtoms: wireCredentialAtoms.filter(a => a.vaultOrigin === 'pre_run_vault')
            .length,
          ...(renewedPersona === null
            ? {}
            : { renewedPersonaAtoms: renewedPersona.atomHmacs.length }),
          guestAtoms: wireCredentialAtoms.filter(a => a.jarOrigin === 'ephemeral_guest').length,
          minted: setCookieTransitions.filter(t => t.kind === 'minted').length,
          cleared: setCookieTransitions.filter(t => t.kind === 'cleared').length,
        },
      )
    } catch {
      /* telemetry sink failures never abort the exchange */
    }
  }
  return {
    wireCredentialAtoms,
    setCookieTransitions,
    ...(renewedPersona === null ? {} : { renewedPersona }),
  }
}

/** A session no refused read touched keeps the record it always had: `refusalProofs` is written only when non-empty. */
function renewalOf({
  refusalProofs,
  personaHandle: _handle,
  companionProven: _proven,
  ...renewed
}: RenewedPersonaCustody): CompanionRenewal {
  return { ...renewed, ...(refusalProofs.length > 0 ? { refusalProofs } : {}) }
}

/**
 * The renewal proven beside the steady vault cookies `steady`. None on a liveness-ablated hop, beside a vault credential
 * on another carrier, where one value is both steady and a renewed cookie's root, or where more than one cookie was
 * renewed: no answer tells a preference among them from the session cookie (the kernel leaves out such a record).
 */
function companionRenewalOf(
  { renewedPersona, livenessAblatedAtomHmac, wireCredentialAtoms }: WireAuthCustody,
  steady: ReadonlySet<WireBindingHmac>,
): { readonly companionRenewal?: CompanionRenewal } {
  if (renewedPersona?.companionProven !== true || livenessAblatedAtomHmac) return {}
  const companionRenewal = renewalOf(renewedPersona)
  if (companionRenewal.atomHmacs.length !== 1) return {}
  const renewed = new Set(companionRenewal.atomHmacs)
  const areCookies = wireCredentialAtoms.every(
    a =>
      a.carrier === 'cookie' ||
      (a.vaultOrigin !== 'pre_run_vault' && !steady.has(a.valueHmac) && !renewed.has(a.valueHmac)),
  )
  const overlaps = [...renewed, ...companionRenewal.rootHmacs].some(h => steady.has(h))
  return areCookies && !overlaps ? { companionRenewal } : {}
}

/**
 * C104a W0-A2 (Edge E1): the host fact-log form of one exchange's broker wire-auth custody. `hostPersonaBinding` binds
 * a persona hop to exactly its `pre_run_vault` atoms (PGI M2: the broker's per-atom vault stamp) on the carriers the
 * broker's wire-credential provenance names as vault-contributed; no provenance, or no such atom: `unbound`,
 * unless the hop carried an attested renewed session cookie (`renewed_persona`, never on a liveness-ablated hop). Beside
 * vault cookies such a cookie joins the `persona` binding as its `companionRenewal` once the app was asked. The
 * kernel-typed atoms drop the stamp (`HostWireAuthCustody` shape only). `livenessAblatedAtomHmac` names the one
 * credential the host left out of the hop (`hostOmitCredentialAtoms`).
 */
export function hostWireAuthCustodyOf(
  wireAuth: WireAuthCustody,
  provenance: Pick<
    WireCredentialProvenance,
    'personaHandle' | 'vaultHeaderNames' | 'vaultCookieNames'
  > | null,
): HostWireAuthCustody {
  const vaultHeaders = new Set(provenance?.vaultHeaderNames.map(n => n.trim().toLowerCase()))
  const vaultCookies = new Set(provenance?.vaultCookieNames)
  const atomHmacs = wireAuth.wireCredentialAtoms
    .filter(
      a =>
        a.vaultOrigin === 'pre_run_vault' &&
        ((a.carrier === 'header' && vaultHeaders.has(a.name)) ||
          (a.carrier === 'cookie' && vaultCookies.has(a.name))),
    )
    .map(a => a.valueHmac)
  const personaAtoms = new Set<WireBindingHmac>(atomHmacs)
  // DJ-7 S2: the guest-stamped cookie atoms, never one the persona binding claims.
  const guestAtomHmacs = wireAuth.wireCredentialAtoms
    .filter(a => a.jarOrigin === 'ephemeral_guest' && !personaAtoms.has(a.valueHmac))
    .map(a => a.valueHmac)
  const personaHandle = provenance?.personaHandle ?? null
  const hostPersonaBinding: HostPersonaBinding =
    personaHandle !== null && atomHmacs.length > 0
      ? {
          ...{ kind: 'persona', personaHandle, atomHmacs },
          ...companionRenewalOf(wireAuth, personaAtoms),
        }
      : wireAuth.renewedPersona !== undefined && !wireAuth.livenessAblatedAtomHmac
        ? {
            ...{ kind: 'renewed_persona', personaHandle: wireAuth.renewedPersona.personaHandle },
            ...renewalOf(wireAuth.renewedPersona),
          }
        : { kind: 'unbound' }
  return {
    wireCredentialAtoms: wireAuth.wireCredentialAtoms.map(({ carrier, name, valueHmac }) => ({
      carrier,
      name,
      valueHmac,
    })),
    setCookieTransitions: wireAuth.setCookieTransitions,
    livenessAblatedAtomHmac: wireAuth.livenessAblatedAtomHmac ?? null,
    hostPersonaBinding,
    ...(wireAuth.vaultSecretAbsent === undefined
      ? {}
      : { vaultSecretAbsent: wireAuth.vaultSecretAbsent }),
    // A guest-free custody stays byte-identical to its pre-DJ-7 record.
    ...(guestAtomHmacs.length > 0 ? { guestAtomHmacs } : {}),
  }
}
