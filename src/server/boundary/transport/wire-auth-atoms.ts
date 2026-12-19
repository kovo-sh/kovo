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
 *   query atom, or an unstamped plane) is `in_run_jar`. Stamped inside the ONE broker custody instance under the run's
 *   HMAC key, so a vault atom compares equal to the same value on any other hop of the run.
 * - `setCookieTransitions`: every response `Set-Cookie` as `minted` (value HMAC) or `cleared` (empty value or an
 *   RFC 6265 expiry at/before the exchange instant).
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
import { joinedHeaderValue } from './broker-response-custody.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'

import type {
  HostPersonaBinding,
  HostWireAuthCustody,
  SetCookieTransition,
  WireBindingHmac,
  WireCredentialAtom,
  WireCredentialCarrier,
  WireCredentialProvenance,
} from '../../core/ports/kernel-host-ports.ts'

export type { SetCookieTransition, WireBindingHmac, WireCredentialAtom, WireCredentialCarrier }

/**
 * PGI M2: where one wire credential atom's value came from. `pre_run_vault`: the exact value the hop's persona vault
 * transmitted on that carrier name. `in_run_jar`: anything else (never proven to be the persona's own vault custody).
 */
export type VaultOrigin = 'pre_run_vault' | 'in_run_jar'

/** One broker atom with its {@link VaultOrigin} stamp (the stamp never reaches the kernel-typed host fact). */
export type VaultStampedAtom = WireCredentialAtom & { readonly vaultOrigin: VaultOrigin }

export interface WireAuthCustody {
  readonly wireCredentialAtoms: readonly VaultStampedAtom[]
  readonly setCookieTransitions: readonly SetCookieTransition[]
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
  readonly personaHeaders: Readonly<Record<string, string>> | undefined
  readonly vaultCookies: ReadonlyMap<string, string>
  readonly provenance: Pick<WireCredentialProvenance, 'vaultHeaderNames' | 'vaultCookieNames'>
}): VaultCredentialValues {
  const personaHandle = hop.personaHandle ?? null
  if (!hop.includePersona || personaHandle === null) return NO_VAULT_CREDENTIAL
  const injected = new Map<string, string>()
  for (const [name, value] of Object.entries(hop.personaHeaders ?? {}))
    injected.set(name.trim().toLowerCase(), value.trim())
  const headers = new Map<string, string>()
  for (const raw of hop.provenance.vaultHeaderNames) {
    const name = raw.trim().toLowerCase()
    const value = injected.get(name)
    if (value !== undefined && value !== '') headers.set(name, value)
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

/** Run-scoped broker custody: per-run HMAC keys and the host JWS derivation ledger (module doc). */
export class BrokerWireAuthCustody {
  readonly #keys = new Map<string, Buffer>()
  readonly #derived = new Map<string, Set<string>>()

  /** HMAC of one wire value under the run's key (minted on first use; never exported). */
  bind(runKey: string, value: string): WireBindingHmac {
    let key = this.#keys.get(runKey)
    if (!key) {
      key = randomBytes(32)
      this.#keys.set(runKey, key)
    }
    return createHmac('sha256', key)
      .update(HMAC_DOMAIN)
      .update(value, 'utf8')
      .digest('hex') as WireBindingHmac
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

  disposeRun(runKey: string): void {
    this.#keys.delete(runKey)
    this.#derived.delete(runKey)
  }
}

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
}

const byAtom = (a: VaultStampedAtom, b: VaultStampedAtom): number =>
  a.carrier.localeCompare(b.carrier) ||
  a.name.localeCompare(b.name) ||
  a.valueHmac.localeCompare(b.valueHmac)

function credentialAtoms(
  custody: BrokerWireAuthCustody,
  runKey: string,
  input: WireAuthCustodyInput,
): VaultStampedAtom[] {
  const attested = new Set(input.attestedHeaderNames.map(n => n.trim().toLowerCase()))
  const atoms: VaultStampedAtom[] = []
  const stamp = (carrier: WireCredentialCarrier, name: string, value: string): VaultStampedAtom => ({
    carrier,
    name,
    valueHmac: custody.bind(runKey, value),
    vaultOrigin: vaultOriginOf(input.vault, carrier, name, value),
  })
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
    if (custodyValues.has(value.trim()))
      atoms.push(stamp('query', name, value.trim()))
  }
  return atoms.sort(byAtom)
}

function cookieTransitions(
  custody: BrokerWireAuthCustody,
  runKey: string,
  input: WireAuthCustodyInput,
): SetCookieTransition[] {
  const raw = input.rawResponseHeaders['set-cookie']
  const lines = raw === undefined ? [] : (Array.isArray(raw) ? raw : [raw]).flatMap(setCookieLines)
  const out: SetCookieTransition[] = []
  for (const line of lines) {
    const cookie = setCookieAttributes(line)
    if (!cookie) continue
    const expiresAt = setCookieExpiresAt(cookie, input.nowMs)
    out.push(
      cookie.value === '' || (expiresAt !== undefined && expiresAt <= input.nowMs)
        ? { kind: 'cleared', name: cookie.name }
        : { kind: 'minted', name: cookie.name, valueHmac: custody.bind(runKey, cookie.value) },
    )
  }
  return out
}

/**
 * E1 producer: project one exchange's pre-redaction wire-auth custody under the run's broker HMAC and emit
 * `broker.wire_auth_atoms.projected` (atom / transition counts only) when anything was projected. A closed or failing
 * event sink never alters the exchange.
 */
export function projectWireAuthCustody(
  custody: BrokerWireAuthCustody,
  store: SecondOrderStore | undefined,
  runKey: string,
  input: WireAuthCustodyInput,
): WireAuthCustody {
  const wireCredentialAtoms = credentialAtoms(custody, runKey, input)
  const setCookieTransitions = cookieTransitions(custody, runKey, input)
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
          minted: setCookieTransitions.filter(t => t.kind === 'minted').length,
          cleared: setCookieTransitions.filter(t => t.kind === 'cleared').length,
        },
      )
    } catch {
      /* telemetry sink failures never abort the exchange */
    }
  }
  return { wireCredentialAtoms, setCookieTransitions }
}

/**
 * C104a W0-A2 (Edge E1): the host fact-log form of one exchange's broker wire-auth custody. `hostPersonaBinding` binds
 * a persona hop to exactly its `pre_run_vault` atoms (PGI M2: the broker's per-atom vault stamp) on the carriers the
 * broker's wire-credential provenance names as vault-contributed; no provenance, or no such atom: `unbound`. The
 * kernel-typed atoms drop the stamp (`HostWireAuthCustody` shape only). The broker has no host-directed
 * liveness-ablation dispatch, so it never withholds a persona atom (`livenessAblatedAtomHmac: null`).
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
  const personaHandle = provenance?.personaHandle ?? null
  const hostPersonaBinding: HostPersonaBinding =
    personaHandle !== null && atomHmacs.length > 0
      ? { kind: 'persona', personaHandle, atomHmacs }
      : { kind: 'unbound' }
  return {
    wireCredentialAtoms: wireAuth.wireCredentialAtoms.map(({ carrier, name, valueHmac }) => ({
      carrier,
      name,
      valueHmac,
    })),
    setCookieTransitions: wireAuth.setCookieTransitions,
    livenessAblatedAtomHmac: null,
    hostPersonaBinding,
  }
}
