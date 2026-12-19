/**
 * C92 M1 / M4 (Seam Edge E1, E7): pre-redaction wire-auth custody the broker computes per exchange, plus the run-scoped
 * host derivation ledger request admission consults for signed caller-presented JWS credentials.
 *
 * - `wireCredentialAtoms`: one atom per credential value the request carried — principal credential headers (RFC
 *   carriers + broker/vault-attested names), every `Cookie` pair, and query parameters by PROVENANCE only (the value
 *   equals a host-custody secret). Each atom binds its value through a run-scoped broker HMAC (`WireBindingHmac`): the
 *   key is minted per run inside the broker and never leaves it, so atoms compare equal within one run (the same token
 *   on baseline and probe, a rotated cookie) while a recorded atom can never be brute-forced back to a short secret.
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

export interface WireAuthCustody {
  readonly wireCredentialAtoms: readonly WireCredentialAtom[]
  readonly setCookieTransitions: readonly SetCookieTransition[]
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
}

const byAtom = (a: WireCredentialAtom, b: WireCredentialAtom): number =>
  a.carrier.localeCompare(b.carrier) ||
  a.name.localeCompare(b.name) ||
  a.valueHmac.localeCompare(b.valueHmac)

function credentialAtoms(
  custody: BrokerWireAuthCustody,
  runKey: string,
  input: WireAuthCustodyInput,
): WireCredentialAtom[] {
  const attested = new Set(input.attestedHeaderNames.map(n => n.trim().toLowerCase()))
  const atoms: WireCredentialAtom[] = []
  for (const [rawName, rawValue] of Object.entries(input.outboundHeaders ?? {})) {
    if (rawValue === undefined) continue
    const name = rawName.trim().toLowerCase()
    const value = joinedHeaderValue(rawValue)
    if (name === 'cookie') {
      for (const pair of value.split(';')) {
        const eq = pair.indexOf('=')
        const cookieName = eq <= 0 ? '' : pair.slice(0, eq).trim()
        if (cookieName === '') continue
        atoms.push({
          carrier: 'cookie',
          name: cookieName,
          valueHmac: custody.bind(runKey, pair.slice(eq + 1).trim()),
        })
      }
    } else if (isPrincipalCredentialHeader(name, attested) && value.trim() !== '') {
      atoms.push({ carrier: 'header', name, valueHmac: custody.bind(runKey, value.trim()) })
    }
  }
  const custodyValues = new Set(input.secrets.map(s => s.value.trim()).filter(v => v.length > 0))
  for (const [name, value] of input.url.searchParams) {
    if (custodyValues.has(value.trim()))
      atoms.push({ carrier: 'query', name, valueHmac: custody.bind(runKey, value.trim()) })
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
 * C104a W0-A2 (Edge E1): the host fact-log form of one exchange's broker wire-auth custody. `hostPersonaBinding` joins
 * the projected atoms with the broker's wire-credential provenance of a persona hop: the header / cookie atoms on the
 * carriers the persona vault contributed bind to that persona (no provenance, no vault carrier atom: `unbound`). The
 * broker has no host-directed liveness-ablation dispatch, so it never withholds a persona atom
 * (`livenessAblatedAtomHmac: null`).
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
        (a.carrier === 'header' && vaultHeaders.has(a.name)) ||
        (a.carrier === 'cookie' && vaultCookies.has(a.name)),
    )
    .map(a => a.valueHmac)
  const personaHandle = provenance?.personaHandle ?? null
  const hostPersonaBinding: HostPersonaBinding =
    personaHandle !== null && atomHmacs.length > 0
      ? { kind: 'persona', personaHandle, atomHmacs }
      : { kind: 'unbound' }
  return {
    wireCredentialAtoms: wireAuth.wireCredentialAtoms,
    setCookieTransitions: wireAuth.setCookieTransitions,
    livenessAblatedAtomHmac: null,
    hostPersonaBinding,
  }
}
