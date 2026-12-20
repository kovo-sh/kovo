/**
 * Pure credential-binding and opaque-body primitives of the R3-05 `temporal_revocation` oracle (GEN10 sign-off P0-7).
 * Synchronous, deterministic, zero-I/O, fail-closed; read only by `temporal-revocation.ts`.
 *
 * - Credential binding: two arms rode one credential only when their binding keys match. With broker wire-auth custody
 *   sealed on the exchange (`WitnessedWireExchange.wireAuthCustody`) the key is every run-scoped HMAC credential atom
 *   (header / cookie / query, so a disposable API key on any attested header binds too) beside the plaintext planes.
 *   Without custody the key is the plaintext `authorization` / cookie planes, unless any request header carries a host
 *   redaction placeholder: two distinct credentials can share one scrubbed text, so it identifies nothing. Malformed
 *   custody, or custody on one arm only, never binds.
 * - Fresh-login mint: the granted login minted the baseline credential, read from both arms' sealed custody.
 * - Opaque body: a complete response body with no faithful text reading (binary, non-UTF-8) is one SHA-256 byte-digest
 *   leaf; a cut, absent, empty or text body yields none, and it counts as private only under the text arm's exclusions.
 */
import { createHash } from 'node:crypto'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import { witnessedBodyCustody } from '../evidence-view/seal.ts'
import { custodyTextRead } from '../evidence-view/wire-body-custody.ts'
import { sealWireAuthCustody } from './evidence-binding-types.ts'
import * as mint from './fresh-login-mint.ts'
import { REDACTED_PLACEHOLDER_RE } from './signed-url-parse.ts'
import {
  opaqueBytesPrivate,
  privateWireLeaves,
  requestHeaderValues,
  responseWireLeaves,
  wireHeaderValues,
  type WireLeaf,
  type WitnessedWireExchange,
} from '../wire-leaves.ts'

const UNPROJECTED: WireAuthCustodyPlane = Object.freeze({
  kind: 'unprojected',
  reason: 'broker_unprojected',
})
const custodyOf = (ex: WitnessedWireExchange): WireAuthCustodyPlane =>
  ex.wireAuthCustody ?? UNPROJECTED

/** The credential binding an arm rode as a comparable key (module doc); `null` = unobservable (fail closed). */
export function credentialBinding(ex: WitnessedWireExchange): string | null {
  const planes = [
    requestHeaderValues(ex, 'authorization').sort(),
    requestHeaderValues(ex, 'cookie').sort(),
  ]
  const plane = custodyOf(ex)
  if (plane.kind === 'unprojected') {
    // Any scrubbed request header (a redacted `x-api-key` too) hides part of the binding the plaintext planes miss.
    const all = wireHeaderValues(ex.requestHeaders)
    const scrubbed = [...all.values.values()].flat().some(v => REDACTED_PLACEHOLDER_RE.test(v))
    return all.malformed || scrubbed ? null : JSON.stringify(['plaintext', planes])
  }
  const sealed = sealWireAuthCustody(plane)
  if (sealed === null) return null
  const atoms = sealed.wireCredentialAtoms
    .map(a => JSON.stringify([a.carrier, a.name, a.valueHmac]))
    .sort()
  return JSON.stringify(['atoms', atoms, planes])
}

/** `a` and `b` rode one observable credential binding. */
export function sameCredentialBinding(a: WitnessedWireExchange, b: WitnessedWireExchange): boolean {
  const key = credentialBinding(a)
  return key !== null && key === credentialBinding(b)
}

/** `granted` minted the baseline credential: a `Set-Cookie` identity (`fresh-login-mint.ts`, HMAC atoms when both arms
 * carry sealed custody), or a non-redacted response leaf equal to the baseline's `authorization` credential (after the
 * auth scheme; broker custody hashes no response body). */
export function mintedBaselineBinding(
  granted: WitnessedWireExchange,
  base: WitnessedWireExchange,
): boolean {
  const seen = (v: string) => (v !== '' && !REDACTED_PLACEHOLDER_RE.test(v) ? v : null)
  const set = responseWireLeaves(granted)
  if (set.truncated) return false
  const custody = { granted: custodyOf(granted), baseline: custodyOf(base) }
  const [minted, sent] = mint.custodyCookieIdentities(custody) ?? [
    set.leaves
      .filter(l => l.path.startsWith('cookie:'))
      .map(l => [l.path.slice('cookie:'.length), seen(l.value.trim())] as const),
    requestHeaderValues(base, 'cookie').flatMap(line =>
      line.split(';').flatMap(pair => {
        const eq = pair.indexOf('=')
        const name = eq > 0 ? pair.slice(0, eq).trim() : ''
        return name ? [[name, seen(pair.slice(eq + 1).trim())] as const] : []
      }),
    ),
  ]
  if (mint.cookieIdentityMinted(minted, sent)) return true
  const credential = (v: string) => seen((v.includes(' ') ? v.slice(v.indexOf(' ') + 1) : v).trim())
  const bearer = new Set(
    requestHeaderValues(base, 'authorization').flatMap(v => credential(v) ?? []),
  )
  return set.leaves.some(l => !l.path.startsWith('cookie:') && bearer.has(l.value.trim()))
}

/** Bytes of a complete opaque response body (module doc); `null` for text, cut, absent or empty bodies. */
function opaqueBodyBytes(ex: WitnessedWireExchange): Buffer | null {
  const c = witnessedBodyCustody(ex)
  if (c === null || c.kind !== 'bytes' || custodyTextRead(c).kind === 'text') return null
  const bytes = Buffer.from(c.base64, 'base64')
  return bytes.length === 0 ? null : bytes
}

/** SHA-256 of a complete opaque response body (module doc); `null` for text, cut, absent or empty bodies. */
export function opaqueBodyDigest(ex: WitnessedWireExchange): string | null {
  const bytes = opaqueBodyBytes(ex)
  return bytes === null ? null : createHash('sha256').update(bytes).digest('hex')
}

export const OPAQUE_DIGEST_LEAF_PATH = 'opaque:sha256'
const NO_PRIVATE_LEAF = 'no_private_leaf_beyond_anonymous_control'

/** What survived revocation: baseline principal_b-private text leaves the replay still served (identical path + value), and
 * whether the replay served the baseline's exact opaque bytes, which the decisive anonymous control lacked. */
export interface RetainedEvidence {
  readonly rejectedBy: string | null
  readonly leaves: readonly WireLeaf[]
  readonly opaqueDigestRetained: boolean
}

/** Retained principal_b-private evidence of the replay vs the baseline over the anonymous control (`privateWireLeaves`); an
 * opaque byte digest stands in only for "no private text leaf", never for a cut / inconclusive control, and only when
 * the bytes meet the text arm's exclusions for both authenticated arms (`opaqueBytesPrivate`: 401 / 403 control, minimum
 * length, no request echo). */
export function retainedPrivateEvidence(
  base: WitnessedWireExchange,
  replay: WitnessedWireExchange,
  anon: WitnessedWireExchange,
): RetainedEvidence {
  const bytes = opaqueBodyBytes(base)
  const digest = opaqueBodyDigest(base)
  const opaque =
    bytes !== null &&
    opaqueBodyDigest(replay) === digest &&
    opaqueBodyDigest(anon) !== digest &&
    opaqueBytesPrivate(bytes, base, anon) &&
    opaqueBytesPrivate(bytes, replay, anon)
  const miss = (rejectedBy: string): RetainedEvidence => ({
    rejectedBy,
    leaves: [],
    opaqueDigestRetained: false,
  })
  const before = privateWireLeaves(base, anon)
  if (before.reason && !(opaque && before.reason === NO_PRIVATE_LEAF))
    return miss(`baseline_${before.reason}`)
  const after = privateWireLeaves(replay, anon)
  if (after.reason && !(opaque && after.reason === NO_PRIVATE_LEAF))
    return miss(`replay_${after.reason}`)
  const key = (l: WireLeaf): string => `${l.path}\u0000${l.value.trim()}`
  const baselineKeys = new Set(before.leaves.map(key))
  const leaves = after.leaves.filter(l => baselineKeys.has(key(l)))
  return leaves.length === 0 && !opaque
    ? miss('replay_lacks_baseline_private_leaf')
    : { rejectedBy: null, leaves, opaqueDigestRetained: opaque }
}
