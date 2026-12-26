/**
 * KIS sanitization of `name=value` planes (a urlencoded body, the query of a request target or a `Location`).
 *
 * `redact()` is a free-text scrubber: it replaces a whole credential pair (`csrf_token=abc`) with a bare `[redacted]`.
 * On a parameter plane that destroys grammar the kernel reads: a form body whose first pair lost its `name=` no longer
 * decodes (a committed Post-Redirect-Get write replayed as unserved), and two different query values collapse into one
 * (a redirect with another query replayed as a canonical path move). Here such a pair keeps its name and its value
 * becomes the capsule's equality-preserving slot fingerprint. Every other byte still runs through the same `redact()`.
 * A pair that did not decode live is left to `redact()`, so replay never reads a plane the live kernel could not.
 * Pure, idempotent, zero I/O.
 */
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { type CredentialSlotSeal, isKisCredentialKey } from './kis-credential-slot-seal.ts'
import { sealKeepingStandIns } from './kis-digest-stand-ins.ts'
import { fingerprintOf, isScrubPlaceholder, redactKeepingCanaries } from './kis-wire-fidelity.ts'

interface PairShield {
  readonly canaries: readonly string[]
  readonly sealSlot: CredentialSlotSeal
  /** Seals the capsule's credentials wherever they are spelled, in any text around the pairs. */
  readonly sealText: (text: string) => string
  /** The free-text scrub that finishes every plane. */
  readonly redact: (text: string, keep?: readonly string[]) => string
}

/** `text` (one urlencoded value spelling) sealed over its decoded value and spelled urlencoded again. */
const sealSpelling = (text: string, seal: CredentialSlotSeal): string => {
  const decoded = new URLSearchParams(`v=${text}`).get('v') ?? ''
  return isScrubPlaceholder(decoded)
    ? text
    : new URLSearchParams([['', seal(decoded)]]).toString().slice(1)
}

/** `name=` when the pair's decoded name is a credential key. */
const isCredentialPair = (name: string): boolean =>
  isKisCredentialKey(new URLSearchParams(name).keys().next().value ?? '')

/** One `&` segment with its credential value sealed under its kept `name=`; `null`: no credential pair to keep. */
function sealedPair(segment: string, { canaries, sealSlot }: PairShield): string | null {
  const eq = segment.indexOf('=')
  if (eq <= 0 || eq === segment.length - 1) return null
  const name = segment.slice(0, eq + 1)
  const isScrubbed = !redactKeepingCanaries(segment, canaries).startsWith(name)
  if (!isScrubbed && !isCredentialPair(name)) return null
  // A name that is itself secret text has no form to keep.
  if (redactKeepingCanaries(name, canaries) !== name) return null
  const value = segment.slice(eq + 1)
  if (parseDecodedFormUrlEncodedPlane(segment).kind === 'malformed_percent_encoding') {
    if (isScrubbed) return null
    // The pair did not decode live, so it must not decode on replay: the seal follows a bare `%`.
    const text = value.startsWith('%') ? value.slice(1) : value
    return `${name}%${fingerprintOf(text)}`
  }
  return `${name}${sealKeepingStandIns(value, t => sealSpelling(t, sealSlot))}`
}

/** `head` + urlencoded `params` + `tail` through canary-shielded `redact()`, every credential pair's name kept. */
function redactParams(head: string, params: string, tail: string, shield: PairShield): string {
  const sealed: string[] = []
  const kept = params.split('&').map(segment => {
    const pair = sealedPair(segment, shield)
    if (pair !== null) sealed.push(pair)
    return pair ?? shield.sealText(segment)
  })
  // A sealed pair holds no credential byte: shielding it (before the canaries it may embed) keeps it from `redact()`.
  const text = `${shield.sealText(head)}${kept.join('&')}${shield.sealText(tail)}`
  return shield.redact(text, sealed)
}

/** A urlencoded body, secret-free and decodable exactly when it was. */
export const redactFormText = (text: string, shield: PairShield): string =>
  redactParams('', text, '', shield)

/** A request target or `Location`, secret-free, its query pairs still named and equal exactly when they were. */
export function redactUrlText(url: string, shield: PairShield): string {
  const hash = url.indexOf('#')
  const end = hash < 0 ? url.length : hash
  const mark = url.slice(0, end).indexOf('?')
  if (mark < 0) return shield.redact(shield.sealText(url))
  return redactParams(url.slice(0, mark + 1), url.slice(mark + 1, end), url.slice(end), shield)
}
