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
import { REDACTED } from '../../../secret-redaction.ts'
import type { CredentialSlotSeal } from './kis-credential-slot-seal.ts'
import { sealKeepingStandIns } from './kis-digest-stand-ins.ts'
import { redactKeepingCanaries } from './kis-wire-fidelity.ts'

interface PairShield {
  readonly canaries: readonly string[]
  readonly sealSlot: CredentialSlotSeal
}

/** `text` (one urlencoded value spelling) sealed over its decoded value and spelled urlencoded again. */
const sealSpelling = (text: string, seal: CredentialSlotSeal): string => {
  const decoded = new URLSearchParams(`v=${text}`).get('v') ?? ''
  return decoded === REDACTED
    ? text
    : new URLSearchParams([['', seal(decoded)]]).toString().slice(1)
}

/** One `&` segment with its value sealed when `redact()` would drop its `name=`; `null`: leave it to `redact()`. */
function sealedPair(segment: string, { canaries, sealSlot }: PairShield): string | null {
  const eq = segment.indexOf('=')
  if (eq <= 0) return null
  const name = segment.slice(0, eq + 1)
  if (redactKeepingCanaries(segment, canaries).startsWith(name)) return null
  // A name that is itself secret text, or a pair the decoder refuses, has no form to keep.
  if (redactKeepingCanaries(name, canaries) !== name) return null
  if (parseDecodedFormUrlEncodedPlane(segment).kind === 'malformed_percent_encoding') return null
  return `${name}${sealKeepingStandIns(segment.slice(eq + 1), t => sealSpelling(t, sealSlot))}`
}

/** `head` + urlencoded `params` + `tail` through canary-shielded `redact()`, every credential pair's name kept. */
function redactParams(head: string, params: string, tail: string, shield: PairShield): string {
  const sealed: string[] = []
  const kept = params.split('&').map(segment => {
    const pair = sealedPair(segment, shield)
    if (pair !== null) sealed.push(pair)
    return pair ?? segment
  })
  // A sealed pair holds no credential byte: shielding it (before the canaries it may embed) keeps it from `redact()`.
  return redactKeepingCanaries(`${head}${kept.join('&')}${tail}`, [...sealed, ...shield.canaries])
}

/** A urlencoded body, secret-free and decodable exactly when it was. */
export const redactFormText = (text: string, shield: PairShield): string =>
  redactParams('', text, '', shield)

/** A request target or `Location`, secret-free, its query pairs still named and equal exactly when they were. */
export function redactUrlText(url: string, shield: PairShield): string {
  const hash = url.indexOf('#')
  const end = hash < 0 ? url.length : hash
  const mark = url.slice(0, end).indexOf('?')
  if (mark < 0) return redactKeepingCanaries(url, shield.canaries)
  return redactParams(url.slice(0, mark + 1), url.slice(mark + 1, end), url.slice(end), shield)
}
