/**
 * The secret-free JWS stamp of one wire credential value (`WireAtomJwsCustody`), read in host custody before redaction
 * replaces the value. The kernel reads a scrubbed baseline's token scheme off it, so it must agree with the kernel's own
 * token reader (`readJws`) on every token: `tests/jwt-alg-none-baseline-seal.test.ts` holds the two together.
 */
import { parseWireJsonText } from '../json/wire-json.ts'
import type { WireAtomJwsCustody, WireCredentialCarrier } from '../ports/kernel-host-ports.ts'

const BEARER = 'Bearer '

/** `seg` is the one unpadded base64url spelling of its bytes. */
const isCanonicalSegment = (seg: string): boolean =>
  Buffer.from(seg, 'base64url').toString('base64url') === seg

/** The `alg` a JOSE header segment names; `null`: no single reading (not canonical UTF-8 JSON, or a repeated member). */
function joseAlgOf(seg: string): string | null {
  const bytes = Buffer.from(seg, 'base64url')
  const text = bytes.toString('utf8')
  if (seg === '' || !isCanonicalSegment(seg) || !Buffer.from(text).equals(bytes)) return null
  const json = parseWireJsonText(text)
  if (json.kind !== 'unique') return null
  const header: unknown = json.value
  if (typeof header !== 'object' || header === null || Array.isArray(header)) return null
  const alg: unknown = Object.getOwnPropertyDescriptor(header, 'alg')?.value
  return typeof alg === 'string' && alg.trim() !== '' ? alg.trim() : null
}

function tokenCustodyOf(token: string): WireAtomJwsCustody {
  const [header, claims, signature, ...rest] = token.split('.')
  if (header === undefined || claims === undefined || signature === undefined || rest.length > 0)
    return 'non_jws'
  const alg = joseAlgOf(header)
  if (alg === null || !isCanonicalSegment(claims) || !isCanonicalSegment(signature))
    return 'non_jws'
  return alg.toLowerCase() === 'none' || signature === '' ? 'unsecured_jws' : 'signed_jws'
}

/** `value`, and its percent-decoded text when it has one (a cookie often holds `Bearer%20<token>`). */
function textsOf(value: string): readonly string[] {
  if (!value.includes('%')) return [value]
  try {
    return [value, decodeURIComponent(value)]
  } catch {
    return [value] // a malformed escape has no decoded text: the raw one is all the wire carried
  }
}

// @syntactic-regex: wire-grammar RFC 4648 §5, RFC 7515 §7.1 — everything outside a compact JWS's base64url and `.` characters
const NON_JWS_RUN = /[^A-Za-z0-9_.-]+/

/** Some base64url / `.` run inside `value` is an unsecured JWS (behind another scheme word, quoted or encoded). */
const embedsUnsecuredJws = (value: string): boolean =>
  textsOf(value).some(text =>
    text.split(NON_JWS_RUN).some(run => tokenCustodyOf(run) === 'unsecured_jws'),
  )

/**
 * The stamp of one credential `value` on its carrier. `Authorization` holds a token behind `Bearer ` only (the form the
 * kernel's bearer carrier reads); every other carrier holds it whole. Any other value is `non_jws`, which vouches for
 * nothing, unless an unsecured JWS rides inside it: the app may read that one, so it is stamped (the stamp only refuses).
 */
export function jwsCustodyOf(
  carrier: WireCredentialCarrier,
  name: string,
  value: string,
): WireAtomJwsCustody {
  const whole = value.trim()
  const isAuthorization = carrier === 'header' && name.trim().toLowerCase() === 'authorization'
  const token = !isAuthorization
    ? whole
    : whole.startsWith(BEARER)
      ? whole.slice(BEARER.length).trim()
      : ''
  const custody = tokenCustodyOf(token)
  return custody === 'non_jws' && embedsUnsecuredJws(whole) ? 'unsecured_jws' : custody
}
