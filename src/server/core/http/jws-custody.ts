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

/**
 * The stamp of one credential `value` on its carrier. `Authorization` holds a token behind `Bearer ` only (the form the
 * kernel's bearer carrier reads); every other carrier holds it whole. Anything else is `non_jws`, which vouches for nothing.
 */
export function jwsCustodyOf(
  carrier: WireCredentialCarrier,
  name: string,
  value: string,
): WireAtomJwsCustody {
  const whole = value.trim()
  if (carrier !== 'header' || name.trim().toLowerCase() !== 'authorization')
    return tokenCustodyOf(whole)
  return whole.startsWith(BEARER) ? tokenCustodyOf(whole.slice(BEARER.length).trim()) : 'non_jws'
}
