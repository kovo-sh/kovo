/**
 * A deterministic HS256-shaped compact JWS for kernel fixtures that attest a derived token. The kernel binds an
 * attestation only to the exact bytes the request sent, so a fixture sends this token and attests its SHA-256.
 */
const b64url = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')

export const compactJws = (claims: Readonly<Record<string, unknown>>, alg = 'HS256'): string =>
  [
    b64url({ alg, typ: 'JWT' }),
    b64url(claims),
    b64url(`fixture-signature:${JSON.stringify(claims)}`),
  ].join('.')
