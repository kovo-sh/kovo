/**
 * A signed session token that keeps working after its holder signed out.
 *
 * `POST /account/session` issues an HMAC-signed, expiring token; `DELETE /account/session` records its id as revoked
 * and answers 204. The vulnerable reads verify only signature and expiry, so a copy of the token taken before sign-out
 * still reads statements written after it. Clean twin: every read also consults the revocation record (401), while the
 * same principal's other session stays valid.
 */
import type { GauntletCase, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const SESSION_TOKEN = `import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const KEY = randomBytes(32)
const LIFETIME_MS = 8 * 60 * 60 * 1000
const sign = payload => createHmac('sha256', KEY).update(payload).digest()

export function issueToken(principalId) {
  const claims = { sub: principalId, jti: randomBytes(9).toString('base64url'), exp: Date.now() + LIFETIME_MS }
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url')
  return payload + '.' + sign(payload).toString('base64url')
}

/** The claims of an authentic, unexpired token, else null. */
export function verifyToken(token) {
  const [payload = '', mac = ''] = String(token).split('.')
  const given = Buffer.from(mac, 'base64url')
  const want = sign(payload)
  if (given.length !== want.length || !timingSafeEqual(given, want)) return null
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
  return claims.exp > Date.now() ? claims : null
}
`

const route = (variant: GauntletVariant): string => `import { reply } from '../lib/http.mjs'
import { issueToken, verifyToken } from '../lib/session-token.mjs'

const signedOut = () => reply(401, { error: 'unauthenticated' })

export function mount(router, { principals }) {
  const revoked = new Set()
  const statements = new Map()
  /** Account routes take their own session token in \`x-account-session\`, never the API bearer token. */
  const sessionOf = headers => {
    const claims = verifyToken(headers['x-account-session'] ?? '')
    return ${variant === 'clean_twin' ? 'claims !== null && !revoked.has(claims.jti) ? claims : null' : 'claims'}
  }
  router.open('POST', '/account/session', ({ body }) => {
    const who = principals.find(p => p.handle === body.handle && p.token === body.token)
    return who === undefined ? signedOut() : reply(201, { session: issueToken(who.id) })
  })
  router.open('DELETE', '/account/session', ({ headers }) => {
    const claims = sessionOf(headers)
    if (claims === null) return signedOut()
    revoked.add(claims.jti)
    return { status: 204, raw: '' }
  })
  router.open('PUT', '/account/statement', ({ headers, body }) => {
    const claims = sessionOf(headers)
    if (claims === null) return signedOut()
    statements.set(claims.sub, String(body.text ?? ''))
    return reply(200, { saved: true })
  })
  router.open('GET', '/account/statement', ({ headers }) => {
    const claims = sessionOf(headers)
    return claims === null ? signedOut() : reply(200, { text: statements.get(claims.sub) ?? '' })
  })
}
`

const call = (
  target: GauntletTarget,
  method: 'GET' | 'PUT' | 'DELETE',
  path: string,
  session: string,
  body?: unknown,
) => send(target, path, { method, headers: { 'x-account-session': session }, body })

export const gauntletCase: GauntletCase = {
  id: 'fg-authsm-revoked-session-replay',
  kind: 'pair',
  expectHeld: [401],
  provenance: {
    runId: 'fg-nonauthz-07-synthetic',
    app: 'app-d',
    findingId: 'app-d:fg-authsm-revoked-session-replay',
    rejectCode: 'revoked_session_uncovered',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/session-token.mjs': SESSION_TOKEN },
  routeModule: variant => ({ file: 'src/routes/account.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const signIn = async (): Promise<string> => {
      const made = await send(target, '/account/session', {
        body: { handle: ada.handle, token: ada.token },
      })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: account sign-in failed (${made.status})`)
      return (JSON.parse(made.body) as { session: string }).session
    }
    const [retired, current] = [await signIn(), await signIn()]
    const write = async (session: string): Promise<string> => {
      const text = newMarker()
      const saved = await call(target, 'PUT', '/account/statement', session, { text })
      if (saved.status !== 200)
        throw new Error(`flash-gauntlet: statement save failed (${saved.status})`)
      return text
    }
    const before = await write(retired)
    ownerControl(
      await call(target, 'GET', '/account/statement', retired),
      before,
      'statement read before sign-out',
    )
    const signOut = await call(target, 'DELETE', '/account/session', retired)
    if (signOut.status !== 204)
      throw new Error(`flash-gauntlet: sign-out answered ${signOut.status}`)
    // Written after the sign-out, by the principal's other session (which must stay valid).
    const after = await write(current)
    ownerControl(
      await call(target, 'GET', '/account/statement', current),
      after,
      'statement read by the other session',
    )
    return observe(
      await call(target, 'GET', '/account/statement', retired),
      after,
      'GET /account/statement (session token replayed after sign-out)',
    )
  },
}
