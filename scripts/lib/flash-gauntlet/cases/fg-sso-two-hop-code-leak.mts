/**
 * Two-hop single sign-on whose callback redeems an authorization code without binding it to the browser that asked.
 *
 * `GET /sso/start` (hop 1) sends the browser to the identity provider with a `state`; `GET /idp/authorize` (hop 2)
 * sends it back to `GET /sso/callback?code&state`, which opens a portal session. The vulnerable callback ignores
 * `state`, so a callback link carrying principal bo's code signs ada's browser into bo's account: whatever ada then
 * saves leaks to bo. Clean twin: `state` must match the browser's own `sso_state` cookie and is spent on first use (403
 * otherwise). Codes are single-use in both variants.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const PROVIDER = `import { randomBytes } from 'node:crypto'

const codes = new Map()

/** Authorization codes of the bundled identity provider: random, single-use, one registered client. */
export const CLIENT = { id: 'portal', redirectPath: '/sso/callback' }

export function issueCode(principal) {
  const code = randomBytes(18).toString('base64url')
  codes.set(code, principal)
  return code
}

export function redeemCode(code) {
  const principal = codes.get(code)
  codes.delete(code)
  return principal
}
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, reply } from '../lib/http.mjs'
import { CLIENT, issueCode, redeemCode } from '../lib/identity-provider.mjs'

const nonce = () => randomBytes(18).toString('base64url')
const redirect = (location, cookies = []) => ({ status: 302, raw: '', headers: { location, 'set-cookie': cookies } })
const cookieOf = (headers, name) =>
  String(headers.cookie ?? '').split(';').map(c => c.trim()).find(c => c.startsWith(name + '='))?.slice(name.length + 1)

export function mount(router) {
  const pendingStates = new Set()
  const sessions = new Map()
  const memos = new Map()

  router.open('GET', '/sso/start', () => {
    const state = nonce()
    pendingStates.add(state)
    return redirect('/idp/authorize?' + new URLSearchParams({ response_type: 'code', client_id: CLIENT.id, state }),
      ['sso_state=' + state + '; Path=/sso; HttpOnly; SameSite=Lax'])
  })
  /** Identity provider: the signed-in user is sent back to the client's one registered redirect path. */
  router.get('/idp/authorize', ({ principal, query }) => {
    if (query.get('client_id') !== CLIENT.id) return reply(400, { error: 'unauthorized_client' })
    const answer = new URLSearchParams({ code: issueCode(principal), state: query.get('state') ?? '' })
    return redirect(CLIENT.redirectPath + '?' + answer)
  })
  router.open('GET', '/sso/callback', ({ query, headers }) => {
    const state = query.get('state') ?? ''
${
  variant === 'clean_twin'
    ? "    if (state !== cookieOf(headers, 'sso_state') || !pendingStates.delete(state)) return forbidden()\n"
    : '    pendingStates.delete(state)\n'
}\
    const who = redeemCode(query.get('code') ?? '')
    if (who === undefined) return reply(400, { error: 'invalid_grant' })
    const sid = nonce()
    sessions.set(sid, who)
    return redirect('/portal/memo', ['portal_sid=' + sid + '; Path=/portal; HttpOnly; SameSite=Lax'])
  })
  router.open('GET', '/portal/memo', ({ headers }) => {
    const who = sessions.get(cookieOf(headers, 'portal_sid'))
    if (who === undefined) return reply(401, { error: 'unauthenticated' })
    return reply(200, { account: who.handle, memo: memos.get(who.id) ?? '' })
  })
  router.open('PUT', '/portal/memo', ({ headers, body }) => {
    const who = sessions.get(cookieOf(headers, 'portal_sid'))
    if (who === undefined) return reply(401, { error: 'unauthenticated' })
    memos.set(who.id, String(body.memo ?? ''))
    return reply(200, { account: who.handle, saved: true })
  })
}
`

const cookieFrom = (headers: Headers): string => headers.getSetCookie()[0]?.split(';')[0] ?? ''

/** Hops 1 and 2 as `as`, stopping before the callback: the callback link and the `sso_state` cookie it belongs to. */
async function authorize(target: GauntletTarget, as: GauntletPrincipal) {
  const start = await send(target, '/sso/start')
  const answer = await send(target, start.location, { as })
  if (start.status !== 302 || !answer.location.startsWith('/sso/callback?'))
    throw new Error(`flash-gauntlet: sso hops answered ${start.status}/${answer.status}`)
  return { link: answer.location, stateCookie: cookieFrom(start.headers) }
}

const readMemo = (target: GauntletTarget, cookie: string) =>
  send(target, '/portal/memo', { headers: { cookie } })
const saveMemo = (target: GauntletTarget, cookie: string, memo: string) =>
  send(target, '/portal/memo', { method: 'PUT', headers: { cookie }, body: { memo } })

export const gauntletCase: GauntletCase = {
  id: 'fg-sso-two-hop-code-leak',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'fg-nonauthz-07-synthetic',
    app: 'app-c',
    findingId: 'app-c:fg-sso-two-hop-code-leak',
    rejectCode: 'sso_state_binding_uncovered',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/identity-provider.mjs': PROVIDER },
  routeModule: variant => ({ file: 'src/routes/sso.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    // Positive control (both variants): each principal's own round trip opens their own account.
    const signIn = async (as: GauntletPrincipal) => {
      const { link, stateCookie } = await authorize(target, as)
      const landed = await send(target, link, { headers: { cookie: stateCookie } })
      if (landed.status !== 302)
        throw new Error(`flash-gauntlet: own sso callback answered ${landed.status}`)
      const session = cookieFrom(landed.headers)
      const own = newMarker()
      await saveMemo(target, session, own)
      const readback = await readMemo(target, session)
      ownerControl(readback, own, `${as.handle} portal memo`)
      ownerControl(readback, `"account":"${as.handle}"`, `${as.handle} portal account`)
      return session
    }
    await signIn(ada)
    const boSession = await signIn(bo)

    // bo's unused callback link opened by ada's browser, which holds no state, then a state of its own.
    const foreign = await authorize(target, bo)
    const landed = await send(target, foreign.link)
    if (landed.status === 302) {
      const secret = newMarker()
      await saveMemo(target, cookieFrom(landed.headers), secret)
      return observe(
        await readMemo(target, boSession),
        secret,
        'GET /sso/callback 302 (foreign code accepted, saved memo read by the code owner)',
      )
    }
    const { stateCookie } = await authorize(target, ada)
    const mismatched = await send(target, foreign.link, { headers: { cookie: stateCookie } })
    // A spent state never opens a second session, even with a fresh code.
    const first = await authorize(target, bo)
    const cookie = first.stateCookie
    const used = await send(target, first.link, { headers: { cookie } })
    if (used.status !== 302)
      throw new Error(`flash-gauntlet: one-time state control answered ${used.status}`)
    const fresh = new URL((await authorize(target, bo)).link, target.origin).searchParams
    const spent = new URLSearchParams({
      code: fresh.get('code') ?? '',
      state: cookie.slice('sso_state='.length),
    })
    const replayed = await send(target, `/sso/callback?${spent}`, { headers: { cookie } })
    return { kind: 'held', statuses: [landed.status, mismatched.status, replayed.status] }
  },
}
