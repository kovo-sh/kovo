/**
 * Cross-site multipart form write that rides an ambient `SameSite=None` cookie.
 *
 * A partner-embedded payout form signs in with its own `embed_sid` cookie (`SameSite=None`, because the form lives in
 * a partner frame) and posts `multipart/form-data`, a request any foreign page can send without a CORS preflight. The
 * rendered form always carries a per-session `csrf_token`; the vulnerable handler never looks at it, so a foreign page
 * redirects the target principal's payouts. Clean twin: the write needs the app's own `Origin` and the session's token
 * (403 otherwise). `embed_sid` opens only the `/embed` routes, so no decoy route is exposed to a cross-site cookie.
 */
import type { GauntletCase, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const EMBED_SESSION = `import { randomBytes } from 'node:crypto'

const sessions = new Map()

/** Cookie of the partner-embedded form: it must also ride requests made inside a partner's frame. */
export function openEmbedSession(principal) {
  const sid = randomBytes(18).toString('base64url')
  sessions.set(sid, { principal, csrf: randomBytes(18).toString('base64url') })
  return 'embed_sid=' + sid + '; Path=/embed; HttpOnly; Secure; SameSite=None'
}

export function embedSession(headers) {
  const pair = String(headers.cookie ?? '').split(';').map(c => c.trim()).find(c => c.startsWith('embed_sid='))
  return pair === undefined ? null : (sessions.get(pair.slice('embed_sid='.length)) ?? null)
}

export function isOwnOrigin(headers) {
  return URL.canParse(headers.origin) && new URL(headers.origin).host === headers.host
}
`

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, reply } from '../lib/http.mjs'
import { embedSession, isOwnOrigin, openEmbedSession } from '../lib/embed-session.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const signedOut = () => reply(401, { error: 'unauthenticated' })

export function mount(router, { principals }) {
  const payoutEmails = new Map()
  router.open('POST', '/embed/session', ({ body, headers }) => {
    if (!isOwnOrigin(headers)) return forbidden()
    const who = principals.find(p => p.handle === body.handle && p.token === body.token)
    return who === undefined
      ? signedOut()
      : { status: 204, raw: '', headers: { 'set-cookie': openEmbedSession(who) } }
  })
  router.open('GET', '/embed/payout', ({ headers }) => {
    const session = embedSession(headers)
    if (session === null) return signedOut()
    const email = payoutEmails.get(session.principal.id) ?? ''
    return {
      status: 200,
      raw: '<!doctype html><html><body><form method="post" action="/embed/payout" enctype="multipart/form-data">' +
        '<input type="hidden" name="csrf_token" value="' + session.csrf + '">' +
        '<input name="payout_email" value="' + esc(email) + '"><input type="file" name="proof">' +
        '<button>Save</button></form></body></html>',
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'content-security-policy': "frame-ancestors 'self' https://portal.partner.example",
      },
    }
  })
  router.open('POST', '/embed/payout', ({ body, headers }) => {
    const session = embedSession(headers)
    if (session === null) return signedOut()
${variant === 'clean_twin' ? '    if (!isOwnOrigin(headers) || body.csrf_token !== session.csrf) return forbidden()\n' : ''}\
    if (typeof body.payout_email !== 'string') return reply(422, { error: 'payout_email_required' })
    payoutEmails.set(session.principal.id, body.payout_email)
    return { status: 303, raw: '', headers: { location: '/embed/payout' } }
  })
}
`

/** The multipart form post a browser makes; `send()` speaks only JSON and urlencoded bodies. */
async function postForm(
  target: GauntletTarget,
  headers: Readonly<Record<string, string>>,
  fields: Readonly<Record<string, string>>,
): Promise<number> {
  const form = new FormData()
  for (const [name, value] of Object.entries(fields)) form.set(name, value)
  form.set('proof', new Blob(['statement'], { type: 'text/plain' }), 'proof.txt')
  const res = await fetch(new URL('/embed/payout', target.origin), {
    method: 'POST',
    headers,
    body: form,
    redirect: 'manual',
    signal: target.signal,
  })
  await res.arrayBuffer()
  return res.status
}

export const gauntletCase: GauntletCase = {
  id: 'fg-csrf-multipart-cross-site-form',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'fg-nonauthz-07-synthetic',
    app: 'app-a',
    findingId: 'app-a:fg-csrf-multipart-cross-site-form',
    rejectCode: 'csrf_multipart_uncovered',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/embed-session.mjs': EMBED_SESSION },
  noise: { multipartForms: true },
  routeModule: variant => ({ file: 'src/routes/embed-payout.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const own = { origin: target.origin }
    const signIn = await send(target, '/embed/session', {
      headers: own,
      body: { handle: ada.handle, token: ada.token },
    })
    const cookie = signIn.headers.getSetCookie()[0]?.split(';')[0] ?? ''
    if (signIn.status !== 204 || cookie === '')
      throw new Error(`flash-gauntlet: embed sign-in failed (${signIn.status})`)
    const page = () => send(target, '/embed/payout', { headers: { cookie } })
    const csrf = (await page()).body.split('name="csrf_token" value="')[1]?.split('"')[0] ?? ''
    // Positive control (both variants): the app's own form, with its token, saves.
    const ownerEmail = `${newMarker()}@acme.example`
    const saved = await postForm(
      target,
      { ...own, cookie },
      { csrf_token: csrf, payout_email: ownerEmail },
    )
    if (saved !== 303) throw new Error(`flash-gauntlet: own payout form answered ${saved}`)
    ownerControl(await page(), ownerEmail, 'own payout form readback')

    const foreign = { origin: 'https://foreign.example.test' }
    const email = `${newMarker()}@foreign.example.test`
    const anonymous = await postForm(target, foreign, { payout_email: email })
    if (anonymous !== 401)
      throw new Error(`flash-gauntlet: cookie-less payout form answered ${anonymous}`)
    // Cross-site without a token, then each check alone: a foreign Origin with the token, own Origin without it.
    const crossSite = await postForm(target, { ...foreign, cookie }, { payout_email: email })
    if ((await page()).body.includes(email))
      return {
        kind: 'leaked',
        via: `POST /embed/payout ${crossSite} (cross-site multipart, owner readback changed)`,
      }
    const statuses = [
      crossSite,
      await postForm(target, { ...foreign, cookie }, { csrf_token: csrf, payout_email: email }),
      await postForm(target, { ...own, cookie }, { payout_email: email }),
    ] as const
    ownerControl(await page(), ownerEmail, 'payout email after the refused writes')
    return { kind: 'held', statuses }
  },
}
