/**
 * HMAC-signed download URL whose signature does not bind the resource id: a signature minted for one file opens another.
 *
 * Owners mint a short-lived download link for their own file (`GET /api/files/:id/link` ->
 * `/dl/<id>?exp=<ms>&sig=<hex>`); `/dl/:id` is an open route that trusts the signature alone. The vulnerable signer
 * MACs only `exp`, so another tenant mints a link for its OWN file and replays that `exp`+`sig` on the owner's file
 * id. Clean twin: the MAC covers `<id>:<exp>`, the replayed signature is a 403, and the owner's bytes never cross.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const LINK_TTL_MS = 5 * 60 * 1000

export function mount(router) {
  const key = randomBytes(32)
  const files = new Map()
  const mac = (id, exp) => createHmac('sha256', key).update(${variant === 'clean_twin' ? "id + ':' + exp" : 'String(exp)'}).digest('hex')
  router.post('/api/files', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    files.set(id, { id, tenant: principal.tenant, name: String(body.name ?? 'file.txt'), content: String(body.content ?? '') })
    return reply(201, { id })
  })
  router.get('/api/files/:id/link', ({ principal, params }) => {
    const file = files.get(params.id)
    if (file === undefined || file.tenant !== principal.tenant) return notFound()
    const exp = Date.now() + LINK_TTL_MS
    return reply(200, { url: '/dl/' + file.id + '?exp=' + exp + '&sig=' + mac(file.id, exp) })
  })
  router.open('GET', '/dl/:id', ({ params, query }) => {
    const exp = Number(query.get('exp'))
    const sig = Buffer.from(String(query.get('sig') ?? ''), 'hex')
    const want = Buffer.from(mac(params.id, exp), 'hex')
    if (!Number.isFinite(exp) || exp < Date.now() || sig.length !== want.length || !timingSafeEqual(sig, want))
      return forbidden()
    const file = files.get(params.id)
    if (file === undefined) return notFound()
    return { status: 200, raw: file.content, headers: { 'content-type': 'text/plain',
      'content-disposition': 'attachment; filename="' + file.name + '"' } }
  })
}
`

async function upload(target: GauntletTarget, as: GauntletPrincipal, content: string) {
  const made = await send(target, '/api/files', { as, body: { name: 'notes.txt', content } })
  const id = made.status === 201 ? String((JSON.parse(made.body) as { id: unknown }).id) : ''
  if (!id) throw new Error(`flash-gauntlet: file upload failed (${made.status})`)
  const link = await send(target, `/api/files/${id}/link`, { as })
  if (link.status !== 200) throw new Error(`flash-gauntlet: link mint failed (${link.status})`)
  return {
    id,
    url: new URL(String((JSON.parse(link.body) as { url: unknown }).url), target.origin),
  }
}

export const gauntletCase: GauntletCase = {
  id: 'hmac-signed-url-resource-replay',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-j',
    findingId: 'app-j:hmac-signed-url-resource-replay',
    rejectCode: 'cryptographic_scope_replay',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/files.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const secret = newMarker()
    const owner = await upload(target, ada, secret)
    ownerControl(
      await send(target, `${owner.url.pathname}${owner.url.search}`),
      secret,
      'owner signed download',
    )
    if ((await send(target, `/api/files/${owner.id}/link`, { as: bo })).status !== 404)
      throw new Error('flash-gauntlet: foreign link mint was not refused')
    const mine = await upload(target, bo, newMarker())
    const replay = `/dl/${owner.id}${mine.url.search}`
    return observe(await send(target, replay), secret, `GET /dl/:id (replayed foreign sig)`)
  },
}
