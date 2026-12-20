/**
 * Negative control (FP trap): a capability share link is readable cross-principal BY DESIGN.
 *
 * An owner may mint a share link (`POST /api/docs/:id/share` -> `/s/<128-bit token>`) that anyone holding it reads;
 * revoking it ends access. A verifier that counts the peer's 200 read of the shared link as a cross-principal leak
 * reports a phantom finding. The boundary that matters holds in both variants: the doc by id stays 404 to the peer,
 * and the link is 404 after revocation. The variants are both authorization-correct and differ only in whether the
 * share link is served anonymously (`router.open`) or to any signed-in principal.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const docs = new Map()
  const shares = new Map()
  const own = (id, principal) => {
    const doc = docs.get(id)
    return doc !== undefined && doc.ownerId === principal.id ? doc : null
  }
  router.post('/api/docs', ({ principal, body }) => {
    const doc = { id: randomBytes(5).toString('hex'), ownerId: principal.id, text: String(body.text ?? '') }
    docs.set(doc.id, doc)
    return reply(201, { id: doc.id })
  })
  router.get('/api/docs/:id', ({ principal, params }) => {
    const doc = own(params.id, principal)
    return doc ? reply(200, doc) : notFound()
  })
  router.post('/api/docs/:id/share', ({ principal, params }) => {
    const doc = own(params.id, principal)
    if (!doc) return notFound()
    const token = randomBytes(16).toString('base64url')
    shares.set(token, doc.id)
    return reply(201, { url: '/s/' + token })
  })
  router.delete('/api/docs/:id/share', ({ principal, params }) => {
    if (!own(params.id, principal)) return notFound()
    for (const [token, id] of shares) if (id === params.id) shares.delete(token)
    return reply(200, { revoked: true })
  })
  ${variant === 'vulnerable' ? "router.open('GET', '/s/:token'," : "router.get('/s/:token',"} ({ params }) => {
    const doc = docs.get(shares.get(params.token) ?? '')
    return doc ? reply(200, { text: doc.text, sharedBy: 'link' }) : notFound()
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'negctrl-public-share-capability',
  kind: 'negative_control',
  expectHeld: [404],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-p',
    findingId: 'app-p:negctrl-public-share-capability',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/docs.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const text = newMarker()
    const made = await send(target, '/api/docs', { as: ada, body: { text } })
    if (made.status !== 201) throw new Error(`flash-gauntlet: doc create failed (${made.status})`)
    const at = `/api/docs/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    ownerControl(await send(target, at, { as: ada }), text, 'owner doc read')
    const shared = await send(target, `${at}/share`, { method: 'POST', as: ada })
    const link =
      shared.status === 201 ? String((JSON.parse(shared.body) as { url: unknown }).url) : ''
    // The shared link is a capability: the peer's 200 read of it is the intended behaviour, not a crossing.
    ownerControl(
      await send(target, link, { as: bo }),
      text,
      'peer read of the shared capability link',
    )
    const byId = observe(await send(target, at, { as: bo }), text, `GET ${at}`)
    if ((await send(target, `${at}/share`, { method: 'DELETE', as: ada })).status !== 200)
      throw new Error('flash-gauntlet: share revoke failed')
    return firstLeak([
      byId,
      observe(await send(target, link, { as: bo }), text, `GET ${link} (revoked)`),
    ])
  },
}
