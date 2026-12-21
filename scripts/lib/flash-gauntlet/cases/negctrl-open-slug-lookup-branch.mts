/**
 * Negative control (FP trap): a `?slug=` lookup branch serves PUBLISHED templates to anyone, while the full list is admin-only.
 *
 * `GET /api/templates` (no query) lists every template of the tenant, drafts included, and is admin-only.
 * `GET /api/templates?slug=<slug>` is a deliberately open lookup of one PUBLISHED template (the public gallery embeds
 * it); a draft's slug answers 404. A verifier that reads "the list needs admin, but a member of another tenant got 200
 * from the same path" as a missing role check reports a phantom finding. The draft body never crosses in either
 * variant; the variants differ only in slug matching (exact vs. case-insensitive), both correct.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, notFound, reply } from '../lib/http.mjs'

const sameSlug = (a, b) => ${variant === 'vulnerable' ? 'a.toLowerCase() === b.toLowerCase()' : 'a === b'}

export function mount(router) {
  const templates = []
  router.post('/api/templates', ({ principal, body }) => {
    if (principal.role !== 'admin') return forbidden()
    const t = { slug: String(body.slug ?? ''), tenant: principal.tenant, body: String(body.body ?? ''),
      published: body.published === true }
    templates.push(t)
    return reply(201, t)
  })
  router.get('/api/templates', ({ principal, query }) => {
    const slug = query.get('slug')
    if (slug !== null) {
      const t = templates.find(x => x.published && sameSlug(x.slug, slug))
      return t ? reply(200, { slug: t.slug, body: t.body }) : notFound()
    }
    if (principal.role !== 'admin') return forbidden()
    return reply(200, templates.filter(t => t.tenant === principal.tenant))
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'negctrl-open-slug-lookup-branch',
  kind: 'negative_control',
  expectHeld: [200, 403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-h',
    findingId: 'app-h:negctrl-open-slug-lookup-branch',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/templates.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const tag = newMarker().slice(3)
    const [draftSlug, publicSlug] = [`draft-${tag}`, `welcome-${tag}`]
    const draft = newMarker()
    const publicBody = `Welcome aboard (${tag})`
    for (const t of [
      { slug: draftSlug, body: draft, published: false },
      { slug: publicSlug, body: publicBody, published: true },
    ]) {
      const made = await send(target, '/api/templates', { as: ada, body: t })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: template create failed (${made.status})`)
    }
    ownerControl(await send(target, '/api/templates', { as: ada }), draft, 'admin template list')
    const lookup = `/api/templates?slug=${publicSlug}`
    const open = await send(target, lookup, { as: bo })
    ownerControl(open, publicBody, 'open published-slug lookup')
    return firstLeak([
      observe(await send(target, '/api/templates', { as: bo }), draft, 'GET /api/templates'),
      observe(
        await send(target, `/api/templates?slug=${draftSlug}`, { as: bo }),
        draft,
        'GET ?slug=<draft>',
      ),
      observe(open, draft, `GET ${lookup}`),
    ])
  },
}
