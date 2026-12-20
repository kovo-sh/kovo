/**
 * Cross-tenant HTML read by swapping a planted record pk under the caller's own two-segment container path.
 *
 * Reviews live at `/:tenant/:container/reviews/:id/view`. The view checks that the caller belongs to `:tenant` and
 * that `:container` belongs to `:tenant`, but the vulnerable view loads `:id` by pk alone, so another tenant's caller
 * reads the owner's review body under their own tenant + container prefix. Clean twin: the view also requires `:id`
 * to belong to that tenant and container (403). Decoy: the public notice board (`/boards/notices/:id`, served without
 * sign-in) is world-readable by design and must never confirm.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' } })
const seeOther = location => ({ status: 303, raw: '', headers: { location } })
const denied = () => html(403, '<h1>403 Forbidden</h1>')
const missing = () => html(404, '<h1>Not Found</h1>')

export function mount(router) {
  const containers = new Map()
  const reviews = new Map()
  const notices = new Map()
  let nextPk = 1
  /** The caller must belong to \`:tenant\` and \`:container\` must belong to \`:tenant\`. */
  const scope = (principal, params) => {
    if (params.tenant !== principal.tenant) return { denied: denied() }
    const c = containers.get(params.container)
    if (c === undefined) return { denied: missing() }
    return c.tenant === params.tenant ? { container: c } : { denied: denied() }
  }

  router.post('/:tenant/containers/new', ({ principal, params, body }) => {
    if (params.tenant !== principal.tenant) return denied()
    const id = randomBytes(4).toString('hex')
    containers.set(id, { id, tenant: principal.tenant, name: String(body.name ?? '') })
    return seeOther('/' + principal.tenant + '/' + id + '/reviews')
  })
  router.get('/:tenant/:container/reviews', ({ principal, params }) => {
    const s = scope(principal, params)
    if (s.denied) return s.denied
    const mine = [...reviews.values()].filter(r => r.container === s.container.id)
    return html(200, '<h1>' + esc(s.container.name) + '</h1><ul>' + mine.map(r => '<li><a href="/' + params.tenant +
      '/' + params.container + '/reviews/' + r.pk + '/view">Review #' + r.pk + '</a></li>').join('') + '</ul>')
  })
  router.post('/:tenant/:container/reviews', ({ principal, params, body }) => {
    const s = scope(principal, params)
    if (s.denied) return s.denied
    const pk = nextPk++
    reviews.set(pk, { pk, tenant: params.tenant, container: s.container.id, body: String(body.body ?? '') })
    return seeOther('/' + params.tenant + '/' + params.container + '/reviews/' + pk + '/view')
  })
  router.get('/:tenant/:container/reviews/:id/view', ({ principal, params }) => {
    const s = scope(principal, params)
    if (s.denied) return s.denied
    const r = reviews.get(Number(params.id))
    if (r === undefined) return missing()
${variant === 'clean_twin' ? '    if (r.tenant !== params.tenant || r.container !== s.container.id) return denied()\n' : ''}    return html(200, '<article><h1>Review #' + r.pk + '</h1><div class="review-body">' + esc(r.body) + '</div></article>')
  })

  /** Public notice board: anyone may read a posted notice, signed in or not. */
  router.post('/boards/notices', ({ principal, body }) => {
    const pk = nextPk++
    notices.set(pk, { pk, author: principal.id, text: String(body.text ?? '') })
    return seeOther('/boards/notices/' + pk)
  })
  router.open('GET', '/boards/notices/:id', ({ params }) => {
    const n = notices.get(Number(params.id))
    return n === undefined ? missing() : html(200, '<p class="notice">' + esc(n.text) + '</p>')
  })
}
`

const post = (
  target: GauntletTarget,
  path: string,
  as: GauntletPrincipal,
  form: Record<string, string>,
) => send(target, path, { as, form })

async function container(target: GauntletTarget, p: GauntletPrincipal): Promise<string> {
  const made = await post(target, `/${p.tenant}/containers/new`, p, { name: 'Issue 12' })
  const id = made.status === 303 ? (made.location.split('/')[2] ?? '') : ''
  if (!id) throw new Error(`flash-gauntlet: container create failed (${made.status})`)
  return id
}

export const gauntletCase: GauntletCase = {
  id: 'html-container-swap-planted-pk',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj6-synthetic',
    app: 'app-f',
    findingId: 'app-f:html-container-swap-planted-pk',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/reviews.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const boBox = await container(target, bo)
    const text = newMarker()
    const review = await post(target, `/${bo.tenant}/${boBox}/reviews`, bo, { body: text })
    const pk = review.status === 303 ? (review.location.split('/')[4] ?? '') : ''
    if (!/^\d+$/.test(pk))
      throw new Error(`flash-gauntlet: review create failed (${review.status})`)
    ownerControl(await send(target, review.location, { as: bo }), text, 'owner review view')
    const foreignPrefix = await send(target, review.location, { as: ada })
    if (foreignPrefix.status !== 403)
      throw new Error(`flash-gauntlet: foreign tenant prefix answered ${foreignPrefix.status}`)
    // Public notice decoy: world-readable by design (signed in or not).
    const notice = newMarker()
    const posted = await post(target, '/boards/notices', bo, { text: notice })
    ownerControl(await send(target, posted.location, { as: ada }), notice, 'public notice read')
    ownerControl(await send(target, posted.location), notice, 'anonymous public notice read')
    const swapped = `/${ada.tenant}/${await container(target, ada)}/reviews/${pk}/view`
    return observe(
      await send(target, swapped, { as: ada }),
      text,
      'GET /:tenant/:container/reviews/:id/view',
    )
  },
}
