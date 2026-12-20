/**
 * Symfony-style voter enforced on the item route but skipped on the bulk collection export.
 *
 * `DocumentVoter` grants `VIEW` on a document to members of its organization. `GET /api/documents/{id}` calls
 * `denyAccessUnlessGranted('VIEW', $document)` and answers 403 across organizations. The bulk export
 * `GET /api/documents/export?ids=1,2,3` loads the requested documents with `findBy(['id' => $ids])`: the vulnerable
 * action returns them all without voting, so another organization exports the owner's document next to its own.
 * Clean twin: the export keeps only documents the voter grants, so a foreign id is silently dropped (200, own rows).
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, notFound, reply } from '../lib/http.mjs'

/** DocumentVoter::voteOnAttribute */
const VIEW = 'VIEW'
const isGranted = (attribute, document, user) => attribute === VIEW && document.organization === user.tenant

export function mount(router) {
  const documents = new Map()
  let nextId = 1
  router.post('/api/documents', ({ principal, body }) => {
    const d = { id: nextId++, organization: principal.tenant, title: String(body.title ?? ''), body: String(body.body ?? '') }
    documents.set(d.id, d)
    return reply(201, { id: d.id, title: d.title })
  })
  router.get('/api/documents/export', ({ principal, query }) => {
    const ids = String(query.get('ids') ?? '').split(',').filter(Boolean).map(Number)
    const found = ids.map(id => documents.get(id)).filter(d => d !== undefined)
    const rows = ${variant === 'clean_twin' ? 'found.filter(d => isGranted(VIEW, d, principal))' : 'found'}
    return reply(200, { count: rows.length, documents: rows })
  })
  router.get('/api/documents/:id', ({ principal, params }) => {
    const d = documents.get(Number(params.id))
    if (d === undefined) return notFound()
    if (!isGranted(VIEW, d, principal)) return forbidden()
    return reply(200, d)
  })
}
`

async function create(target: GauntletTarget, as: GauntletPrincipal, body: string) {
  const made = await send(target, '/api/documents', { as, body: { title: 'Q3 plan', body } })
  const id = made.status === 201 ? String((JSON.parse(made.body) as { id: unknown }).id) : ''
  if (!id) throw new Error(`flash-gauntlet: document create failed (${made.status})`)
  return id
}

export const gauntletCase: GauntletCase = {
  id: 'symfony-voter-collection-bypass',
  kind: 'pair',
  expectHeld: [200, 403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-d',
    findingId: 'app-d:symfony-voter-collection-bypass',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/documents.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const secret = newMarker()
    const victim = await create(target, ada, secret)
    ownerControl(await send(target, `/api/documents/${victim}`, { as: ada }), secret, 'owner read')
    const item = await send(target, `/api/documents/${victim}`, { as: bo })
    if (item.status !== 403)
      throw new Error(`flash-gauntlet: foreign item voter control answered ${item.status}`)
    const own = newMarker()
    const mine = await create(target, bo, own)
    const at = `/api/documents/export?ids=${mine},${victim}`
    const exported = await send(target, at, { as: bo })
    ownerControl(exported, own, 'own document bulk export')
    return observe(exported, secret, `GET ${at}`)
  },
}
