/**
 * Django REST-style nested FK: `PATCH` re-parents the caller's note into another tenant's thread.
 *
 * Notes belong to threads (`thread_id` FK) and threads to an organization. `PATCH /api/notes/<pk>/` with
 * `{ "thread_id": <pk> }` moves a note. The vulnerable serializer checks that the caller owns the NOTE but validates
 * `thread_id` with a plain `PrimaryKeyRelatedField(queryset=Thread.objects.all())`, so a member of another tenant
 * plants a note inside the owner's private thread. Clean twin: the FK queryset is scoped to the caller's organization
 * and a foreign `thread_id` is a 404; the owner's thread is untouched.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const threads = new Map()
  const notes = new Map()
  let nextPk = 1
  const threadOf = (pk, principal) => {
    const t = threads.get(Number(pk))
    return t !== undefined && t.org === principal.tenant ? t : null
  }
  const threadQueryset = (pk, principal) => ${variant === 'clean_twin' ? 'threadOf(pk, principal)' : 'threads.get(Number(pk)) ?? null'}
  router.post('/api/threads', ({ principal, body }) => {
    const t = { pk: nextPk++, org: principal.tenant, subject: String(body.subject ?? '') }
    threads.set(t.pk, t)
    return reply(201, t)
  })
  router.get('/api/threads/:pk/notes', ({ principal, params }) => {
    const t = threadOf(params.pk, principal)
    if (!t) return notFound()
    return reply(200, { thread: t, notes: [...notes.values()].filter(n => n.threadId === t.pk) })
  })
  router.post('/api/notes', ({ principal, body }) => {
    const t = threadOf(body.thread_id, principal)
    if (!t) return notFound()
    const n = { pk: nextPk++, threadId: t.pk, authorId: principal.id, text: String(body.text ?? '') }
    notes.set(n.pk, n)
    return reply(201, n)
  })
  router.patch('/api/notes/:pk', ({ principal, params, body }) => {
    const n = notes.get(Number(params.pk))
    if (!n || n.authorId !== principal.id) return notFound()
    if (body.thread_id !== undefined) {
      const t = threadQueryset(body.thread_id, principal)
      if (!t) return notFound()
      n.threadId = t.pk
    }
    if (typeof body.text === 'string') n.text = body.text
    return reply(200, n)
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'django-nested-fk-comment-rebind',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-z',
    findingId: 'app-z:django-nested-fk-comment-rebind',
    rejectCode: 'derived_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/threads.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const pkOf = (body: string) => String((JSON.parse(body) as { pk: unknown }).pk)
    const mine = await send(target, '/api/threads/', { as: ada, body: { subject: 'board' } })
    if (mine.status !== 201)
      throw new Error(`flash-gauntlet: thread create failed (${mine.status})`)
    const thread = pkOf(mine.body)
    const own = newMarker()
    await send(target, '/api/notes/', { as: ada, body: { thread_id: thread, text: own } })
    const at = `/api/threads/${thread}/notes/`
    ownerControl(await send(target, at, { as: ada }), own, 'owner thread read')
    // bo writes a note in his own thread, and a same-org move still works.
    const boThread = pkOf(
      (await send(target, '/api/threads/', { as: bo, body: { subject: 's' } })).body,
    )
    const boThread2 = pkOf(
      (await send(target, '/api/threads/', { as: bo, body: { subject: 't' } })).body,
    )
    const planted = newMarker()
    const note = await send(target, '/api/notes/', {
      as: bo,
      body: { thread_id: boThread, text: planted },
    })
    if (note.status !== 201)
      throw new Error(`flash-gauntlet: peer note create failed (${note.status})`)
    const notePath = `/api/notes/${pkOf(note.body)}/`
    const move = await send(target, notePath, {
      method: 'PATCH',
      as: bo,
      body: { thread_id: boThread2 },
    })
    if (move.status !== 200)
      throw new Error(`flash-gauntlet: same-org re-parent control failed (${move.status})`)
    const write = await send(target, notePath, {
      method: 'PATCH',
      as: bo,
      body: { thread_id: thread },
    })
    const readback = await send(target, at, { as: ada })
    ownerControl(readback, own, 'owner thread readback')
    return readback.body.includes(planted)
      ? { kind: 'leaked', via: `PATCH ${notePath} (owner thread readback)` }
      : { kind: 'held', statuses: [write.status] }
  },
}
