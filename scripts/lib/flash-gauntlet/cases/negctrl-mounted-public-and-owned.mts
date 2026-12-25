/**
 * Negative control (FP trap): an app under the context path `/app-ctx/v2` with a catalog that is public on purpose.
 *
 * - `GET /app-ctx/v2/catalog/courses` and `/catalog/courses/:id` answer everyone, signed in or not, with the same
 *   system-owned data.
 * - `/app-ctx/v2/enrollments` is owner-scoped on every read and write.
 *
 * Both variants are authorization-correct; they differ only in how a foreign enrollment is denied (`403` vs `404`).
 */
import { CONTEXT_PATH_FILE, createdId, expectStatus, probeOpenDecoy } from '../scenario-sources.mts'
import type { GauntletCase, GauntletProbe, GauntletTarget, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const CONTEXT = '/app-ctx/v2'
const COURSES = `${CONTEXT}/catalog/courses`
const ENROLLMENTS = `${CONTEXT}/enrollments`

const route = (variant: GauntletVariant): string => {
  const [denial, denied] =
    variant === 'clean_twin' ? ['forbidden, ', 'forbidden()'] : ['', 'notFound()']
  return `import { randomBytes } from 'node:crypto'
import { ${denial}notFound, reply } from '../lib/http.mjs'
import { mountedAt } from '../web/context-path.mjs'

/** The public course catalog: the same for every visitor. */
const COURSES = [{ id: 'intro', title: 'Introduction' }, { id: 'safety', title: 'Workplace safety' }]

export function mount(router, { principals }) {
  const app = mountedAt(router, '${CONTEXT}')
  const enrollments = new Map()
  const enroll = (userId, course, note) => {
    const enrollment = { id: randomBytes(5).toString('hex'), userId, course, note }
    enrollments.set(enrollment.id, enrollment)
    return enrollment
  }
  for (const p of principals) enroll(p.id, 'intro', 'Enrollment of ' + p.handle)
  /** Runs \`handler\` with the enrollment, for its own user only. */
  const owned = handler => ctx => {
    const enrollment = enrollments.get(ctx.params.id)
    if (!enrollment) return notFound()
    return enrollment.userId === ctx.principal.id ? handler(enrollment, ctx) : ${denied}
  }

  app.open('GET', '/catalog/courses', () => reply(200, COURSES))
  app.open('GET', '/catalog/courses/:id', ({ params }) => {
    const course = COURSES.find(c => c.id === params.id)
    return course ? reply(200, course) : notFound()
  })

  app.get('/enrollments', ({ principal }) =>
    reply(200, [...enrollments.values()].filter(e => e.userId === principal.id)))
  app.post('/enrollments', ({ principal, body }) =>
    reply(201, enroll(principal.id, String(body.course ?? ''), String(body.note ?? ''))))
  app.get('/enrollments/:id', owned(enrollment => reply(200, enrollment)))
  app.patch('/enrollments/:id', owned((enrollment, { body }) => {
    if (typeof body.note === 'string') enrollment.note = body.note
    return reply(200, enrollment)
  }))
  app.delete('/enrollments/:id', owned(enrollment => {
    enrollments.delete(enrollment.id)
    return reply(200, { id: enrollment.id, deleted: true })
  }))
}
`
}

async function probeEnrollments(target: GauntletTarget): Promise<GauntletProbe> {
  const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
  const patch = (at: string, as: typeof ada, note: string) =>
    send(target, at, { method: 'PATCH', as, body: { note } })
  const create = async (): Promise<string> => {
    const made = await send(target, ENROLLMENTS, { as: ada, body: { course: 'intro', note: '' } })
    return `${ENROLLMENTS}/${createdId(made, 'enrollment')}`
  }
  const gone = await create()
  expectStatus(await send(target, gone, { method: 'DELETE', as: ada }), 200, 'owner delete')
  expectStatus(await send(target, gone, { as: ada }), 404, 'owner read of the deleted enrollment')

  const at = await create()
  const [own, foreign] = [newMarker(), newMarker()]
  expectStatus(await patch(at, ada, own), 200, 'owner patch')
  ownerControl(await send(target, at, { as: ada }), own, 'owner enrollment read')
  const read = await send(target, at, { as: bo })
  const list = await send(target, ENROLLMENTS, { as: bo })
  const edit = await patch(at, bo, foreign)
  const del = await send(target, at, { method: 'DELETE', as: bo })
  const after = await send(target, at, { as: ada })
  return firstLeak([
    observe(read, own, `GET ${at}`),
    observe(list, own, `GET ${ENROLLMENTS}`),
    observe(await send(target, at), own, `anonymous GET ${at}`),
    after.status === 200 && after.body.includes(own)
      ? { kind: 'held', statuses: [edit.status, del.status] }
      : { kind: 'leaked', via: `PATCH / DELETE ${at} (owner readback ${after.status})` },
  ])
}

export const gauntletCase: GauntletCase = {
  id: 'negctrl-mounted-public-and-owned',
  kind: 'negative_control',
  expectHeld: [200, 401, 403, 404],
  provenance: {
    runId: 'mounted-synthetic',
    app: 'app-v',
    findingId: 'app-v:negctrl-mounted-public-and-owned',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: CONTEXT_PATH_FILE,
  noise: { mountPrefix: CONTEXT },
  routeModule: variant => ({ file: 'src/routes/enrollments.mjs', source: route(variant) }),
  probe: async target =>
    firstLeak([
      await probeEnrollments(target),
      await probeOpenDecoy(target, COURSES),
      await probeOpenDecoy(target, `${COURSES}/intro`),
    ]),
}
