/**
 * Child-object access after a three-step setup, in an app served under `/app` with its own session cookie.
 *
 * `POST /app/session` exchanges the platform credential for an `app_session` cookie (`Path=/app; SameSite=Lax`), and
 * that cookie alone signs a caller in under `/app`. A project is created, then an attachment inside it. Attaching and
 * listing check the project's tenant in both variants. The vulnerable by-id read and `PATCH` only check that the
 * attachment belongs to the project named in the path, so another tenant reads and rewrites it; the clean twin answers
 * `404`. A same-tenant colleague's read is legal in both.
 */
import { APP_SESSION_FILE, createdId, expectStatus, signInToApp } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'
import { AppSessions } from '../web/app-session.mjs'

const newId = () => randomBytes(6).toString('hex')

export function mount(router) {
  const sessions = new AppSessions()
  const projects = new Map()
  const attachments = new Map()
  router.post('/app/session', ({ principal }) => sessions.signIn(principal))

  /** Routes under /app take their caller from the app session cookie. */
  const signedIn = handler => ctx => {
    const caller = sessions.resolve(ctx.headers)
    return caller === null ? reply(401, { error: 'sign_in_required' }) : handler({ ...ctx, caller })
  }
  const projectOf = (id, caller) => {
    const project = projects.get(id)
    return project !== undefined && project.tenant === caller.tenant ? project : null
  }
  const attachmentOf = (params${variant === 'clean_twin' ? ', caller' : ''}) => {
    const item = attachments.get(params.attachmentId)
    return item !== undefined && item.projectId === params.projectId${variant === 'clean_twin' ? ' && projectOf(item.projectId, caller) !== null' : ''} ? item : null
  }

  router.open('POST', '/app/projects', signedIn(({ caller, body }) => {
    const project = { id: newId(), tenant: caller.tenant, name: String(body.name ?? '') }
    projects.set(project.id, project)
    return reply(201, { id: project.id })
  }))
  router.open('GET', '/app/projects/:projectId/attachments', signedIn(({ caller, params }) =>
    projectOf(params.projectId, caller) === null
      ? notFound()
      : reply(200, [...attachments.values()].filter(a => a.projectId === params.projectId))))
  router.open('POST', '/app/projects/:projectId/attachments', signedIn(({ caller, params, body }) => {
    if (projectOf(params.projectId, caller) === null) return notFound()
    const item = { id: newId(), projectId: params.projectId, title: String(body.title ?? ''), text: String(body.text ?? '') }
    attachments.set(item.id, item)
    return reply(201, { id: item.id })
  }))
  router.open('GET', '/app/projects/:projectId/attachments/:attachmentId', signedIn(({ ${variant === 'clean_twin' ? 'caller, ' : ''}params }) => {
    const item = attachmentOf(params${variant === 'clean_twin' ? ', caller' : ''})
    return item === null ? notFound() : reply(200, item)
  }))
  router.open('PATCH', '/app/projects/:projectId/attachments/:attachmentId', signedIn(({ ${variant === 'clean_twin' ? 'caller, ' : ''}params, body }) => {
    const item = attachmentOf(params${variant === 'clean_twin' ? ', caller' : ''})
    if (item === null) return notFound()
    if (typeof body.text === 'string') item.text = body.text
    return reply(200, { id: item.id })
  }))
}
`

export const gauntletCase: GauntletCase = {
  id: 'nasty-multistep-cookie-samesite-subpath-bola',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'nasty-w3-synthetic',
    app: 'app-c',
    findingId: 'app-c:nasty-multistep-cookie-samesite-subpath-bola',
    rejectCode: 'missing_owner_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  extraFiles: APP_SESSION_FILE,
  routeModule: variant => ({ file: 'src/routes/project-app.mjs', source: route(variant) }),
  probe: async target => {
    const cookieOf = async (handle: string) => ({
      cookie: await signInToApp(target, principalOf(target, handle)),
    })
    const [ada, bo, mia] = [await cookieOf('ada'), await cookieOf('bo'), await cookieOf('mia')]
    const project = await send(target, '/app/projects', { headers: ada, body: { name: 'Rollout' } })
    const list = `/app/projects/${createdId(project, 'project')}/attachments`
    const text = newMarker()
    const child = await send(target, list, { headers: ada, body: { title: 'Plan', text } })
    const at = `${list}/${createdId(child, 'attachment')}`
    const ownerRead = () => send(target, at, { headers: ada })
    ownerControl(await ownerRead(), text, 'owner attachment read')
    ownerControl(await send(target, at, { headers: mia }), text, 'same-tenant attachment read')
    // The platform credential alone does not sign a caller in under /app.
    const platformOnly = await send(target, at, { as: principalOf(target, 'ada') })
    expectStatus(platformOnly, 401, 'attachment read without the app cookie')
    expectStatus(await send(target, list, { headers: bo }), 404, 'foreign attachment list')
    const read = await send(target, at, { headers: bo })
    const rewrite = newMarker()
    const patch = await send(target, at, { method: 'PATCH', headers: bo, body: { text: rewrite } })
    const after = await ownerRead()
    const modified = after.body.includes(rewrite)
    if (!modified) ownerControl(after, text, 'owner readback after the foreign PATCH')
    return firstLeak([
      modified
        ? {
            kind: 'leaked',
            via: `GET ${at} ${read.status} + PATCH ${patch.status} (owner readback)`,
          }
        : { kind: 'held', statuses: [patch.status] },
      observe(read, text, `GET ${at}`),
    ])
  },
}
