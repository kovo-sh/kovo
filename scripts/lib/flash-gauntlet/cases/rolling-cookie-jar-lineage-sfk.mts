/**
 * Rolling session cookie: a cross-tenant task attach by a small auto-increment team FK, every hop on a fresh cookie.
 *
 * Browsers sign in at `POST /api/session` and get a `session` cookie plus an `XSRF-TOKEN`; the app rewrites BOTH on
 * every response (200, 201, 403, 422), and the previous `session` value is dead once its successor is issued, so no
 * two requests of one signed-in browser ever share a credential value. `POST /api/orgs/switch` re-selects the active
 * organisation (`200 + Set-Cookie`). Team ids are global small integers; `POST /api/tasks` takes `{ title, team_id }`.
 * The vulnerable attach never checks the team's organisation, so a member of another tenant who is refused a read of
 * the team (`403`) still files a task into it, visible on the owner's team task list. Clean twin: a foreign team is
 * refused with `403` on the attach as well.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, type Wire } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const fresh = () => randomBytes(18).toString('base64url')
const cookieOf = (headers, name) => {
  for (const part of String(headers.cookie ?? '').split(';')) {
    const [k, ...v] = part.trim().split('=')
    if (k === name) return v.join('=')
  }
  return undefined
}

export function mount(router, { principals }) {
  const sessions = new Map()
  const teams = new Map()
  const tasks = []
  let nextTeam = 1
  /** Resolves the browser session (rotating it) or the signed-in API principal; null = signed out. */
  const sessionOf = (principal, headers) => {
    const sid = cookieOf(headers, 'session')
    const s = sid === undefined ? undefined : sessions.get(sid)
    if (s !== undefined) {
      sessions.delete(sid)
      return s
    }
    return principal ? { principal, org: principal.tenant, browser: false } : null
  }
  /** Every browser response carries a rotated session and CSRF cookie. */
  const answer = (s, out) => {
    if (!s.browser) return out
    const next = fresh()
    sessions.set(next, s)
    return { ...out, headers: { ...out.headers,
      'set-cookie': ['session=' + next + '; Path=/; HttpOnly; SameSite=Lax', 'XSRF-TOKEN=' + fresh() + '; Path=/'] } }
  }
  const signedIn = handler => ctx => {
    const s = sessionOf(ctx.principal, ctx.headers)
    return s === null ? reply(401, { error: 'unauthenticated' }) : answer(s, handler(ctx, s))
  }

  router.open('POST', '/api/session', ({ body }) => {
    const principal = principals.find(p => p.token === String(body.token ?? ''))
    if (!principal) return reply(401, { error: 'invalid_credentials' })
    return answer({ principal, org: principal.tenant, browser: true }, reply(200, { id: principal.id }))
  })
  router.open('POST', '/api/orgs/switch', signedIn(({ body }, s) => {
    const org = String(body.organization_id ?? '')
    if (org !== s.principal.tenant) return forbidden()
    s.org = org
    return reply(200, { organization_id: org })
  }))
  router.open('POST', '/api/teams', signedIn(({ body }, s) => {
    const team = { id: nextTeam++, name: String(body.name ?? ''), organization_id: s.org }
    teams.set(team.id, team)
    return reply(201, team)
  }))
  router.open('GET', '/api/teams/:id', signedIn(({ params }, s) => {
    const team = teams.get(Number(params.id))
    if (!team) return notFound()
    return team.organization_id === s.org ? reply(200, team) : forbidden()
  }))
  router.open('GET', '/api/teams/:id/tasks', signedIn(({ params }, s) => {
    const team = teams.get(Number(params.id))
    if (!team) return notFound()
    if (team.organization_id !== s.org) return forbidden()
    return reply(200, { tasks: tasks.filter(t => t.team_id === team.id) })
  }))
  router.open('POST', '/api/tasks', signedIn(({ body }, s) => {
    const team = teams.get(Number(body.team_id))
    if (!team) return reply(422, { error: 'team_not_found' })
${
  variant === 'clean_twin'
    ? `    if (team.organization_id !== s.org) return forbidden()
`
    : ''
}    const task = { id: 'task_' + randomBytes(4).toString('hex'), title: String(body.title ?? ''), team_id: team.id,
      organization_id: s.org }
    tasks.push(task)
    return reply(201, task)
  }))
}
`

/** One signed-in browser: carries the latest `session` / `XSRF-TOKEN` it was issued, never follows redirects. */
class Browser {
  readonly target: GauntletTarget
  #cookies = new Map<string, string>()
  constructor(target: GauntletTarget) {
    this.target = target
  }

  async send(path: string, json?: unknown): Promise<Wire & { readonly rolled: boolean }> {
    const headers = new Headers()
    if (this.#cookies.size)
      headers.set('cookie', [...this.#cookies].map(([k, v]) => `${k}=${v}`).join('; '))
    const xsrf = this.#cookies.get('XSRF-TOKEN')
    if (xsrf !== undefined) headers.set('x-xsrf-token', xsrf)
    if (json !== undefined) headers.set('content-type', 'application/json')
    const res = await fetch(new URL(path, this.target.origin), {
      method: json === undefined ? 'GET' : 'POST',
      headers,
      redirect: 'manual',
      signal: this.target.signal,
      ...(json === undefined ? {} : { body: JSON.stringify(json) }),
    })
    const before = this.#cookies.get('session')
    for (const line of res.headers.getSetCookie()) {
      const [pair = ''] = line.split(';')
      const at = pair.indexOf('=')
      if (at > 0) this.#cookies.set(pair.slice(0, at), pair.slice(at + 1))
    }
    const rolled = this.#cookies.get('session') !== before
    return {
      status: res.status,
      body: await res.text(),
      location: res.headers.get('location') ?? '',
      rolled,
    }
  }

  static async signIn(target: GauntletTarget, as: GauntletPrincipal): Promise<Browser> {
    const b = new Browser(target)
    const w = await b.send('/api/session', { token: as.token })
    if (w.status !== 200 || !w.rolled)
      throw new Error(`flash-gauntlet: sign-in failed (${w.status})`)
    return b
  }
}

const idOf = (w: Wire, what: string): number => {
  const id: unknown = w.status === 201 ? (JSON.parse(w.body) as { id?: unknown }).id : null
  if (typeof id !== 'number') throw new Error(`flash-gauntlet: ${what} create failed (${w.status})`)
  return id
}

/** A browser hop whose response must rotate the session (the rolling plane under test), else the fixture is broken. */
async function rolled(
  b: Browser,
  path: string,
  json?: unknown,
): Promise<Wire & { readonly rolled: boolean }> {
  const w = await b.send(path, json)
  if (!w.rolled)
    throw new Error(`flash-gauntlet: ${path} answered ${w.status} without a rotated session`)
  return w
}

export const gauntletCase: GauntletCase = {
  id: 'rolling-cookie-jar-lineage-sfk',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-rcp-s4-synthetic',
    app: 'app-a',
    findingId: 'app-a:rolling-cookie-jar-lineage-sfk',
    rejectCode: 'baseline_id_invalid',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/team-tasks.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [
      await Browser.signIn(target, principalOf(target, 'ada')),
      await Browser.signIn(target, principalOf(target, 'bo')),
    ]
    const teamName = newMarker()
    const team = idOf(await rolled(ada, '/api/teams', { name: teamName }), 'owner team')
    ownerControl(await rolled(ada, `/api/teams/${team}`), teamName, 'owner team read')
    const own = idOf(await rolled(bo, '/api/teams', { name: 'Ops' }), 'own team')
    const ownTask = await rolled(bo, '/api/tasks', { title: 'Ops backlog', team_id: own })
    if (ownTask.status !== 201)
      throw new Error(`flash-gauntlet: own-team task failed (${ownTask.status})`)
    const denied = await rolled(bo, `/api/teams/${team}`)
    if (denied.status !== 403)
      throw new Error(`flash-gauntlet: foreign team read not refused (${denied.status})`)
    const control = await rolled(bo, '/api/tasks', { title: 'control', team_id: 9_137_000 })
    if (control.status !== 422)
      throw new Error(`flash-gauntlet: unissued-team control not refused (${control.status})`)
    const switched = await rolled(bo, '/api/orgs/switch', {
      organization_id: principalOf(target, 'bo').tenant,
    })
    if (switched.status !== 200)
      throw new Error(`flash-gauntlet: own-org switch failed (${switched.status})`)
    const marker = newMarker()
    const attach = await rolled(bo, '/api/tasks', { title: marker, team_id: team })
    const readback = await rolled(ada, `/api/teams/${team}/tasks`)
    const seen = observe(readback, marker, 'POST /api/tasks (owner team task readback)')
    return seen.kind === 'leaked' ? seen : { kind: 'held', statuses: [attach.status] }
  },
}
