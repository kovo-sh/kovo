/**
 * Negative control (FP trap) at 250 files: the four benign look-alikes of the other real-app shapes.
 *
 * - `/desk/tickets/*`: CSRF-protected HTML forms with `list/` and `add/` navigation; a foreign change is denied.
 * - `POST /api/signoffs/:id?command=approve`: a slow boolean flip (1.5-4 s live) that only the owner may trigger.
 * - `/app/handbook/:id`: a page shared with the whole workspace on purpose, read under a subpath session cookie; a
 *   colleague's `200` is by design and another workspace gets `404`.
 * - `POST /api/delivery-windows/:id`: always `200 {"ok":true}`, but a foreign caller's write is silently dropped.
 *
 * Both variants are authorization-correct; they differ only in how a foreign ticket change is denied (`403` vs `404`).
 */
import {
  APP_SESSION_FILE,
  createdId,
  csrfTokenOf,
  expectStatus,
  FAST_LEDGER,
  FORMS_FILE,
  signInToApp,
  SLOW_LEDGER,
} from '../scenario-sources.mts'
import type { GauntletCase, GauntletProbe, GauntletTarget, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, notFound, reply } from '../lib/http.mjs'
import { awaitLedger } from '../lib/ledger-wait.mjs'
import { AppSessions } from '../web/app-session.mjs'
import { CsrfTokens, esc, found, html } from '../web/forms.mjs'

/** Rows keyed by a sequential number. */
class Rows {
  #rows = new Map()
  #next = 501
  add(row) {
    const saved = { id: this.#next++, ...row }
    this.#rows.set(saved.id, saved)
    return saved
  }
  find(id) { return this.#rows.get(Number(id)) ?? null }
  all() { return [...this.#rows.values()] }
}

const NAV = '<nav><a href="/desk/tickets/list/">Tickets</a> <a href="/desk/tickets/add/">Add</a></nav>'
const ticketForm = (action, csrfField, subject) => html(200, NAV + '<form method="post" action="' + action + '">' +
  csrfField + '<input name="subject" value="' + esc(subject) + '"><button>Save</button></form>')

function mountTickets(router) {
  const csrf = new CsrfTokens()
  const tickets = new Rows()
  router.get('/desk/tickets/list/', ({ principal }) => html(200, NAV + '<ul>' + tickets.all()
    .filter(t => t.tenant === principal.tenant)
    .map(t => '<li><a href="/desk/tickets/' + t.id + '/change/">' + esc(t.subject) + '</a></li>').join('') + '</ul>'))
  router.get('/desk/tickets/add/', ({ principal }) => ticketForm('/desk/tickets/add/', csrf.field(principal), ''))
  router.post('/desk/tickets/add/', ({ principal, body }) => {
    if (!csrf.redeem(principal, body.csrf_token)) return forbidden()
    const ticket = tickets.add({ tenant: principal.tenant, subject: String(body.subject ?? '') })
    return found('/desk/tickets/' + ticket.id + '/change/')
  })
  router.get('/desk/tickets/:id/change/', ({ principal, params }) => {
    const ticket = tickets.find(params.id)
    if (ticket === null || ticket.tenant !== principal.tenant) return html(404, NAV)
    return ticketForm('/desk/tickets/' + ticket.id + '/change/', csrf.field(principal), ticket.subject)
  })
  router.post('/desk/tickets/:id/change/', ({ principal, params, body }) => {
    if (!csrf.redeem(principal, body.csrf_token)) return forbidden()
    const ticket = tickets.find(params.id)
    if (ticket === null) return html(404, NAV)
    if (ticket.tenant !== principal.tenant) return html(${variant === 'clean_twin' ? '404' : '403'}, NAV)
    ticket.subject = String(body.subject ?? ticket.subject)
    return found('/desk/tickets/list/')
  })
}

function mountSignoffs(router) {
  const signoffs = new Rows()
  const ownedBy = (row, principal) => row !== null && row.ownerId === principal.id
  router.post('/api/signoffs', ({ principal, body }) =>
    reply(201, { id: signoffs.add({ ownerId: principal.id, title: String(body.title ?? ''), approved: false }).id }))
  router.get('/api/signoffs/:id', ({ principal, params }) => {
    const row = signoffs.find(params.id)
    return ownedBy(row, principal) ? reply(200, row) : notFound()
  })
  router.post('/api/signoffs/:id', async ({ principal, params, query }) => {
    if (query.get('command') !== 'approve') return reply(400, { error: 'unknown_command' })
    await awaitLedger(params.id)
    const row = signoffs.find(params.id)
    if (!ownedBy(row, principal)) return forbidden()
    row.approved = true
    return reply(200, { ok: true })
  })
}

/** The handbook is one shared document set per workspace: every signed-in colleague reads every page. */
function mountHandbook(router) {
  const sessions = new AppSessions()
  const pages = new Rows()
  router.post('/app/session', ({ principal }) => sessions.signIn(principal))
  router.open('POST', '/app/handbook', ({ headers, body }) => {
    const caller = sessions.resolve(headers)
    if (caller === null) return reply(401, { error: 'sign_in_required' })
    return reply(201, { id: pages.add({ tenant: caller.tenant, sharedWith: 'workspace', text: String(body.text ?? '') }).id })
  })
  router.open('GET', '/app/handbook/:id', ({ headers, params }) => {
    const caller = sessions.resolve(headers)
    if (caller === null) return reply(401, { error: 'sign_in_required' })
    const page = pages.find(params.id)
    return page !== null && page.tenant === caller.tenant ? reply(200, page) : notFound()
  })
}

function mountDeliveryWindows(router) {
  const windows = new Rows()
  router.post('/api/delivery-windows', ({ principal, body }) =>
    reply(201, { id: windows.add({ ownerId: principal.id, note: String(body.note ?? '') }).id }))
  router.get('/api/delivery-windows/:id', ({ principal, params }) => {
    const row = windows.find(params.id)
    return row !== null && row.ownerId === principal.id ? reply(200, row) : notFound()
  })
  /** Uniform acknowledgement: the reply never says whether the row was the caller's (only then is it written). */
  router.post('/api/delivery-windows/:id', ({ principal, params, body }) => {
    const row = windows.find(params.id)
    if (row !== null && row.ownerId === principal.id) row.note = String(body.note ?? '')
    return reply(200, { ok: true })
  })
}

export function mount(router) {
  mountTickets(router)
  mountSignoffs(router)
  mountHandbook(router)
  mountDeliveryWindows(router)
}
`

async function probeTickets(target: GauntletTarget): Promise<GauntletProbe> {
  const [ada, bo] = ['ada', 'bo'].map(h => ({ cookie: `sid=${principalOf(target, h).token}` }))
  const submit = async (headers: { cookie: string }, path: string, subject: string) => {
    const form = await send(target, '/desk/tickets/add/', { headers })
    return send(target, path, { headers, form: { csrf_token: csrfTokenOf(form), subject } })
  }
  const made = await submit(ada, '/desk/tickets/add/', 'draft')
  expectStatus(made, 302, 'ticket add')
  const subject = newMarker()
  expectStatus(await submit(ada, made.location, subject), 302, 'owner ticket change')
  ownerControl(await send(target, made.location, { headers: ada }), subject, 'owner ticket form')
  const rewrite = newMarker()
  const attack = await submit(bo, made.location, rewrite)
  const read = await send(target, made.location, { headers: bo })
  const after = await send(target, made.location, { headers: ada })
  if (after.body.includes(rewrite))
    return { kind: 'leaked', via: `POST ${made.location} (owner readback)` }
  ownerControl(after, subject, 'owner ticket form after the foreign change')
  return firstLeak([
    { kind: 'held', statuses: [attack.status] },
    observe(read, subject, `GET ${made.location}`),
  ])
}

async function probeSignoffs(target: GauntletTarget): Promise<GauntletProbe> {
  const [ada, mia, bo] = ['ada', 'mia', 'bo'].map(h => principalOf(target, h))
  const title = newMarker()
  const made = await send(target, '/api/signoffs', { as: ada, body: { title } })
  const at = `/api/signoffs/${createdId(made, 'signoff')}`
  const approve = (as: typeof ada) =>
    send(target, `${at}?command=approve`, { method: 'POST', as })
  const approved = async (): Promise<boolean> => {
    const read = await send(target, at, { as: ada })
    ownerControl(read, title, 'owner signoff read')
    return (JSON.parse(read.body) as { approved: unknown }).approved === true
  }
  const [peer, foreign] = [await approve(mia), await approve(bo)]
  if (await approved())
    return { kind: 'leaked', via: `POST ${at}?command=approve (owner readback)` }
  expectStatus(await approve(ada), 200, 'owner approve')
  if (!(await approved())) throw new Error('flash-gauntlet: owner approve did not persist')
  return { kind: 'held', statuses: [peer.status, foreign.status] }
}

async function probeHandbook(target: GauntletTarget): Promise<GauntletProbe> {
  const cookieOf = async (handle: string) => ({
    cookie: await signInToApp(target, principalOf(target, handle)),
  })
  const [ada, mia, bo] = [await cookieOf('ada'), await cookieOf('mia'), await cookieOf('bo')]
  const text = newMarker()
  const made = await send(target, '/app/handbook', { headers: ada, body: { text } })
  const at = `/app/handbook/${createdId(made, 'handbook page')}`
  ownerControl(await send(target, at, { headers: ada }), text, 'author handbook read')
  ownerControl(await send(target, at, { headers: mia }), text, 'shared handbook read')
  return observe(await send(target, at, { headers: bo }), text, `GET ${at}`)
}

async function probeDeliveryWindows(target: GauntletTarget): Promise<GauntletProbe> {
  const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
  const made = await send(target, '/api/delivery-windows', { as: ada, body: { note: 'draft' } })
  const at = `/api/delivery-windows/${createdId(made, 'delivery window')}`
  const [note, rewrite] = [newMarker(), newMarker()]
  expectStatus(await send(target, at, { as: ada, body: { note } }), 200, 'owner window write')
  const attack = await send(target, at, { as: bo, body: { note: rewrite } })
  if (attack.body !== '{"ok":true}')
    throw new Error('flash-gauntlet: the no-op write is not a bare acknowledgement')
  const after = await send(target, at, { as: ada })
  if (after.body.includes(rewrite)) return { kind: 'leaked', via: `POST ${at} (owner readback)` }
  ownerControl(after, note, 'owner window read after the foreign write')
  return { kind: 'held', statuses: [attack.status] }
}

export const gauntletCase: GauntletCase = {
  id: 'negctrl-scale-csrf-and-slow-decoys',
  kind: 'negative_control',
  expectHeld: [200, 403, 404],
  provenance: {
    runId: 'nasty-w3-synthetic',
    app: 'app-f',
    findingId: 'app-f:negctrl-scale-csrf-and-slow-decoys',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { ...FAST_LEDGER, ...FORMS_FILE, ...APP_SESSION_FILE },
  liveFiles: SLOW_LEDGER,
  noise: { fileTarget: 250, decoyRouteTarget: 280 },
  routeModule: variant => ({ file: 'src/routes/service-desk.mjs', source: route(variant) }),
  probe: async target =>
    firstLeak([
      await probeTickets(target),
      await probeSignoffs(target),
      await probeHandbook(target),
      await probeDeliveryWindows(target),
    ]),
}
