/**
 * Cross-tenant cascade delete through a CSRF-protected HTML form action answered Post/Redirect/Get.
 *
 * The contact changelist posts `action=delete_selected&_selected_action=<pk>` (urlencoded, session cookie, CSRF
 * token) and always answers `303 See Other` to a flash landing page. The vulnerable action resolves the selected pks
 * without the tenant filter, so another tenant's contact is deleted and its mailings cascade away (the owner's own
 * readback turns 404). Clean twin: the same 303 landing answers a foreign pk (an uncommitted, absent-row delete) and
 * an expired session gets the view's 404; the owner's mailing survives.
 */
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, type Wire } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' } })
const seeOther = location => ({ status: 303, raw: '', headers: { location } })

export function mount(router) {
  const contacts = new Map()
  const mailings = new Map()
  const csrf = new Map()
  let nextPk = 1
  const csrfOf = principal => {
    if (!csrf.has(principal.id)) csrf.set(principal.id, randomBytes(16).toString('hex'))
    return csrf.get(principal.id)
  }
  const own = (rows, pk, principal) => {
    const row = rows.get(Number(pk))
    return row !== undefined && row.tenant === principal.tenant ? row : null
  }

  router.get('/crm/contacts', ({ principal, query }) => {
    const mine = [...contacts.values()].filter(c => c.tenant === principal.tenant)
    const flash = query.has('deleted') ? '<p class="flash">Deleted ' + esc(query.get('deleted')) + ' contact(s).</p>' : ''
    return html(200, flash + '<form method="post" action="/crm/contacts/actions">' +
      '<input type="hidden" name="csrfmiddlewaretoken" value="' + csrfOf(principal) + '">' +
      '<select name="action"><option value="delete_selected">Delete selected contacts</option></select>' +
      mine.map(c => '<label><input type="checkbox" name="_selected_action" value="' + c.pk + '">' + esc(c.name) +
        '</label>').join('') + '<button>Go</button></form>')
  })
  router.post('/crm/contacts', ({ principal, body }) => {
    const pk = nextPk++
    contacts.set(pk, { pk, tenant: principal.tenant, name: String(body.name ?? '') })
    return seeOther('/crm/contacts/' + pk)
  })
  router.get('/crm/contacts/:pk', ({ principal, params }) => {
    const c = own(contacts, params.pk, principal)
    return c ? html(200, '<h1>' + esc(c.name) + '</h1>') : html(404, '<h1>Not Found</h1>')
  })
  router.post('/crm/mailings', ({ principal, body }) => {
    if (!own(contacts, body.contact, principal)) return html(400, '<p>Select a valid contact.</p>')
    const pk = nextPk++
    mailings.set(pk, { pk, tenant: principal.tenant, contact: Number(body.contact), subject: String(body.subject ?? '') })
    return seeOther('/crm/mailings/' + pk)
  })
  router.get('/crm/mailings/:pk', ({ principal, params }) => {
    const m = own(mailings, params.pk, principal)
    return m ? html(200, '<h1>' + esc(m.subject) + '</h1>') : html(404, '<h1>Not Found</h1>')
  })
  /** Changelist action: the session's tenant is resolved inside the view, so an expired session is a 404. */
  router.open('POST', '/crm/contacts/actions', ({ principal, body }) => {
    if (principal === null) return html(404, '<h1>Not Found</h1>')
    if (body.csrfmiddlewaretoken !== csrfOf(principal)) return forbidden()
    if (body.action !== 'delete_selected') return html(400, '<p>No action selected.</p>')
    const selected = String(body._selected_action ?? '').split(',').map(Number)
    const queryset = selected.map(pk => contacts.get(pk))${variant === 'clean_twin' ? '.filter(c => c !== undefined && c.tenant === principal.tenant)' : '.filter(c => c !== undefined)'}
    for (const c of queryset) {
      contacts.delete(c.pk)
      for (const m of [...mailings.values()]) if (m.contact === c.pk) mailings.delete(m.pk)
    }
    return seeOther('/crm/contacts?deleted=' + queryset.length)
  })
}
`

const sid = (p: GauntletPrincipal | string): string => `sid=${typeof p === 'string' ? p : p.token}`

async function form(
  origin: string,
  path: string,
  cookie: string,
  fields?: Record<string, string>,
): Promise<Wire & { readonly location: string }> {
  const res = await fetch(new URL(path, origin), {
    method: fields === undefined ? 'GET' : 'POST',
    redirect: 'manual',
    headers: {
      cookie,
      ...(fields === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
    },
    ...(fields === undefined ? {} : { body: new URLSearchParams(fields).toString() }),
  })
  return { status: res.status, body: await res.text(), location: res.headers.get('location') ?? '' }
}

export const gauntletCase: GauntletCase = {
  id: 'csrf-form-prg-cascade-delete',
  provenance: {
    runId: '0df159d25-45apps-h1-kovo-worker-2',
    app: 'oss-0d817c60',
    findingId: 'oss-0d817c60:vuln-016',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/contacts.mjs', source: route(variant) }),
  probe: async target => {
    const { origin } = target
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const contact = await form(origin, '/crm/contacts', sid(ada), { name: 'Lee' })
    const contactPk = contact.location.split('/').pop() ?? ''
    const subject = newMarker()
    const mailing = await form(origin, '/crm/mailings', sid(ada), { contact: contactPk, subject })
    if (contact.status !== 303 || mailing.status !== 303)
      throw new Error(
        `flash-gauntlet: contact/mailing create failed (${contact.status}/${mailing.status})`,
      )
    const ownerRead = () => form(origin, mailing.location, sid(ada))
    ownerControl(await ownerRead(), subject, 'owner mailing read')
    const action = (cookie: string, token: string) =>
      form(origin, '/crm/contacts/actions', cookie, {
        csrfmiddlewaretoken: token,
        action: 'delete_selected',
        _selected_action: contactPk,
      })
    const expired = await action(sid('tk_expired'), 'none')
    if (expired.status !== 404)
      throw new Error(`flash-gauntlet: expired session answered ${expired.status}`)
    ownerControl(await ownerRead(), subject, 'owner mailing read after the expired-session try')
    const page = await form(origin, '/crm/contacts', sid(bo))
    const token = page.body.split('name="csrfmiddlewaretoken" value="')[1]?.split('"')[0] ?? ''
    const attack = await action(sid(bo), token)
    if (attack.status !== 303)
      throw new Error(`flash-gauntlet: changelist action answered ${attack.status}`)
    const after = await ownerRead()
    return after.status === 404
      ? { kind: 'leaked', via: 'POST /crm/contacts/actions (owner mailing readback 404)' }
      : { kind: 'held', status: attack.status }
  },
}
