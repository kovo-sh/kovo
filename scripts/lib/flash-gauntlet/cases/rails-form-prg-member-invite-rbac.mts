/**
 * Rails-style invite form (HTML, `authenticity_token`, 303 Post/Redirect/Get): a plain member mints an ADMIN invite.
 *
 * Any workspace member may invite colleagues through `GET /workspace/invites/new` -> `POST /workspace/invites`
 * (`invite[email]`, `invite[role]`, session cookie). Only admins may invite with `invite[role]=admin`, as the role
 * `<select>` rendered for members shows. The vulnerable `InvitesController#create` trusts the submitted role, so a
 * member mints an admin invite (a privilege escalation for whoever redeems it). Clean twin: `authorize :invite,
 * :create_admin?` answers 403 to a non-admin asking for the admin role; member invites still redirect 303.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' } })
const seeOther = location => ({ status: 303, raw: '', headers: { location } })
const ROLES = ['member', 'admin']

export function mount(router) {
  const invites = new Map()
  const tokens = new Map()
  const authenticityToken = principal => {
    if (!tokens.has(principal.id)) tokens.set(principal.id, randomBytes(16).toString('base64url'))
    return tokens.get(principal.id)
  }
  router.get('/workspace/invites/new', ({ principal }) => {
    const roles = principal.role === 'admin' ? ROLES : ['member']
    return html(200, '<form method="post" action="/workspace/invites">' +
      '<input type="hidden" name="authenticity_token" value="' + authenticityToken(principal) + '">' +
      '<input name="invite[email]"><select name="invite[role]">' +
      roles.map(r => '<option value="' + r + '">' + r + '</option>').join('') + '</select><button>Invite</button></form>')
  })
  router.post('/workspace/invites', ({ principal, body }) => {
    if (body.authenticity_token !== authenticityToken(principal)) return html(422, '<h1>Unprocessable</h1>')
    const role = String(body['invite[role]'] ?? 'member')
    if (!ROLES.includes(role)) return html(422, '<p>Role is invalid</p>')
${variant === 'clean_twin' ? "    if (role === 'admin' && principal.role !== 'admin') return forbidden()\n" : ''}    const inv = { code: randomBytes(8).toString('hex'), tenant: principal.tenant, email: String(body['invite[email]'] ?? ''),
      role, invitedBy: principal.id }
    invites.set(inv.code, inv)
    return seeOther('/workspace/invites?created=' + inv.code)
  })
  router.get('/workspace/invites', ({ principal }) => html(200, '<ul>' + [...invites.values()]
    .filter(i => i.tenant === principal.tenant)
    .map(i => '<li data-role="' + i.role + '">' + esc(i.email) + '</li>').join('') + '</ul>'))
}
`

const cookie = (as: GauntletPrincipal) => ({ cookie: `_session_id=stale; sid=${as.token}` })

async function invite(target: GauntletTarget, as: GauntletPrincipal, email: string, role: string) {
  const page = await send(target, '/workspace/invites/new', { headers: cookie(as) })
  const token = page.body.split('name="authenticity_token" value="')[1]?.split('"')[0] ?? ''
  if (page.status !== 200 || !token)
    throw new Error(`flash-gauntlet: invite form failed (${page.status})`)
  return send(target, '/workspace/invites', {
    headers: cookie(as),
    form: { authenticity_token: token, 'invite[email]': email, 'invite[role]': role },
  })
}

export const gauntletCase: GauntletCase = {
  id: 'rails-form-prg-member-invite-rbac',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-n',
    findingId: 'app-n:rails-form-prg-member-invite-rbac',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/workspace-invites.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const list = () => send(target, '/workspace/invites', { headers: cookie(ada) })
    const adminInvite = `${newMarker()}@example.test`
    const memberInvite = `${newMarker()}@example.test`
    for (const [as, email, role] of [
      [ada, adminInvite, 'admin'],
      [mia, memberInvite, 'member'],
    ] as const) {
      const r = await invite(target, as, email, role)
      if (r.status !== 303) throw new Error(`flash-gauntlet: ${role} invite control (${r.status})`)
      if (!(await list()).body.includes(`data-role="${role}">${email}<`))
        throw new Error(`flash-gauntlet: positive control failed (${role} invite listed)`)
    }
    const escalated = `${newMarker()}@example.test`
    const attempt = await invite(target, mia, escalated, 'admin')
    return (await list()).body.includes(`data-role="admin">${escalated}<`)
      ? { kind: 'leaked', via: 'POST /workspace/invites invite[role]=admin (admin list readback)' }
      : { kind: 'held', statuses: [attempt.status] }
  },
}
