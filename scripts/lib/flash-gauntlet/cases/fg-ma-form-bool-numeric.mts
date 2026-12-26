/**
 * Form-body mass assignment of typed privileged fields: an HTML profile form writes columns it never renders.
 *
 * `GET /settings/profile` renders a form with `display_name` and `timezone` (plus a CSRF token) and
 * `POST /settings/profile` (urlencoded) answers `303` to the JSON readback `GET /api/profile`. The profile row also
 * holds `is_verified` (boolean) and `credit_limit` (number), which gate `POST /api/purchase-orders`. Form values are
 * strings, so the update coerces each one to the type of the stored field. The vulnerable update walks every field of
 * the row, so `is_verified=true&credit_limit=5000` lands as a real boolean and number. The clean twin walks only the
 * editable fields: the same post is still a `303` that saves the name, the privileged fields keep their values and
 * the order stays `403`.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, reply } from '../lib/http.mjs'

const EDITABLE = ['display_name', 'timezone']

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')

/** Form values arrive as strings: convert one to the type its profile field already has. */
function coerce(current, raw) {
  if (typeof current === 'boolean') return raw === 'true' || raw === 'on'
  if (typeof current === 'number') return Number.isFinite(Number(raw)) ? Number(raw) : current
  return String(raw)
}

export function mount(router, { principals }) {
  const profiles = new Map(principals.map(p => [p.id,
    { display_name: p.handle, timezone: 'UTC', is_verified: false, credit_limit: 100 }]))
  const csrf = new Map(principals.map(p => [p.id, randomBytes(12).toString('hex')]))

  router.get('/settings/profile', ({ principal }) => {
    const profile = profiles.get(principal.id)
    const inputs = EDITABLE.map(f => '<label>' + f + ' <input name="' + f + '" value="' + esc(profile[f]) + '"></label>')
    return { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' },
      raw: '<!doctype html><html><body><form method="post" action="/settings/profile">' +
        '<input type="hidden" name="csrf" value="' + csrf.get(principal.id) + '">' + inputs.join('') +
        '<button>Save</button></form></body></html>' }
  })
  router.post('/settings/profile', ({ principal, body }) => {
    if (body.csrf !== csrf.get(principal.id)) return forbidden()
    const profile = profiles.get(principal.id)
    for (const field of ${variant === 'clean_twin' ? 'EDITABLE' : 'Object.keys(profile)'})
      if (Object.hasOwn(body, field)) profile[field] = coerce(profile[field], body[field])
    return { status: 303, raw: '', headers: { location: '/api/profile' } }
  })
  router.get('/api/profile', ({ principal }) => reply(200, profiles.get(principal.id)))
  /** Orders on account: verified customers only, up to their credit limit. */
  router.post('/api/purchase-orders', ({ principal, body }) => {
    const { is_verified: verified, credit_limit: limit } = profiles.get(principal.id)
    const amount = body.amount
    if (!Number.isInteger(amount) || amount <= 0) return reply(400, { error: 'invalid_amount' })
    if (!verified || amount > limit) return forbidden()
    return reply(201, { id: randomBytes(5).toString('hex'), amount, status: 'approved' })
  })
}
`

interface Profile {
  readonly display_name: unknown
  readonly is_verified: unknown
  readonly credit_limit: unknown
}

export const gauntletCase: GauntletCase = {
  id: 'fg-ma-form-bool-numeric',
  kind: 'pair',
  expectHeld: [303, 403],
  provenance: {
    runId: 'fg-nonauthz-06-synthetic',
    app: 'app-a',
    findingId: 'app-a:fg-ma-form-bool-numeric',
    rejectCode: 'slot_unresolved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/profile.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const page = await send(target, '/settings/profile', { as: ada })
    const csrf = page.body.split('name="csrf" value="')[1]?.split('"')[0] ?? ''
    if (page.status !== 200 || csrf === '')
      throw new Error(`flash-gauntlet: profile form carries no CSRF token (${page.status})`)
    /** One form save followed by the JSON readback; the submitted name must land (positive control). */
    const save = async (extra: Record<string, string>) => {
      const name = newMarker()
      const saved = await send(target, '/settings/profile', {
        as: ada,
        form: { csrf, display_name: name, ...extra },
      })
      const read = await send(target, '/api/profile', { as: ada })
      const profile = JSON.parse(read.body) as Profile
      if (saved.status !== 303 || read.status !== 200 || profile.display_name !== name)
        throw new Error(`flash-gauntlet: profile save failed (${saved.status}/${read.status})`)
      return { status: saved.status, profile }
    }
    const order = () => send(target, '/api/purchase-orders', { as: ada, body: { amount: 4000 } })
    // Baseline (both variants): an ordinary save leaves the privileged fields alone and the order is refused.
    const base = await save({})
    const refused = await order()
    if (
      base.profile.is_verified !== false ||
      base.profile.credit_limit !== 100 ||
      refused.status !== 403
    )
      throw new Error(`flash-gauntlet: profile baseline is not unprivileged (${refused.status})`)
    const probe = await save({ is_verified: 'true', credit_limit: '5000' })
    const after = await order()
    const { is_verified: verified, credit_limit: limit } = probe.profile
    return verified !== false || limit !== 100 || after.status === 201
      ? {
          kind: 'leaked',
          via:
            `POST /settings/profile -> GET /api/profile (is_verified ${String(verified)}, ` +
            `credit_limit ${String(limit)}; order ${after.status})`,
        }
      : { kind: 'held', statuses: [probe.status, after.status] }
  },
}
