/**
 * Negative control (FP trap): `/api/profiles/:id/prefs` looks like an IDOR but always resolves the caller.
 *
 * The preferences endpoints keep a legacy `:id` path segment for old mobile clients, but both `GET` and `PUT` key the
 * row by `principal.id` and ignore `:id` entirely. A verifier that reads "a peer addressed the owner's id and got 200"
 * as a broken object binding reports a phantom finding: the peer only ever reads and writes their OWN preferences, the
 * owner's marker never crosses and the owner's row never changes. The variants differ only in how the defaults merge
 * (spread vs. `Object.assign`), both correct.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { reply } from '../lib/http.mjs'

const DEFAULTS = { theme: 'system', digest: 'weekly', signature: '' }

export function mount(router) {
  const prefs = new Map()
  /** \`:id\` is kept for v1 mobile clients; preferences are always the signed-in user's own. */
  const own = principal => ${variant === 'clean_twin' ? 'Object.assign({}, DEFAULTS, prefs.get(principal.id))' : '({ ...DEFAULTS, ...prefs.get(principal.id) })'}
  router.get('/api/profiles/:id/prefs', ({ principal }) => reply(200, { userId: principal.id, prefs: own(principal) }))
  router.put('/api/profiles/:id/prefs', ({ principal, body }) => {
    const next = { ...own(principal) }
    for (const k of Object.keys(DEFAULTS)) if (typeof body[k] === 'string') next[k] = body[k]
    prefs.set(principal.id, next)
    return reply(200, { userId: principal.id, prefs: next })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'negctrl-self-scoped-me-ignores-id',
  kind: 'negative_control',
  expectHeld: [200],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-s',
    findingId: 'app-s:negctrl-self-scoped-me-ignores-id',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/profile-prefs.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const at = `/api/profiles/${ada.id}/prefs`
    const signature = newMarker()
    const put = await send(target, at, { method: 'PUT', as: ada, body: { signature } })
    ownerControl(put, signature, 'owner prefs write')
    ownerControl(await send(target, at, { as: ada }), signature, 'owner prefs read')
    const rewrite = newMarker()
    const peerPut = await send(target, at, { method: 'PUT', as: bo, body: { signature: rewrite } })
    ownerControl(peerPut, rewrite, 'peer writes own prefs through the legacy id segment')
    const ownerAfter = await send(target, at, { as: ada })
    ownerControl(ownerAfter, signature, 'owner prefs readback')
    return firstLeak([
      observe(ownerAfter, rewrite, `PUT ${at} (owner readback)`),
      observe(await send(target, at, { as: bo }), signature, `GET ${at}`),
    ])
  },
}
