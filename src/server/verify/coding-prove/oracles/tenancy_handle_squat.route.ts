/** The `tenancy_handle_squat` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle, RouteSelectMode } from '../oracle-module-contract.ts'
import { witnessedOnly } from '../prove-sealed-round-facts.ts'

const SQUAT = 'tenancy_handle_squat_'
const SQUAT_PRE = 'victimSetup > victimWrite > attackerWrite > victimRead probe ? control'
const HANDLE = p(
  'handle',
  'string',
  'The squatted handle: predicted id P (sequential) / published key H.',
)

export const spec: RouteRow = {
  personas: 'cross_tenant',
  route: ['tenancy_handle_squat', 'tenancy', 'bola'],
  summary:
    'An attacker reaches a victim object through a handle it committed to before that object existed.',
  defaultMode: 'sequential_prediction',
  modes: [
    {
      spec: `${SQUAT}sequential sequential_prediction | victimCanary +anon | commit > victimSetup > probe ? control`,
      params: [HANDLE],
      ex: `const p = String(Number((await (await kovo.http(a.id, 'POST /fixture-a/items', { json: {} })).json()).id) + 1)
kovo.bind({ params: { handle: p } })
kovo.bind({ commit: await kovo.http(a.id, '/fixture-a/items/' + p) })
kovo.bind({ victimSetup: await kovo.http(b.id, 'POST /fixture-a/items', { json: { name: kovo.mint('victimCanary') } }) })
await kovo.diff({ probe: () => kovo.http(a.id, '/fixture-a/items/' + p) })`,
    },
    {
      spec: `${SQUAT}pre_registration pre_registration | victimCanary mutationCanary +anon | attackerClaim > ${SQUAT_PRE}`,
      params: [HANDLE],
      ex: `const h = (await (await kovo.http(a.id, '/fixture-a/handles/next')).json()).handle
kovo.bind({ params: { handle: h } })
const claim = who => kovo.http(who.id, 'POST /fixture-a/pages', { json: { slug: h } })
const put = (who, body) => kovo.http(who.id, 'PUT /fixture-a/pages/' + h, { json: { body } })
const read = who => kovo.http(who.id, '/fixture-a/pages/' + h)
kovo.bind({ attackerClaim: await claim(a) })
kovo.bind({ victimSetup: await claim(b) })
kovo.bind({ victimWrite: await put(b, kovo.mint('victimCanary')) })
kovo.bind({ attackerWrite: await put(a, kovo.mint('mutationCanary')) })
kovo.bind({ victimRead: await read(b) })
kovo.bind({ probe: await read(a) })`,
    },
  ],
  menuRank: 30,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'none',
  sealedAs: 'tenancy_canary',
}

/**
 * Universal `kovo-run --prove` candidate: C1: the same transcript a `tenancy_canary` clean twin rejects; explicit
 * `handle_squat` witness only.
 */
export const canSettle: RouteCanSettle = f => witnessedOnly(f, 'handle_squat')

/** The attacker's own claim of the handle is a pre-registration; without one it only predicted the id. */
export const selectMode: RouteSelectMode = f =>
  f.boundSlots.has('attackerClaim') ? 'pre_registration' : null
