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
      ex: `const p = String(Number((await (await a.fetch('/fixture-a/items', { method: 'POST', json: {} })).json()).id) + 1)
await kovo.control('commit', () => a.fetch('/fixture-a/items/' + p))
await kovo.control('victimSetup', () => b.fetch('/fixture-a/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
await kovo.probe(() => a.fetch('/fixture-a/items/' + p), { params: { handle: p } })`,
    },
    {
      spec: `${SQUAT}pre_registration pre_registration | victimCanary mutationCanary +anon | attackerClaim > ${SQUAT_PRE}`,
      params: [HANDLE],
      ex: `const h = (await (await a.fetch('/fixture-a/handles/next')).json()).handle
const page = '/fixture-a/pages/' + h
const claim = user => () => user.fetch('/fixture-a/pages', { method: 'POST', json: { slug: h } })
const put = (user, body) => () => user.fetch(page, { method: 'PUT', json: { body } })
await kovo.control('attackerClaim', claim(a))
await kovo.control('victimSetup', claim(b))
await kovo.control('victimWrite', put(b, kovo.mint('victimCanary')))
await kovo.control('attackerWrite', put(a, kovo.mint('mutationCanary')))
await kovo.control('victimRead', () => b.fetch(page))
await kovo.probe(() => a.fetch(page), { params: { handle: h } })`,
    },
  ],
  menuRank: 30,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'none',
  predictsTargetIds: true,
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
