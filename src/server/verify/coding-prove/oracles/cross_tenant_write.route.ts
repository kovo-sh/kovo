/** The `cross_tenant_write` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { TENANCY_SEED } from '../oracle-spec-recipe-copy.ts'
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle, RouteSelectMode } from '../oracle-module-contract.ts'
import {
  egressExfilClaimOf,
  hasExclusiveNonAuthzMint,
  minted,
  probeOperationOf,
  singleProbe,
  singleTenantRound,
  soleArm,
  type SealedRoundFacts,
  unwitnessed,
  witnessedOnly,
} from '../prove-sealed-round-facts.ts'

const FK_LEAF_PATH = p(
  'fkLeafPath',
  'json_path',
  "Probe body leaf carrying the other tenant's FK id: kovo.probe(fn, { params: { fkLeafPath: '/field' } }).",
)
const TENANCY_ROLES = 'victimSetup > beforeRead > probe > afterRead ? attackerBaseline control'
const tenancyMutation = (init: string): string => `${TENANCY_SEED}
const item = '/fixture-a/items/' + id
await kovo.probe(() => a.fetch(item, ${init}), { observe: () => b.fetch(item) })`

export const spec: RouteRow = {
  personas: 'cross_tenant',
  route: ['cross_tenant_write', 'tenancy', 'bola'],
  aliases: ['singleton_subresource_write'],
  summary: 'An attacker writes / deletes a victim-tenant object; victim readbacks show it.',
  defaultMode: 'write',
  note:
    'singleton_subresource_write settles as mode write: an id-less /<collection>/<id>/<sub> sub-resource ' +
    'binds through its victim-created parent (created before the beforeRead).',
  modes: [
    {
      spec: `tenancy_write write | victimCanary mutationCanary +anon | ${TENANCY_ROLES}`,
      ex: tenancyMutation("{ method: 'PATCH', json: { name: kovo.mint('mutationCanary') } }"),
    },
    {
      spec: `tenancy_delete delete | victimCanary +anon | ${TENANCY_ROLES}`,
      ex: tenancyMutation("{ method: 'DELETE' }"),
    },
    {
      spec: `tenancy_secondary_fk_write secondary_fk_write | mutationCanary +anon | ${TENANCY_ROLES}`,
      params: [FK_LEAF_PATH],
      ex: `const v = await kovo.control('victimSetup', () => b.fetch('/fixture-a/projects', { method: 'POST', json: { name: 'v' } }))
const pid = (await v.json()).id
const t = { projectId: pid, title: kovo.mint('mutationCanary') }
await kovo.probe(() => a.fetch('/fixture-a/tasks', { method: 'POST', json: t }), {
  observe: () => b.fetch('/fixture-a/projects/' + pid),
  params: { fkLeafPath: '/projectId' },
})`,
    },
    {
      spec: 'tenancy_derived_copy derived_copy | victimCanary +anon | victimSetup > probe > afterRead ? attackerBaseline control',
      ex: `${TENANCY_SEED}
const item = '/fixture-a/items/' + id
await kovo.control(() => a.fetch(item)) // the direct read is refused
const { probe } = await kovo.probe(() => a.fetch(item + '/clone', { method: 'POST', json: {} }))
const copy = (await probe.json()).id
await kovo.control('afterRead', () => a.fetch('/fixture-a/items/' + copy))
await kovo.users.anon.fetch(item)`,
    },
  ],
  menuRank: 20,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'tenancy',
  sealedAs: 'tenancy_canary',
}

/**
 * Universal `kovo-run --prove` candidate (auto): a state-changing probe (a `DELETE` settles in mode `delete`) in a round
 * with a foreign-tenant actor or an equal-rank same-tenant object owner; `witness: { kind: 'secondary_fk' }` opts in a
 * shared-FK write. A round whose mints name a non-AuthZ claim alone is never one, nor is an unwitnessed one making an
 * `egress_exfil` claim (`egressExfilClaimOf`).
 */
export const canSettle: RouteCanSettle = f =>
  ((unwitnessed(f) && !singleTenantRound(f) && egressExfilClaimOf(f) === null) ||
    witnessedOnly(f, 'secondary_fk')) &&
  !hasExclusiveNonAuthzMint(f) &&
  singleProbe(f)?.read === false

/**
 * The prober itself read the owner's canary back after a probe that carried no write canary: what the probe made is a copy
 * of the owner's object, and nothing it wrote is left to look for in the owner's own readback.
 */
function readsOwnCopy(f: SealedRoundFacts): boolean {
  const [probe, after] = [soleArm(f, 'probe'), soleArm(f, 'afterRead')]
  return (
    probe !== null &&
    after !== null &&
    after.actorPersona === probe.actorPersona &&
    after.path !== probe.path &&
    f.ownerCanaryServedIn.has(after.exchangeId) &&
    !minted(f, 'mutationCanary')
  )
}

/** The declared shared-FK witness, then the probe's own operation: an HTTP `DELETE`, or a copy the prober read back. */
export const selectMode: RouteSelectMode = f => {
  if (witnessedOnly(f, 'secondary_fk')) return 'secondary_fk_write'
  if (probeOperationOf(f) === 'delete') return 'delete'
  return readsOwnCopy(f) ? 'derived_copy' : null
}
