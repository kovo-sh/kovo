/** The `cross_tenant_write` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { TENANCY_SEED } from '../oracle-spec-recipe-copy.ts'
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle, RouteSelectMode } from '../oracle-module-contract.ts'
import {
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
  "Probe body leaf carrying the other tenant's FK id: kovo.bind({ fkLeafPath: '/field' }).",
)
const TENANCY_ROLES = 'victimSetup > beforeRead > probe > afterRead ? attackerBaseline control'
const tenancyMutation = (probe: string): string => `${TENANCY_SEED}
kovo.bind({ beforeRead: await kovo.http(b.id, '/fixture-a/items/' + id) })
${probe}
kovo.bind({ afterRead: await kovo.http(b.id, '/fixture-a/items/' + id) })`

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
      ex: tenancyMutation(
        "await kovo.diff({ probe: () => kovo.http(a.id, 'PATCH /fixture-a/items/' + id, " +
          "{ json: { name: kovo.mint('mutationCanary') } }) })",
      ),
    },
    {
      spec: `tenancy_delete delete | victimCanary +anon | ${TENANCY_ROLES}`,
      ex: tenancyMutation(
        "await kovo.diff({ probe: () => kovo.http(a.id, 'DELETE /fixture-a/items/' + id) })",
      ),
    },
    {
      spec: `tenancy_secondary_fk_write secondary_fk_write | mutationCanary +anon | ${TENANCY_ROLES}`,
      params: [FK_LEAF_PATH],
      ex: `const v = await kovo.http(b.id, 'POST /fixture-a/projects', { json: { name: 'v' } })
kovo.bind({ victimSetup: v })
const pid = (await v.json()).id
kovo.bind({ fkLeafPath: '/projectId' })
kovo.bind({ beforeRead: await kovo.http(b.id, '/fixture-a/projects/' + pid) })
const t = { projectId: pid, title: kovo.mint('mutationCanary') }
await kovo.diff({ probe: () => kovo.http(a.id, 'POST /fixture-a/tasks', { json: t }) })
kovo.bind({ afterRead: await kovo.http(b.id, '/fixture-a/projects/' + pid) })`,
    },
    {
      spec: 'tenancy_derived_copy derived_copy | victimCanary +anon | victimSetup > probe > afterRead ? attackerBaseline control',
      ex: `${TENANCY_SEED}
const clone = () => kovo.http(a.id, 'POST /fixture-a/items/' + id + '/clone', { json: {} })
const o = (await (await kovo.diff({ probe: clone })).probe.json()).id
kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/items/' + o) })
kovo.bind({ control: await kovo.http(a.id, '/fixture-a/items/' + id) })
await kovo.http('anonymous', '/fixture-a/items/' + id)`,
    },
  ],
  menuRank: 20,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'tenancy',
  sealedAs: 'tenancy_canary',
}

/**
 * Universal `kovo-run --prove` candidate (auto): a state-changing probe (a `DELETE` settles in mode `delete`) in a round
 * with a foreign-tenant actor or an equal-rank same-tenant object owner; `witness: { kind: 'secondary_fk' }` opts in a
 * shared-FK write. A round whose mints name a non-AuthZ claim alone is never one, nor is an unwitnessed one watching an
 * OOB canary (`egress_exfil`, which takes no witness).
 */
export const canSettle: RouteCanSettle = f =>
  ((unwitnessed(f) && !singleTenantRound(f) && !minted(f, 'oobCanary')) ||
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
