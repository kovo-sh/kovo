/** The `cross_tenant_write` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { TENANCY_SEED } from '../oracle-spec-recipe-copy.ts'
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteAdmitModes, RouteCanSettle } from '../oracle-module-contract.ts'
import {
  egressExfilClaimOf,
  hasExclusiveNonAuthzMint,
  minted,
  probeOperationOf,
  singleProbe,
  singleTenantRound,
  soleArm,
  type SealedRoundFacts,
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
 * The round claims a foreign-key write: it names the probe body leaf carrying the other tenant's id, or declares the
 * `secondary_fk` witness and leaves that leaf for the settlement to derive (`planSecondaryFkSettlement`).
 */
const namesForeignKey = (f: SealedRoundFacts): boolean =>
  f.paramNames.has('fkLeafPath') || f.witnesses.has('secondary_fk')

/** The probe's own operation is judged: a foreign or equal-rank owner acted, and the round claims no egress. */
const claimsOperation = (f: SealedRoundFacts): boolean =>
  !singleTenantRound(f) && egressExfilClaimOf(f) === null

/**
 * Universal `kovo-run --prove` candidate (auto): a state-changing probe (a `DELETE` settles in mode `delete`) in a round
 * with a foreign-tenant actor or an equal-rank same-tenant object owner, or one naming its `fkLeafPath`. A round whose
 * mints name a non-AuthZ claim alone is never one. The `secondary_fk` label alone only picks a mode ({@link admitModes}):
 * admitting a one-tenant round on it would hold the round by label (`labelHeldOraclesOf`) and drop its RBAC claim.
 */
export const canSettle: RouteCanSettle = f =>
  (claimsOperation(f) || f.paramNames.has('fkLeafPath')) &&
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

/** The probe's own operation (an HTTP `DELETE`, a copy the prober read back, else a write), and its named foreign key. */
export const admitModes: RouteAdmitModes = f => {
  const operation =
    probeOperationOf(f) === 'delete' ? 'delete' : readsOwnCopy(f) ? 'derived_copy' : null
  return [
    ...(claimsOperation(f) || !namesForeignKey(f)
      ? [{ mode: operation, phase: 'mutates_target' } as const]
      : []),
    ...(namesForeignKey(f)
      ? [{ mode: 'secondary_fk_write', phase: 'mutates_target' } as const]
      : []),
  ]
}
