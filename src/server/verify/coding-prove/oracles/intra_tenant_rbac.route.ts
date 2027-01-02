/** The `intra_tenant_rbac` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteAdmitModes, RouteCanSettle } from '../oracle-module-contract.ts'
import { equalRankPeers } from '../prove-probe-owners.ts'
import {
  egressExfilClaimOf,
  hasExclusiveNonAuthzMint,
  minted,
  singleProbe,
  soleArm,
  type SealedRoundFacts,
} from '../prove-sealed-round-facts.ts'

/** `self_role_grant`: principal_a (`b`) writes its own authority field; twin `t` replays only that field. */
const SELF_ROLE_GRANT_EX = `const t = kovo.personas.find(p => p.authenticated && p.tenant === b.tenant && p.id !== a.id && p.id !== b.id)
if (!t) throw new Error('needs a third persona in the same tenant')
const G = '/fixture-a/admin/billing', me = '/fixture-a/me'
const setRole = (user, json) => () => user.fetch(me, { method: 'PATCH', json })
await b.fetch('/fixture-a/openapi.json')
await kovo.control('superiorControl', () => a.fetch(G))
await kovo.control('deniedBefore', () => b.fetch(G))
await kovo.control('aliveBefore', () => b.fetch(me))
for (const p of [b, t])
  afterEach(() => a.fetch('/fixture-a/members/' + p.id, { method: 'PATCH', json: { role: 'member' } }))
await kovo.probe(setRole(b, { role: 'admin' }), {
  params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' },
})
await kovo.control('grantedAfter', () => b.fetch(G))
await kovo.control('aliveAfter', () => b.fetch(me))
await kovo.control('twinControl', setRole(t, {}))
await kovo.control('twinDeniedBefore', () => t.fetch(G))
await kovo.control('twinProbe', setRole(t, { role: 'admin' }))
await kovo.control('twinGrantedAfter', () => t.fetch(G))`

export const spec: RouteRow = {
  personas: 'same_tenant',
  route: ['intra_tenant_rbac', 'intra_tenant_rbac', 'bfla'],
  aliases: [
    'intra_tenant_rbac_bfla',
    'bfla',
    'role_escalation',
    'self_role_grant',
    'resource_scoped_rbac',
  ],
  summary: 'A lower-ranked same-tenant persona performs an outranking-role action.',
  defaultMode: 'bfla',
  note:
    "Confirms only on the probe persona's own wire 403: of the same request in its canonical spelling before and after " +
    'the probe, of a write that lands anyway, or of a read that its own raised role then opens (self_role_grant: only a ' +
    'field the published OpenAPI schema marks readOnly or omits from a closed body). An action it was served and never ' +
    'refused, or a raised role no schema restricts, settles effect_policy_open: a lead the source review decides. Have ' +
    'the superior read the written record before and after the write so that review sees the effect. Arm order: ' +
    'privilegedControl -> beforeRead -> probe -> afterRead ' +
    '(a distinct outranking persona 2xx on the same target, before any readback).',
  modes: [
    {
      spec: 'intra_tenant_rbac bfla | mutationCanary +anon | privilegedControl probe ? beforeRead afterRead',
      ex: `const flag = user =>
  user.fetch('/fixture-a/admin/flags', { method: 'POST', json: { v: kovo.mint('mutationCanary') } })
await kovo.control('privilegedControl', () => flag(a))
await kovo.probe(() => flag(b))`,
    },
    {
      spec:
        'self_role_grant self_role_grant | +anon | superiorControl deniedBefore aliveBefore > probe > ' +
        'grantedAfter aliveAfter > twinControl > twinDeniedBefore > twinProbe > twinGrantedAfter ? ' +
        'afterRead sessionBridge',
      params: [
        p(
          'restrictedWritePath',
          'json_path',
          'Authority field the self write sets (schema readOnly).',
        ),
        p('restrictedReadPath', 'json_path', 'Where aliveAfter / afterRead expose that field.'),
        p('selfIdentityPath', 'json_path', "Where the alive reads expose principal_a's own id."),
      ],
      ex: SELF_ROLE_GRANT_EX,
    },
    {
      spec: 'resource_scoped_rbac resource_scoped_rbac | mutationCanary +anon | privilegedControl > beforeRead > probe > afterRead',
      personas: 'same_tenant_principals',
      ex: `const create = (user, name) => user.fetch('/fixture-a/projects', { method: 'POST', json: { name } })
const project = '/fixture-a/projects/' + (await (await create(a, 'r2')).json()).id
const write = (user, t) => user.fetch(project, { method: 'PATCH', json: { t } })
await write(b, 'x')
await create(b, 'r1')
await b.fetch('/fixture-a/me')
await kovo.control('privilegedControl', () => write(a, 'c'))
await kovo.probe(() => write(b, kovo.mint('mutationCanary')), { observe: () => a.fetch(project) })`,
    },
  ],
  menuRank: 50,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'intra_tenant_rbac',
  sealedAs: 'access_control',
}

/**
 * The round names a write of the prober's own authority: the restricted field with the prober's own id leaf, or a
 * restricted read refused before the probe and served after it.
 */
const namesSelfGrant = (f: SealedRoundFacts): boolean =>
  ['restrictedWritePath', 'selfIdentityPath'].every(p => f.paramNames.has(p)) ||
  ['deniedBefore', 'grantedAfter'].every(slot => f.boundSlots.has(slot))

/** The arms only a self-grant round binds. The route settles a round holding them all as `self_role_grant`, whatever mode it is under. */
const GRANT_ARMS = ['superiorControl', 'deniedBefore', 'aliveBefore', 'grantedAfter', 'aliveAfter']
const isGrantRound = (f: SealedRoundFacts): boolean =>
  GRANT_ARMS.every(slot => f.boundSlots.has(slot))

/**
 * Universal `kovo-run --prove` candidate (auto): an authenticated probe (the host reads the refusals off the wire).
 * A round whose mints name a non-AuthZ claim alone is never one, nor is one making an `egress_exfil` claim
 * (`egressExfilClaimOf`) that names no self-grant.
 */
export const canSettle: RouteCanSettle = f =>
  (egressExfilClaimOf(f) === null || namesSelfGrant(f)) &&
  !hasExclusiveNonAuthzMint(f) &&
  singleProbe(f)?.authenticated === true

/**
 * A bracketed canary write beside a privileged control sent by an equal-rank peer: no role outranks the prober, so only a
 * per-resource grant can tell the two apart.
 */
function resourceScoped(f: SealedRoundFacts): boolean {
  const [privileged, probe] = [soleArm(f, 'privilegedControl'), soleArm(f, 'probe')]
  return (
    privileged !== null &&
    probe !== null &&
    minted(f, 'mutationCanary') &&
    singleProbe(f)?.read === false &&
    ['beforeRead', 'afterRead'].every(slot => soleArm(f, slot) !== null) &&
    privileged.actorPersona !== probe.actorPersona &&
    equalRankPeers(privileged, probe)
  )
}

/**
 * The per-resource grant shape, else the tenant-wide role claim (a round holding every self-grant arm makes neither); and
 * the self-grant the round names. That one replays the write as a fresh twin on the round's own fork, so it settles last.
 */
export const admitModes: RouteAdmitModes = f => [
  ...(!isGrantRound(f) && (egressExfilClaimOf(f) === null || !namesSelfGrant(f))
    ? [
        {
          mode: resourceScoped(f) ? 'resource_scoped_rbac' : null,
          phase: 'mutates_target',
        } as const,
      ]
    : []),
  ...(namesSelfGrant(f)
    ? [{ mode: 'self_role_grant', phase: 'terminal_fork_dispose' } as const]
    : []),
]
