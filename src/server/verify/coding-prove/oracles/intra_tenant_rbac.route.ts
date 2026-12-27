/** The `intra_tenant_rbac` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle, RouteSelectMode } from '../oracle-module-contract.ts'
import { equalRankPeers } from '../prove-probe-owners.ts'
import {
  hasExclusiveNonAuthzMint,
  minted,
  singleProbe,
  soleArm,
  unwitnessed,
  witnessedOnly,
  type SealedRoundFacts,
} from '../prove-sealed-round-facts.ts'

/** `self_role_grant`: principal_a (`b`) writes its own authority field; twin `t` replays only that field. */
const SELF_ROLE_GRANT_EX = `const t = kovo.personas.find(p => p.authenticated && p.tenant === b.tenant && p.id !== a.id && p.id !== b.id)
const G = '/fixture-a/admin/billing', me = '/fixture-a/me'
kovo.bind({ params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' } })
await kovo.http(b.id, '/fixture-a/openapi.json')
kovo.bind({ superiorControl: await kovo.http(a.id, G) })
kovo.bind({ deniedBefore: await kovo.http(b.id, G) })
kovo.bind({ aliveBefore: await kovo.http(b.id, me) })
for (const p of [b, t]) afterEach(() => kovo.http(a.id, 'PATCH /fixture-a/members/' + p.id, { json: { role: 'member' } }))
await kovo.diff({ probe: () => kovo.http(b.id, 'PATCH ' + me, { json: { role: 'admin' } }) })
kovo.bind({ grantedAfter: await kovo.http(b.id, G) })
kovo.bind({ aliveAfter: await kovo.http(b.id, me) })
kovo.bind({ twinControl: await kovo.http(t.id, 'PATCH ' + me, { json: {} }) })
kovo.bind({ twinDeniedBefore: await kovo.http(t.id, G) })
kovo.bind({ twinProbe: await kovo.http(t.id, 'PATCH ' + me, { json: { role: 'admin' } }) })
kovo.bind({ twinGrantedAfter: await kovo.http(t.id, G) })`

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
    'the probe, of a write that lands anyway, or of a read that its own raised role then opens. An action it was served ' +
    'and never refused settles effect_policy_open: a lead the source review decides. Arm order: ' +
    'privilegedControl -> beforeRead -> probe -> afterRead ' +
    '(a distinct outranking persona 2xx on the same target, before any readback).',
  modes: [
    {
      spec: 'intra_tenant_rbac bfla | mutationCanary +anon | privilegedControl probe ? beforeRead afterRead',
      ex: `const flag = who => kovo.http(who.id, 'POST /fixture-a/admin/flags', { json: { v: kovo.mint('mutationCanary') } })
kovo.bind({ privilegedControl: await flag(a) })
kovo.bind({ probe: await flag(b) })`,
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
      ex: `const r = await kovo.http(a.id, 'POST /fixture-a/projects', { json: { name: 'r2' } })
const id = (await r.json()).id
await kovo.http(b.id, 'PATCH /fixture-a/projects/' + id, { json: { t: 'x' } })
await kovo.http(b.id, 'POST /fixture-a/projects', { json: { name: 'r1' } })
await kovo.http(b.id, '/fixture-a/me')
kovo.bind({ privilegedControl: await kovo.http(a.id, 'PATCH /fixture-a/projects/' + id, { json: { t: 'c' } }) })
kovo.bind({ beforeRead: await kovo.http(a.id, '/fixture-a/projects/' + id) })
await kovo.diff({ probe: () => kovo.http(b.id, 'PATCH /fixture-a/projects/' + id, { json: { t: kovo.mint('mutationCanary') } }) })
kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/projects/' + id) })`,
    },
  ],
  menuRank: 50,
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  anonControlPolicy: 'host_replay',
  preProbeIntent: 'intra_tenant_rbac',
  sealedAs: 'access_control',
}

/**
 * Universal `kovo-run --prove` candidate (auto): an authenticated probe (the host reads the refusals off the wire);
 * `self_grant` witness opts in. A round whose mints name a non-AuthZ claim alone is never one.
 */
export const canSettle: RouteCanSettle = f =>
  (unwitnessed(f) || witnessedOnly(f, 'self_grant')) &&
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

/** The declared self-grant witness, then the per-resource grant shape; else the tenant-wide role claim. */
export const selectMode: RouteSelectMode = f => {
  if (witnessedOnly(f, 'self_grant')) return 'self_role_grant'
  return resourceScoped(f) ? 'resource_scoped_rbac' : null
}
