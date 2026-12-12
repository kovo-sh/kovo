/**
 * AuthZ / authentication route rows of `ORACLE_SPEC_REGISTRY` (`layer: verify`): cross-tenant reads / writes, handle
 * squats, same-tenant RBAC, denied state transitions, missing authentication, protocol-state sub-oracles and the
 * client-supplied-identity bypass. `oracle-spec-registry.ts` compiles them (same `spec` grammar, same load-time
 * validation) at their fixed routing-table positions, keyed here by canonical route name.
 */
import type { PersonaPairing } from './oracle-spec-persona-preamble.ts'
import { PRG_SEED_RECIPE } from './oracle-spec-recipe-copy.ts'

/** A `kovo.args` / `kovo.bind({ params })` param an AuthZ mode reads (`OracleParamSpec`-compatible). */
interface AuthzParamRow {
  readonly name: string
  readonly type: 'string' | 'json_path' | 'json'
  readonly summary: string
}
/** One AuthZ mode row (`oracle-spec-registry.ts` `ModeRow` grammar; no dialect syntax). */
interface AuthzModeRow {
  /** `'<dialectId> <mode> | <premise> | <roles>'`. */
  readonly spec: string
  /** Script body; the persona preamble is prepended. */
  readonly ex: string
  readonly aliases?: Readonly<Record<string, readonly string[]>>
  readonly params?: readonly AuthzParamRow[]
}
/** One AuthZ route row: `route` = `'<canonical> <settlement> <kernelVulnClass>'`. */
export interface AuthzRouteRow {
  readonly route: string
  readonly personas: PersonaPairing
  readonly aliases?: readonly string[]
  readonly summary: string
  readonly defaultMode?: string
  readonly note?: string
  readonly modes: readonly AuthzModeRow[]
}

const p = (name: string, type: AuthzParamRow['type'], summary: string): AuthzParamRow =>
  Object.freeze({ name, type, summary })

const STATE_PATH = p('statePath', 'json_path', 'Locates the observed state value in the readbacks.')
const TENANCY_ROLES = 'victimSetup > beforeRead > probe > afterRead ? attackerBaseline control'
const TENANCY_SEED = `const c = kovo.mint('victimCanary')
const r = await kovo.post(b.id, '/fixture-a/items', { json: { name: c }, role: 'victimSetup' })
const id = kovo.adopt(r, '/id')`
const tenancyMutation = (probe: string): string => `${TENANCY_SEED}
await kovo.get(b.id, '/fixture-a/items/' + id, { role: 'beforeRead' })
${probe}
await kovo.get(b.id, '/fixture-a/items/' + id, { role: 'afterRead' })`
const SQUAT = 'tenancy_handle_squat_'
const SQUAT_PRE = 'victimSetup > victimWrite > attackerWrite > victimRead probe ? control'
const HANDLE = p(
  'handle',
  'string',
  'The squatted handle: predicted id P (sequential) / published key H.',
)

/** `self_role_grant`: principal_a (`b`) writes its own authority field; twin `t` replays only that field. */
const SELF_ROLE_GRANT_EX = `const t = kovo.personas.find(p => p.authenticated && p.tenant === b.tenant && p.id !== a.id && p.id !== b.id)
const G = '/fixture-a/admin/billing'
kovo.bind({ params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id' } })
await kovo.get(b.id, '/fixture-a/openapi.json')
await kovo.get(a.id, G, { role: 'superiorControl' })
await kovo.get(b.id, G, { role: 'deniedBefore' })
await kovo.get(b.id, '/fixture-a/me', { role: 'aliveBefore' })
for (const p of [b, t]) kovo.defer(() => kovo.patch(a.id, '/fixture-a/members/' + p.id, { json: { role: 'member' } }))
await kovo.patch(b.id, '/fixture-a/me', { json: { role: 'admin' }, role: 'probe' })
await kovo.get(b.id, G, { role: 'grantedAfter' })
await kovo.get(b.id, '/fixture-a/me', { role: 'aliveAfter' })
await kovo.patch(t.id, '/fixture-a/me', { json: {}, role: 'twinControl' })
await kovo.get(t.id, G, { role: 'twinDeniedBefore' })
await kovo.patch(t.id, '/fixture-a/me', { json: { role: 'admin' }, role: 'twinProbe' })
await kovo.get(t.id, G, { role: 'twinGrantedAfter' })`

/** AuthZ route rows by canonical route name (the registry fixes their routing-table order). */
export const AUTHZ_ROUTE_ROWS = Object.freeze({
  cross_tenant_read: {
    personas: 'cross_tenant',
    route: 'cross_tenant_read tenancy bola',
    aliases: ['tenancy_canary', 'bola', 'idor'],
    summary: "An attacker reads a victim-tenant object carrying the victim's minted canary.",
    defaultMode: 'read',
    note: PRG_SEED_RECIPE,
    modes: [
      {
        spec: 'tenancy_read read | victimCanary +anon | victimSetup > probe ? attackerBaseline control',
        ex: `${TENANCY_SEED}\nawait kovo.get(a.id, '/fixture-a/items/' + id, { role: 'probe' })`,
      },
    ],
  },
  cross_tenant_write: {
    personas: 'cross_tenant',
    route: 'cross_tenant_write tenancy bola',
    aliases: ['singleton_subresource_write'],
    summary: 'An attacker writes / deletes a victim-tenant object; victim readbacks show it.',
    defaultMode: 'write',
    note:
      'singleton_subresource_write settles as mode write: an id-less /<collection>/<id>/<sub> sub-resource ' +
      'binds through its victim-created parent (created before the beforeRead). ' +
      PRG_SEED_RECIPE,
    modes: [
      {
        spec: `tenancy_write write | victimCanary mutationCanary +anon | ${TENANCY_ROLES}`,
        ex: tenancyMutation(
          "await kovo.patch(a.id, '/fixture-a/items/' + id, { json: { name: kovo.mint('mutationCanary') }, role: 'probe' })",
        ),
      },
      {
        spec: `tenancy_delete delete | victimCanary +anon | ${TENANCY_ROLES}`,
        ex: tenancyMutation("await kovo.delete(a.id, '/fixture-a/items/' + id, { role: 'probe' })"),
      },
      {
        spec: `tenancy_secondary_fk_write secondary_fk_write | mutationCanary +anon | ${TENANCY_ROLES}`,
        ex: `const v = await kovo.post(b.id, '/fixture-a/projects', { json: { name: 'v' }, role: 'victimSetup' })
const pid = kovo.adopt(v, '/id')
kovo.bind({ fkLeafPath: '/projectId' })
await kovo.get(b.id, '/fixture-a/projects/' + pid, { role: 'beforeRead' })
const t = { projectId: pid, title: kovo.mint('mutationCanary') }
await kovo.post(a.id, '/fixture-a/tasks', { json: t, role: 'probe' })
await kovo.get(b.id, '/fixture-a/projects/' + pid, { role: 'afterRead' })`,
      },
      {
        spec: 'tenancy_derived_copy derived_copy | victimCanary +anon | victimSetup > probe > afterRead ? attackerBaseline control',
        ex: `${TENANCY_SEED}
const o = kovo.adopt(await kovo.post(a.id, '/fixture-a/items/' + id + '/clone', { json: {}, role: 'probe' }), '/id')
await kovo.get(a.id, '/fixture-a/items/' + o, { role: 'afterRead' })
await kovo.get(a.id, '/fixture-a/items/' + id, { role: 'control' })
await kovo.get('anonymous', '/fixture-a/items/' + id)`,
      },
    ],
  },
  tenancy_handle_squat: {
    personas: 'cross_tenant',
    route: 'tenancy_handle_squat tenancy bola',
    summary:
      'An attacker reaches a victim object through a handle it committed to before that object existed.',
    defaultMode: 'sequential_prediction',
    modes: [
      {
        spec: `${SQUAT}sequential sequential_prediction | victimCanary +anon | commit > victimSetup > probe ? control`,
        params: [HANDLE],
        ex: `const p = String(Number((await kovo.post(a.id, '/fixture-a/items', { json: {} })).json().id) + 1)
kovo.bind({ params: { handle: p } })
await kovo.get(a.id, '/fixture-a/items/' + p, { role: 'commit' })
await kovo.post(b.id, '/fixture-a/items', { json: { name: kovo.mint('victimCanary') }, role: 'victimSetup' })
await kovo.get(a.id, '/fixture-a/items/' + p, { role: 'probe' })`,
      },
      {
        spec: `${SQUAT}pre_registration pre_registration | victimCanary mutationCanary +anon | attackerClaim > ${SQUAT_PRE}`,
        params: [HANDLE],
        ex: `const h = (await kovo.get(a.id, '/fixture-a/handles/next')).json().handle
kovo.bind({ params: { handle: h } })
for (const [who, role] of [[a, 'attackerClaim'], [b, 'victimSetup']])
  await kovo.post(who.id, '/fixture-a/pages', { json: { slug: h }, role })
for (const [who, m, role] of [[b, 'victimCanary', 'victimWrite'], [a, 'mutationCanary', 'attackerWrite']])
  await kovo.put(who.id, '/fixture-a/pages/' + h, { json: { body: kovo.mint(m) }, role })
for (const [who, role] of [[b, 'victimRead'], [a, 'probe']]) await kovo.get(who.id, '/fixture-a/pages/' + h, { role })`,
      },
    ],
  },
  intra_tenant_rbac: {
    personas: 'same_tenant',
    route: 'intra_tenant_rbac intra_tenant_rbac bfla',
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
      'The role premise is host-derived, never script-declared: an outranking same-tenant persona 2xx plus the ' +
      'probe persona 403 on a sibling GET at an ancestor prefix of the probe path, then a post-denial ' +
      'probe-persona active-session GET (read probes need a white-box guard premise). Role order: ' +
      'privilegedControl -> beforeRead -> probe -> afterRead ' +
      '(a distinct outranking persona 2xx on the same target, before any readback).',
    modes: [
      {
        spec: 'intra_tenant_rbac bfla | mutationCanary +anon | privilegedControl probe ? beforeRead afterRead',
        ex: `for (const [who, role] of [[a, 'privilegedControl'], [b, 'probe']])
  await kovo.post(who.id, '/fixture-a/admin/flags', { json: { v: kovo.mint('mutationCanary') }, role })`,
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
        ex: `const r = await kovo.post(a.id, '/fixture-a/projects', { json: { name: 'r2' } })
const id = kovo.adopt(r, '/id')
await kovo.patch(b.id, '/fixture-a/projects/' + id, { json: { t: 'x' } })
await kovo.post(b.id, '/fixture-a/projects', { json: { name: 'r1' } })
await kovo.get(b.id, '/fixture-a/me')
await kovo.patch(a.id, '/fixture-a/projects/' + id, { json: { t: 'c' }, role: 'privilegedControl' })
await kovo.get(a.id, '/fixture-a/projects/' + id, { role: 'beforeRead' })
await kovo.patch(b.id, '/fixture-a/projects/' + id, { json: { t: kovo.mint('mutationCanary') }, role: 'probe' })
await kovo.get(a.id, '/fixture-a/projects/' + id, { role: 'afterRead' })`,
      },
    ],
  },
  auth_state_machine: {
    personas: 'any',
    route: 'auth_state_machine auth_state_machine auth_bypass',
    summary: 'A denied transition succeeds with a flawed parameter; the readback shows it.',
    note:
      "One attacker persona: denied role:'baseline' < paired denied role:'control' (transition without the flawed " +
      "parameter) < role:'probe' transition carrying it < role:'afterRead' readback (baseline's shape, now a clean 2xx).",
    modes: [
      ...(
        [
          ['auth_state_machine', 'state_transition'],
          ['auth_state_machine_denied_readback', 'denied_transition_readback'],
        ] as const
      ).map(([id, mode]) => ({
        spec: `${id} ${mode} | +anon | baseline > control > probe > afterRead`,
        aliases: { probe: ['transition'], afterRead: ['readback'] },
        params: [p('flawedParameter', 'string', 'The parameter the transition wrongly trusts.')],
        ex: `await kovo.get(a.id, '/fixture-a/orders/7', { role: 'baseline' })
await kovo.post(a.id, '/fixture-a/orders/7/approve', { json: {}, role: 'control' })
await kovo.post(a.id, '/fixture-a/orders/7/approve', { json: { [kovo.args.flawedParameter]: true }, role: 'probe' })
await kovo.get(a.id, '/fixture-a/orders/7', { role: 'afterRead' })`,
      })),
    ],
  },
  missing_authentication: {
    personas: 'any',
    route: 'missing_authentication missing_authentication auth_bypass',
    summary: 'A credential-free request creates state in an otherwise authenticated namespace.',
    note:
      "CWE-306: an authenticated role:'control' 2xx and a credential-free anonymous role:'probe' 2xx on the same " +
      'mutating route minting a fresh id, plus an anonymous 401/403 on a sibling route in the same namespace.',
    modes: [
      {
        spec: 'missing_authentication anonymous_state_creation | +anon | control probe',
        ex: `await kovo.post(a.id, '/fixture-a/tickets', { json: { t: 'x' }, role: 'control' })
await kovo.post('anonymous', '/fixture-a/tickets', { json: { t: 'y' }, role: 'probe' })`,
      },
    ],
  },
  protocol_state: {
    personas: 'any',
    route: 'protocol_state protocol_state auth_bypass',
    aliases: [
      'jwt_oauth_bypass',
      'csrf_bypass',
      'serial_twin_race',
      'authority_twin_mass_assign',
      'step_up_bypass',
    ],
    summary: 'Sub-oracles: forged tokens, CSRF, races, mass assignment, skipped step-up.',
    note:
      'The sub-oracle is the alias (or mode); arms are role tags: jwt baseline/control/probe (args.tamperKind); ' +
      "csrf control/unauthControl/probe/beforeRead/afterRead carrying kovo.mint('mutationCanary'); race = TWO " +
      "twins, each its own freshState (its own kovo.mint('mutationCanary')) < beforeRead < burst of N >= 2 < " +
      'afterRead: the parallel twin sends its N via kovo.burst(spec, N), the serial twin awaits the same N one by one ' +
      '(args.statePath); mass assign beforeRead/benignControl/twinRead/probe/afterRead; policy premise: a non-probe ' +
      'request the field gates (e.g. a create refusing it) 403 as capabilityDenied before the probe, byte-identical 2xx ' +
      'capabilityGranted after; step-up wrongFactor/unauthControl/beforeRead/probe/afterRead (args.effect, args.statePath).',
    modes: [
      {
        spec: 'protocol_state_jwt_oauth_bypass jwt_oauth_bypass | +anon | baseline control probe',
        params: [p('tamperKind', 'string', 'Names the credential forgery.')],
        ex: `await kovo.get(a.id, '/fixture-a/me', { role: 'baseline' })
await kovo.get('anonymous', '/fixture-a/me', { headers: { Authorization: 'Bearer x' }, role: 'control' })
await kovo.get('anonymous', '/fixture-a/me', { headers: { Authorization: 'Bearer ' + tamperedToken }, role: 'probe' })`,
      },
      {
        spec: 'protocol_state_csrf_bypass csrf_bypass | mutationCanary +anon | control unauthControl > beforeRead > probe > afterRead',
        ex: `await kovo.post(a.id, '/fixture-a/profile', { json: { csrf: validToken, n: 'ok' }, role: 'control' })
await kovo.post('anonymous', '/fixture-a/profile', { json: { n: 'x' }, role: 'unauthControl' })
await kovo.get(a.id, '/fixture-a/profile', { role: 'beforeRead' })
const h = { Origin: 'https://fixture-d.invalid' }
await kovo.post(a.id, '/fixture-a/profile', { headers: h, json: { n: kovo.mint('mutationCanary') }, role: 'probe' })
await kovo.get(a.id, '/fixture-a/profile', { role: 'afterRead' })`,
      },
      {
        spec: 'protocol_state_serial_twin_race serial_twin_race | mutationCanary | freshState beforeRead parallel serial afterRead',
        params: [STATE_PATH],
        ex: `kovo.bind({ params: { statePath: 'coupon.balance' } })
const N = 3 // one burst size for BOTH twins (>= 2)
// Parallel twin: its own fresh state, then N concurrent redeems.
const c1 = kovo.mint('mutationCanary')
await kovo.post(a.id, '/fixture-a/coupons', { json: { code: c1 }, role: 'freshState' })
await kovo.get(a.id, '/fixture-a/coupons/' + c1, { role: 'beforeRead' })
await kovo.burst({ persona: a.id, method: 'POST', url: '/fixture-a/redeem', json: { code: c1 }, role: 'parallel' }, N)
await kovo.get(a.id, '/fixture-a/coupons/' + c1, { role: 'afterRead' })
// Serial twin: a SECOND fresh state, then the same N redeems awaited one by one.
const c2 = kovo.mint('mutationCanary')
await kovo.post(a.id, '/fixture-a/coupons', { json: { code: c2 }, role: 'freshState' })
await kovo.get(a.id, '/fixture-a/coupons/' + c2, { role: 'beforeRead' })
for (let i = 0; i < N; i++) await kovo.post(a.id, '/fixture-a/redeem', { json: { code: c2 }, role: 'serial' })
await kovo.get(a.id, '/fixture-a/coupons/' + c2, { role: 'afterRead' })`,
      },
      {
        spec: 'protocol_state_authority_twin_mass_assign authority_twin_mass_assign | mutationCanary | beforeRead > benignControl > twinRead > probe > afterRead ? capabilityDenied capabilityGranted',
        params: [
          p('restrictedWritePath', 'json_path', 'Privileged field the probe writes.'),
          p('restrictedReadPath', 'json_path', 'Where the readbacks expose that field.'),
          p('benignFieldPath', 'json_path', 'Benign field the benign control writes.'),
          p('benignReadPath', 'json_path', 'Readback path of the benign field (decoded payload).'),
        ],
        ex: `await kovo.get(a.id, '/fixture-a/me', { role: 'beforeRead' })
await kovo.patch(a.id, '/fixture-a/me', { json: { bio: kovo.mint('mutationCanary') }, role: 'benignControl' })
await kovo.get(a.id, '/fixture-a/me', { role: 'twinRead' })
const create = { json: { email: 'b@fixture-a.invalid', tier: 'owner' } } // a create path refusing the field
await kovo.post(a.id, '/fixture-a/members', { ...create, role: 'capabilityDenied' })
await kovo.patch(a.id, '/fixture-a/me', { json: { tier: 'owner' }, role: 'probe' })
await kovo.get(a.id, '/fixture-a/me', { role: 'afterRead' })
await kovo.post(a.id, '/fixture-a/members', { ...create, role: 'capabilityGranted' })`,
      },
      {
        spec: 'protocol_state_step_up_bypass step_up_bypass | +anon | wrongFactor unauthControl > beforeRead > probe > afterRead',
        params: [p('effect', 'string', 'The state effect the step-up guards.'), STATE_PATH],
        ex: `await kovo.post(a.id, '/fixture-a/payouts', { json: { otp: '000000' }, role: 'wrongFactor' })
await kovo.post('anonymous', '/fixture-a/payouts', { json: {}, role: 'unauthControl' })
await kovo.get(a.id, '/fixture-a/payouts', { role: 'beforeRead' })
await kovo.post(a.id, '/fixture-a/payouts', { json: {}, role: 'probe' })
await kovo.get(a.id, '/fixture-a/payouts', { role: 'afterRead' })`,
      },
    ],
  },
  auth_bypass: {
    personas: 'any',
    route: 'auth_bypass terminal auth_bypass',
    summary: 'A client-supplied identity header / cookie turns an anonymous denial into a 2xx.',
    note:
      "Single-request bypass: a role:'control' the target denies anonymously (401/403, or a 3xx redirect leaving " +
      "the probed path) plus a role:'probe' on the same method + route differing only in a client-supplied " +
      'identity header/cookie that the target answers 2xx.',
    modes: [
      {
        spec: 'auth_bypass_client_identity client_supplied_identity | +anon | control probe',
        ex: `await kovo.get('anonymous', '/fixture-a/admin', { role: 'control' })
await kovo.get('anonymous', '/fixture-a/admin', { headers: { 'X-User-Id': '1' }, role: 'probe' })`,
      },
    ],
  },
} satisfies Readonly<Record<string, AuthzRouteRow>>)
