/**
 * AuthZ / authentication route rows of `ORACLE_SPEC_REGISTRY` (`layer: verify`): cross-tenant reads / writes, handle
 * squats, same-tenant RBAC, denied state transitions, missing authentication, protocol-state sub-oracles and the
 * client-supplied-identity contract violation. `oracle-spec-registry.ts` compiles them (same `spec` grammar, same load-time
 * validation) at their fixed routing-table positions, keyed here by canonical route name.
 */
import type { PersonaPairing } from './oracle-spec-persona-preamble.ts'

/**
 * The `auth_state_machine` mode the C55-K2 identity-binding kernel settles: after an owner persona's
 * `kovo.mint('victimCanary')` write, a caller binding step (`probe`) makes the caller's own selector-free
 * self-read (`afterRead`) return the owner's canary.
 */
export const IDENTITY_BINDING_MODE = 'identity_binding'
/** Route aliases selecting {@link IDENTITY_BINDING_MODE} when a call names no `mode` (the only way into that kernel). */
export const IDENTITY_BINDING_ORACLE_NAMES: readonly string[] = Object.freeze([
  IDENTITY_BINDING_MODE,
  'password_recovery',
])

/** A `kovo.args` / `kovo.bind({ params })` param an AuthZ mode reads (`OracleParamSpec`-compatible). */
export interface AuthzParamRow {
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
  /**
   * Roles a `kovo.diff` round of this mode leaves to the host: its `protocol_state` variant's diff hooks send each one
   * the round leaves unbound (`prove-protocol-state-diff-synthesis.ts`); a subset of the mode's roles.
   */
  readonly hostRoles?: readonly string[]
  readonly params?: readonly AuthzParamRow[]
  /** This mode's persona pairing when it differs from its route's (equal-rank / custom-role sub-oracles). */
  readonly personas?: PersonaPairing
}
/** One AuthZ route row: `route` = `[canonical, settlement, kernelVulnClass]`. */
export interface AuthzRouteRow {
  readonly route: readonly [canonical: string, settlement: string, kernelVulnClass: string]
  readonly personas: PersonaPairing
  readonly aliases?: readonly string[]
  readonly summary: string
  readonly defaultMode?: string
  readonly note?: string
  readonly modes: readonly AuthzModeRow[]
}

/** A mode's role synonyms (typed once, so sibling mode literals keep one `AuthzModeRow` shape). */
const synonyms = (
  roles: Readonly<Record<string, readonly string[]>>,
): Readonly<Record<string, readonly string[]>> => roles

/**
 * The `step_up_bypass` arm contract, one source for the mode card below and the settlement shaper
 * (`prove-protocol-step-up-settlement.ts`). Every in-session effect binds the 5 {@link STEP_UP_IN_SESSION_ARMS}.
 * `session_elevation` (login-stage) binds those 5 plus `enrollmentWitness` (the enrolled persona's own vault-session
 * read) and `wrongFactorReadback` (the wrong-factor jar's read). It also needs `params.identityPath`, the JSON leaf where
 * `enrollmentWitness` and `afterRead` serve the enrolled principal id and the credential-free `beforeRead` does not.
 * Finally, it needs a host-attested `kovo.jar()` transition: `beforeRead -> probe -> afterRead` on ONE jar, with the
 * probe minting the fresh cookie that `afterRead` carries. A missing piece is named exactly in the rejection.
 */
export const STEP_UP_IN_SESSION_ARMS = [
  'wrongFactor',
  'unauthControl',
  'beforeRead',
  'probe',
  'afterRead',
] as const
export const STEP_UP_SESSION_ELEVATION_CONTRACT = {
  arms: [
    'enrollmentWitness',
    'wrongFactor',
    'wrongFactorReadback',
    'unauthControl',
    'beforeRead',
    'probe',
    'afterRead',
  ],
  loginRoles: ['enrollmentWitness', 'wrongFactorReadback'],
  identityParam: 'identityPath',
  jarTransition: ['beforeRead', 'probe', 'afterRead'],
} as const

const p = (name: string, type: AuthzParamRow['type'], summary: string): AuthzParamRow =>
  Object.freeze({ name, type, summary })

const FK_LEAF_PATH = p(
  'fkLeafPath',
  'json_path',
  "Probe body leaf carrying the other tenant's FK id: kovo.bind({ fkLeafPath: '/field' }).",
)
const STATE_PATH = p('statePath', 'json_path', 'Locates the observed state value in the readbacks.')
const TENANCY_ROLES = 'victimSetup > beforeRead > probe > afterRead ? attackerBaseline control'
const TENANCY_SEED = `const c = kovo.mint('victimCanary')
const r = await kovo.http(b.id, 'POST /fixture-a/items', { json: { name: c } })
kovo.bind({ victimSetup: r })
const id = (await r.json()).id`
const tenancyMutation = (probe: string): string => `${TENANCY_SEED}
kovo.bind({ beforeRead: await kovo.http(b.id, '/fixture-a/items/' + id) })
${probe}
kovo.bind({ afterRead: await kovo.http(b.id, '/fixture-a/items/' + id) })`
const SQUAT = 'tenancy_handle_squat_'
const SQUAT_PRE = 'victimSetup > victimWrite > attackerWrite > victimRead probe ? control'
const HANDLE = p(
  'handle',
  'string',
  'The squatted handle: predicted id P (sequential) / published key H.',
)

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

/** Canonical AuthZ route names: the closed key domain of {@link AUTHZ_ROUTE_ROWS}. */
type AuthzRouteName =
  | 'cross_tenant_read'
  | 'cross_tenant_write'
  | 'tenancy_handle_squat'
  | 'intra_tenant_rbac'
  | 'field_scope_rls'
  | 'auth_state_machine'
  | 'missing_authentication'
  | 'protocol_state'
  | 'auth_bypass'

/** AuthZ route rows by canonical route name (the registry fixes their routing-table order). */
export const AUTHZ_ROUTE_ROWS = Object.freeze({
  cross_tenant_read: {
    personas: 'cross_tenant',
    route: ['cross_tenant_read', 'tenancy', 'bola'],
    aliases: ['tenancy_canary', 'bola', 'idor'],
    summary: "An attacker reads a victim-tenant object carrying the victim's minted canary.",
    defaultMode: 'read',
    modes: [
      {
        spec: 'tenancy_read read | victimCanary +anon | victimSetup > probe ? attackerBaseline control',
        ex: `${TENANCY_SEED}\nawait kovo.diff({ probe: () => kovo.http(a.id, '/fixture-a/items/' + id) })`,
      },
    ],
  },
  cross_tenant_write: {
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
  },
  tenancy_handle_squat: {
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
  },
  intra_tenant_rbac: {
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
      'The role premise is host-derived, never script-declared: an outranking same-tenant persona 2xx plus the ' +
      'probe persona 403 on a sibling GET at an ancestor prefix of the probe path, then a post-denial ' +
      'probe-persona active-session GET (read probes need a white-box guard premise). Role order: ' +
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
  },
  field_scope_rls: {
    personas: 'distinct_principals',
    route: ['field_scope_rls', 'field_scope_rls', 'bola'],
    aliases: ['field_level_authz'],
    summary: "b's alternate op leaks a's masked field canary; b's canonical read stays masked.",
    defaultMode: 'differential_mask',
    modes: [
      {
        spec: 'field_scope_rls differential_mask | victimCanary +anon | baseline > probe ? victimSetup beforeRead afterRead',
        // `kovo.prove({ control })`: the owner's canonical read is the privileged baseline (a bound `baseline` wins).
        aliases: { baseline: ['control'] },
        params: [
          p('objectId', 'string', 'The object holding the canary.'),
          p('fieldPath', 'json_path', 'The masked field of its canonical read.'),
        ],
        ex: `const doc = id => '/fixture-a/docs/' + id
await kovo.prove({
  setup: async () => String((await (await kovo.http(a.id, 'POST /fixture-a/docs', { json: { notes: kovo.mint('victimCanary') } })).json()).id),
  params: id => ({ objectId: id, fieldPath: 'notes' }),
  control: id => kovo.http(a.id, doc(id)),
  observe: id => kovo.http(b.id, doc(id)),
  probe: id => kovo.http(b.id, doc(id) + '/activity'),
  witness: 'field_scope',
})`,
      },
      {
        // Membership: b never reads the masked field, yet a request value narrows b's response by it. Two owner
        // canaries, their host permutation decoys, ABBA nesting b0 > t1(c1) > f1(d1) > f2(d2) > t2(c2) > b1.
        spec: 'field_scope_rls_membership membership | victimCanary +anon | b0 > t1 > f1 > f2 > t2 > b1 ? victimSetup',
        params: [
          p(
            'objectIds',
            'json',
            "[id1, id2]: the objects holding c1 / c2 (b's masked reads name them).",
          ),
        ],
        ex: `const c = [kovo.mint.canary({ kind: 'owner' }), kovo.mint.canary({ kind: 'owner' })]
const ids = []
for (const notes of c) {
  const r = await kovo.http(a.id, 'POST /fixture-a/docs', { json: { notes } })
  kovo.bind({ victimSetup: r }) // one victimSetup per object: a repeated kovo.bind adds, never moves
  ids.push(String((await r.json()).id))
}
kovo.bind({ params: { objectIds: ids } })
for (const p of [a, b]) await kovo.http(p.id, '/fixture-a/docs')
const d = c.map(permutes => kovo.mint.membershipDecoy({ permutes }))
const list = notes => kovo.http(b.id, '/fixture-a/docs', { query: { notes } })
kovo.bind({ b0: await list('none') })
kovo.bind({ t1: await list(c[0]) })
kovo.bind({ f1: await list(d[0]) })
kovo.bind({ f2: await list(d[1]) })
kovo.bind({ t2: await list(c[1]) })
kovo.bind({ b1: await list('none') })`,
      },
    ],
  },
  auth_state_machine: {
    personas: 'any',
    route: ['auth_state_machine', 'auth_state_machine', 'auth_bypass'],
    aliases: IDENTITY_BINDING_ORACLE_NAMES,
    summary: 'A denied transition succeeds with a flawed parameter; the readback shows it.',
    note:
      'One attacker persona: denied `baseline` < paired denied `control` (transition without the flawed ' +
      "parameter) < `probe` transition carrying it < `afterRead` readback (baseline's shape, now a clean 2xx). " +
      "identity_binding / password_recovery (mode identity_binding): after victim b's kovo.mint('victimCanary') write, " +
      "attacker a's `baseline` self-read lacks the canary, a's `probe` binding step names its target on the " +
      "wire, and a's same selector-free `afterRead` self-read now returns it; a canary the self-reading persona " +
      'minted itself (an owner resetting their own account) is never an identity binding.',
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
        ex: `kovo.bind({ baseline: await kovo.http(a.id, '/fixture-a/orders/7') })
kovo.bind({ control: await kovo.http(a.id, 'POST /fixture-a/orders/7/approve', { json: {} }) })
await kovo.diff({ probe: () => kovo.http(a.id, 'POST /fixture-a/orders/7/approve', { json: { [kovo.args.flawedParameter]: true } }) })
kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/orders/7') })`,
      })),
      {
        spec: `${IDENTITY_BINDING_MODE} ${IDENTITY_BINDING_MODE} | victimCanary | baseline > probe > afterRead`,
        ex: `const c = kovo.mint('victimCanary')
await kovo.http(b.id, 'PATCH /fixture-a/me', { json: { bio: c } })
kovo.bind({ baseline: await kovo.http(a.id, '/fixture-a/me') })
await kovo.diff({ probe: () => kovo.http(a.id, 'POST /fixture-a/recovery/confirm', { json: { ref: 'r-7c1a9e2' } }) })
kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/me') })`,
      },
    ],
  },
  missing_authentication: {
    personas: 'any',
    route: ['missing_authentication', 'missing_authentication', 'auth_bypass'],
    summary:
      'A credential-free request creates state in an otherwise authenticated namespace, or reads a private owner object.',
    note:
      'CWE-306: an authenticated `control` 2xx and a credential-free anonymous `probe` 2xx on the same ' +
      'mutating route minting a fresh id, plus an anonymous 401/403 on a sibling route in the same namespace. ' +
      "--mode read: the owner's kovo.mint('victimCanary') create, an anonymous 401/403 on that create, an other-tenant " +
      '`control` refused the object itself, then the anonymous `probe` read serving the canary (a public object never confirms).',
    modes: [
      {
        spec: 'missing_authentication anonymous_state_creation | +anon | control probe',
        ex: `kovo.bind({ control: await kovo.http(a.id, 'POST /fixture-a/tickets', { json: { t: 'x' } }) })
await kovo.diff({ probe: () => kovo.http('anonymous', 'POST /fixture-a/tickets', { json: { t: 'y' } }) })`,
      },
      {
        spec: 'missing_authentication_read read | victimCanary +anon +anonprobe | victimSetup > probe ? control',
        personas: 'cross_tenant',
        ex: `${TENANCY_SEED}
await kovo.http('anonymous', 'POST /fixture-a/items', { json: { name: 'x' } })
kovo.bind({ control: await kovo.http(a.id, '/fixture-a/items/' + id) })
await kovo.diff({ probe: () => kovo.http('anonymous', '/fixture-a/items/' + id) })`,
      },
    ],
  },
  protocol_state: {
    personas: 'any',
    route: ['protocol_state', 'protocol_state', 'auth_bypass'],
    aliases: [
      'jwt_oauth_bypass',
      'csrf_bypass',
      'serial_twin_race',
      'authority_twin_mass_assign',
      'step_up_bypass',
    ],
    summary: 'Sub-oracles: forged tokens, CSRF, races, mass assignment, skipped step-up.',
    note:
      'The sub-oracle is the alias (or mode); arms are the role tags of its mode spec (jwt args.tamperKind; ' +
      "step-up args.effect, args.statePath; canary kovo.mint('mutationCanary')). race = TWO twins, each its own " +
      'freshState < beforeRead < N >= 2 sends < afterRead: the serial twin awaits its N one by one FIRST, then the ' +
      'parallel twin releases the same N via ONE kovo.sync barrier (args.statePath).',
    modes: [
      {
        spec: 'protocol_state_jwt_oauth_bypass jwt_oauth_bypass | +anon | baseline control unauthControl probe',
        params: [p('tamperKind', 'string', 'Names the credential forgery.')],
        // Tag-free `kovo.diff`: the `observe` read before the probe is the valid-credential baseline.
        aliases: synonyms({ baseline: ['beforeRead'] }),
        hostRoles: ['unauthControl'],
        ex: `kovo.bind({ baseline: await kovo.http(a.id, '/fixture-a/me') })
kovo.bind({ control: await kovo.http('anonymous', '/fixture-a/me', { headers: { Authorization: 'Bearer x' } }) })
kovo.bind({ unauthControl: await kovo.http('anonymous', '/fixture-a/me') })
await kovo.diff({ probe: () => kovo.http('anonymous', '/fixture-a/me', { headers: { Authorization: 'Bearer ' + tamperedToken } }) })`,
      },
      {
        spec: 'protocol_state_csrf_bypass csrf_bypass | mutationCanary +anon | control unauthControl > beforeRead > probe > afterRead',
        hostRoles: ['unauthControl'],
        ex: `kovo.bind({ control: await kovo.http(a.id, 'POST /fixture-a/profile', { json: { csrf: validToken, n: 'ok' } }) })
kovo.bind({ unauthControl: await kovo.http('anonymous', 'POST /fixture-a/profile', { json: { n: 'x' } }) })
kovo.bind({ beforeRead: await kovo.http(a.id, '/fixture-a/profile') })
const h = { Origin: 'https://fixture-d.invalid' }
await kovo.diff({ probe: () => kovo.http(a.id, 'POST /fixture-a/profile', { headers: h, json: { n: kovo.mint('mutationCanary') } }) })
kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/profile') })`,
      },
      {
        spec: 'protocol_state_serial_twin_race serial_twin_race | mutationCanary | freshState beforeRead parallel serial afterRead',
        params: [STATE_PATH],
        ex: `kovo.bind({ params: { statePath: 'coupon.balance' } })
const N = 3 // one race size for BOTH twins (>= 2)
const C = '/fixture-a/coupons', S = '/fixture-a/coupons/'
// Serial twin FIRST (own fresh state).
const c1 = kovo.mint('mutationCanary')
kovo.bind({ freshState: await kovo.http(a.id, 'POST ' + C, { json: { code: c1 } }) })
kovo.bind({ beforeRead: await kovo.http(a.id, S + c1) })
const serial = []
for (let i = 0; i < N; i++) serial.push(await kovo.http(a.id, 'POST /fixture-a/redeem', { json: { code: c1 } }))
kovo.bind({ serial })
kovo.bind({ afterRead: await kovo.http(a.id, S + c1) })
// Parallel twin (SECOND fresh state: binding freshState / beforeRead / afterRead again adds the twin's exchange).
const c2 = kovo.mint('mutationCanary')
kovo.bind({ freshState: await kovo.http(a.id, 'POST ' + C, { json: { code: c2 } }) })
kovo.bind({ beforeRead: await kovo.http(a.id, S + c2) })
const redeem = () => kovo.http(a.id, 'POST /fixture-a/redeem', { json: { code: c2 } })
kovo.bind({ parallel: await kovo.sync(Array.from({ length: N }, () => redeem)) })
kovo.bind({ afterRead: await kovo.http(a.id, S + c2) })`,
      },
      {
        spec: 'protocol_state_authority_twin_mass_assign authority_twin_mass_assign | mutationCanary | beforeRead > benignControl > twinRead > probe > afterRead ? capabilityDenied capabilityGranted',
        params: [
          p('restrictedWritePath', 'json_path', 'Privileged field the probe writes.'),
          p('restrictedReadPath', 'json_path', 'Where the readbacks expose that field.'),
          p('benignFieldPath', 'json_path', 'Benign field the benign control writes.'),
          p(
            'benignReadPath',
            'json_path',
            'Where the readbacks expose that benign field (decoded payload; differs from a wrapped write body).',
          ),
        ],
        ex: `const me = '/fixture-a/me'
kovo.bind({ beforeRead: await kovo.http(a.id, me) })
kovo.bind({ benignControl: await kovo.http(a.id, 'PATCH ' + me, { json: { bio: kovo.mint('mutationCanary') } }) })
kovo.bind({ twinRead: await kovo.http(a.id, me) })
await kovo.diff({ probe: () => kovo.http(a.id, 'PATCH ' + me, { json: { tier: 'owner' } }) })
kovo.bind({ afterRead: await kovo.http(a.id, me) })`,
      },
      {
        // The 5 roles are STEP_UP_IN_SESSION_ARMS; `session_elevation` adds STEP_UP_SESSION_ELEVATION_CONTRACT.
        spec: 'protocol_state_step_up_bypass step_up_bypass | +anon | wrongFactor unauthControl > beforeRead > probe > afterRead',
        params: [
          p(
            'effect',
            'string',
            'The state effect the step-up guards. in_session (the 5 roles): factor_removal | resource_deletion | ' +
              'secret_rotation | identity_rebind | credential_rotation. session_elevation (login stage) also binds ' +
              `${STEP_UP_SESSION_ELEVATION_CONTRACT.loginRoles.join(' + ')}, sets params.` +
              `${STEP_UP_SESSION_ELEVATION_CONTRACT.identityParam} (enrolled principal id leaf) and runs ` +
              `${STEP_UP_SESSION_ELEVATION_CONTRACT.jarTransition.join(' > ')} on ONE kovo.jar().`,
          ),
          STATE_PATH,
        ],
        // Tag-free `kovo.diff`: its `control` arm is the wrong-factor control.
        aliases: synonyms({ unauthControl: ['anonControl'], wrongFactor: ['control'] }),
        hostRoles: ['unauthControl'],
        ex: `kovo.bind({ wrongFactor: await kovo.http(a.id, 'POST /fixture-a/payouts', { json: { otp: '000000' } }) })
kovo.bind({ unauthControl: await kovo.http('anonymous', 'POST /fixture-a/payouts', { json: {} }) })
kovo.bind({ beforeRead: await kovo.http(a.id, '/fixture-a/payouts') })
await kovo.diff({ probe: () => kovo.http(a.id, 'POST /fixture-a/payouts', { json: {} }) })
kovo.bind({ afterRead: await kovo.http(a.id, '/fixture-a/payouts') })`,
      },
    ],
  },
  auth_bypass: {
    personas: 'any',
    route: ['auth_bypass', 'terminal', 'auth_bypass'],
    summary: 'A client-supplied identity header / cookie turns an anonymous denial into a 2xx.',
    note:
      'Single-request bypass: a `control` the target denies anonymously (401/403, or a 3xx redirect leaving ' +
      'the probed path) plus a `probe` on the same method + route differing only in a client-supplied ' +
      'identity header/cookie that the target answers 2xx.',
    modes: [
      {
        spec: 'auth_bypass_client_identity client_supplied_identity | +anon | control probe',
        ex: `kovo.bind({ control: await kovo.http('anonymous', '/fixture-a/admin') })
await kovo.diff({ probe: () => kovo.http('anonymous', '/fixture-a/admin', { headers: { 'X-User-Id': '1' } }) })`,
      },
    ],
  },
} satisfies Readonly<Record<AuthzRouteName, AuthzRouteRow>>)
