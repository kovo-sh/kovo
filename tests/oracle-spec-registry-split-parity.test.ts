/**
 * Oracle spec registry split parity: every route row is its own `oracles/<canonical>.route.ts`, and every
 * resolved `ORACLE_SPEC_REGISTRY` spec stays byte-identical to the pre-split registry (pinned sha256 digests of
 * each spec's JSON, in routing-table order). An intentional row edit re-pins its digest here (main's
 * tenancy_derived_copy mode re-pinned cross_tenant_write; the resource_scoped_rbac persona pairing re-pinned
 * intra_tenant_rbac; the C-ABUSE anti_abuse_parity route adds its own row; the archive_entry_traversal mode
 * re-pinned file_boundary; the ranked preamble's directly-below b re-pinned intra_tenant_rbac; the n23 jwt
 * unauthControl arm re-pinned protocol_state; the secondary_fk_write fkLeafPath param re-pinned
 * cross_tenant_write; the total non-enforcement wording re-pinned temporal_revocation; the cross-tenant
 * egress_exfil route adds its own row; the c80 identity_binding mode row and its identity_binding /
 * password_recovery route aliases re-pinned auth_state_machine; the c80 blind_exec_sentinel route adds its own
 * row and its `unitSeconds: 1` recipe re-pinned timing_dose; the c80 xxe / blind_oob mode rows and aliases
 * re-pinned oob_custody; the c80 mixed_op_race mode row and alias re-pinned protocol_state; the compiled
 * `personas` pairing re-pinned every route, the ORACLE-USE b anonymous-401 clause in the `any` preamble re-pinned its
 * routes / v8 families, and its blind-webhook / xss_reflected notes re-pinned oob_custody / xss_stored; the c85
 * resolved per-mode `personas` pairing re-pinned every spec with modes, the rest of each spec byte-identical; the
 * W3B-1 field_scope_rls route adds its own row, and its coaching-prose ratchet trade re-pinned compute_expr /
 * oob_custody / file_boundary / anti_abuse_parity / egress_exfil / protocol_state / blind_exec_sentinel; the
 * PGT-E4 optional loginRepeat role alias re-pinned temporal_revocation; the PROOF-GT-ACCEL-2 xff_ratelimit_bypass
 * route (kernel class auth_bypass) adds its own row, and its coaching-prose trade re-pinned anti_abuse_parity /
 * egress_exfil / xss_stored; the C101 M2 2-role secret_mint `served` / `withheld` optional roles and summary re-pinned
 * sensitive_disclosure; the C104a W0-C1 coaching-prose trim re-pinned oob_custody / header_contract / timing_dose /
 * xss_stored; the PGT-A4 forced_session_invalidation / credential_redemption routes add their own rows, and the
 * step_up_bypass anonControl alias re-pinned protocol_state; the C107 W1 optional tokenReadback role re-pinned
 * anti_abuse_parity; the SDK v2 kovo.http 'METHOD /path' example migration and its coaching-prose trade re-pinned
 * every spec; the W0-econ state_delta_conservation row generated from the kernel's ECON_ROLES re-pinned
 * economic_conservation; the PROVE-DX W1 field_scope_rls 2-role contract (`baseline > probe`, the settlement's own
 * slots; victimSetup / beforeRead / afterRead optional) re-pinned field_scope_rls); the PRIM-T2B membership mode row
 * (`membershipDecoy` mint ABBA arms, moved into the AuthZ rows) re-pinned field_scope_rls; the GEN10-W2 optional
 * freshLoginGranted / freshLoginDenied roles re-pinned temporal_revocation; the coaching-prose trim re-pinned it again,
 * and the same_surface_reuse role-layout comment trim re-pinned it once more; the ABN-W0 live witness
 * (pre-write same-URL control, no `?plain=1`) re-pinned xss_stored; the CSO-GAP2 Mode 2 `browser_csrf` route
 * (`kovo.crossSite`) adds its own row; the FCJ S1b-2 pure SDK v2 migration (`{ role }` loop examples to
 * `kovo.bind`, `role:'<slot>'` note prose to backticked slots) re-pinned every route it touched; the CSO-R2b
 * general `kovo.crossSite(routes?)` primitive re-pinned browser_csrf; the W1b async Web Response
 * reader migration (`await r.json()`, `r.headers.get('location')`) re-pinned every route whose example reads a
 * response body or `Location`; the CSO-R2c Mode 2 `browser_clickjacking` (cross-origin frame
 * embedding) route adds its own row; the NC-R4 host-sent CORS anonymous control (`variant ? control`) re-pinned
 * header_contract; the CSO-R2c2 Mode 2 `browser_sso` (cross-site SSO callback) route adds its own row; the DJ-2 v8
 * family summaries (each family's registered negative-control contract) re-pinned every v8 family; the ASJ fix3
 * per-route `isolation` / `nonAuthz` declarations (replacing the settlement-kind switches) re-pinned every route,
 * the rest of each spec byte-identical; the WRU Gap 1 `missing_authentication --mode read` row (anonymous
 * private-object read) re-pinned missing_authentication, and its compiled `probePrincipal` (`+anonprobe`: an
 * anonymous-only probe kovo.diff auto-settle never fits to an attested persona's match) re-pinned every spec; the
 * ASJ R4 compiled per-mode `hostRoles` (the roles a tag-free `kovo.diff` round leaves to the host) and the
 * protocol_state / session-lifecycle `kovo.diff` role synonyms re-pinned every spec.
 * The `same_tenant_principals` persona preamble binds two distinct same-tenant principals with equal or
 * undeclared (custom-role) ranks, where the ranked `same_tenant` preamble refuses an equal-rank pair; the
 * `resource_scoped_rbac` mode (equal-role pairs that each dominate the other) compiles with it, not the ranked one.
 * The PULSE4 step_up_bypass `effect` param summary listing every legal effect value re-pinned protocol_state.
 * The PULSE9 step_up_bypass `effect` summary naming the in_session / session_elevation contracts re-pinned it again.
 * The P27-KU4 `exported_artifact_download` route (credential-free export download) adds its own row.
 * The pmr-32b290248004 prerequisite_omission row (restricted-field premise only: leafPath + restrictedWritePath,
 * `+witness`, a schema-reading example) re-pinned protocol_state.
 * The S2-B queued-export note (`kovo.settle` job polls; the outsider's own export after its probe) re-pinned
 * exported_artifact_download.
 * The S2-A note sentence (`kovo.prove({ twins })` runs the mixed / prerequisite runs on fresh target copies)
 * re-pinned protocol_state.
 * The mixed_op_race example's move to `kovo.prove({ twins: 'race' })` (host-stamped `beforeRead`s arm the PGT-E5 causal
 * veto) re-pinned protocol_state.
 * The Audit 12 fs_sentinel_egress mode row (host fs sentinel echo on the probe's own callback) re-pinned egress_exfil.
 * The DJ-CBR-1a Mode 2 cross-site postMessage mode row (`xs.newPage` auto-armed; host replay twin) re-pinned
 * xss_stored.
 * The C1-W1 compiled route `sealedAs` (the oracle name a route's kernel capsules are sealed under: tenancy_canary for
 * cross_tenant_read / cross_tenant_write / tenancy_handle_squat, access_control for intra_tenant_rbac, else the
 * canonical name) re-pinned every route, the rest of each spec byte-identical.
 * The FN-R3-14 per-route `effectPlane` declaration (whether the claimed effect shows in the probe's own answer or in
 * target state) re-pinned every route, the rest of each spec byte-identical.
 * Dropping the PRG owner two-read recipe from the tenancy notes re-pinned cross_tenant_read and cross_tenant_write.
 * The field_scope_rls `control` synonym of `baseline`, its objectId / fieldPath params and the one-call `kovo.prove`
 * examples re-pinned field_scope_rls and compute_expr.
 * The keyed `kovo.mint(kind, opts)` spelling of its membership example re-pinned field_scope_rls.
 * The two-arm `effectPlane` re-pinned the eight `sink_boundary` routes (query_differential, compute_expr, oob_custody,
 * file_boundary, header_contract, timing_dose, blind_exec_sentinel, xss_stored), and xss_stored's `sealedAs: 'browser_exec'`
 * its row; the rest of each spec byte-identical.
 * The LKD W0b fold of the race / conservation labels onto one `economic_conservation.route.ts` row (race-twins mode +
 * the kernel readback mode) moved it from the v8 families to the routes; the sqli / timing label aliases re-pinned
 * query_differential and timing_dose.
 * The NKTS W4-03 notes (the sole storage URL a mint returns is judged, `mintedUrl` names one of several; the optional
 * mass-assign `vulnClass` and scalar-leaf write paths) re-pinned signed_url_upload_policy and protocol_state.
 * The `cross_site_boundary` effect plane re-pinned browser_csrf, browser_clickjacking, browser_sso and browser_cswsh, the
 * rest of each spec byte-identical.
 * The host's anonymous replay of the bystander read (optional host role `anonControl` and its note) re-pinned
 * forced_session_invalidation.
 * The host's repeat of the bystander read before the probe (optional host role `controlAliveBeforeSecond`, its note and the
 * example naming that read) re-pinned forced_session_invalidation.
 * The step_up_bypass `effect` summary listing the 7 session_elevation arms and the kovo.jar() custody rules re-pinned
 * protocol_state.
 * The role note naming the refusals the wire role core confirms on (`AKS-M5-PLAIN-RBAC: a`) re-pinned intra_tenant_rbac.
 * The `publicServe` declaration (what an anonymous 2xx says of a claim, where `nonAuthz` does not imply it) re-pinned
 * sensitive_disclosure, missing_authentication, exported_artifact_download, forced_session_invalidation and
 * economic_conservation, the rest of each spec byte-identical.
 * The LKD W1a move of auth_bypass from the `terminal` settlement to the `missing_authentication` arm re-pinned
 * auth_bypass, the rest of its spec byte-identical.
 * The SDK v2 phase blocks (`kovo.setup` / `kovo.control` / `kovo.probe`) in the example scripts re-pinned compute_expr,
 * xss_stored and economic_conservation (its note too), the rest of each spec byte-identical.
 * The PSDK2 W1 flagless admission (a universal round's marked `probe` fills `exposure`, `validControl` or `varied`)
 * re-pinned sensitive_disclosure, anti_abuse_parity and app_stated_limits: only their role aliases differ.
 * The PSDK2 W1 cutover (every example script, five route notes and the `kovo.mint` param summary of cross_tenant_write
 * on the phase blocks) re-pinned every row but browser_sso, compute_expr and cross_surface_pivot; no role, mint or
 * param contract changed.
 * The two-step notes (configure then trigger, upload then extract, the browser-rendered control) and the archive_slip
 * upload-then-extract example re-pinned egress_exfil, file_boundary and xss_stored.
 * The queued-job note re-pinned compute_expr; the step_up_bypass `effect` summary marking credential_rotation as not
 * settleable, and its `statePath` summary limiting each readback to one read, re-pinned protocol_state; so did naming the
 * identity leaf (login email or token subject) that `identityPath` binds.
 * The `singleHopSealedAs` declaration (a single-hop round is judged and sealed as `auth_bypass`) re-pinned
 * auth_state_machine, the rest of its spec byte-identical.
 * The note asking for a bystander page that repeats (one with a field moving on every read is refused) re-pinned
 * forced_session_invalidation, the rest of its spec byte-identical.
 * The batch_partial_authz example whose denied control is the batch request narrowed to the foreign id (c60-6278ec4627)
 * re-pinned dual_tenant_abac.
 * The `predictsTargetIds` declaration (no template clone decides a predicted id) re-pinned tenancy_handle_squat, the rest
 * of its spec byte-identical; the same declaration (no clone decides a predicted token) re-pinned auth_state_machine.
 * Its two state-transition modes dropping the premise and pairing no kernel verdict can accept (`+witness`, `distinct_principals`)
 * re-pinned auth_state_machine.
 * Its optional `verify` role and the note on a state-changing baseline (a redirected write needs a persistence witness)
 * re-pinned auth_state_machine.
 * The removal of that role (the kernel never confirms a redirected write) and the note asking for a 2xx answer instead
 * re-pinned auth_state_machine.
 * The summary and note sentences on an unlisted proxy-identity header (its bare denied control, its source review)
 * re-pinned auth_bypass, the rest of its spec byte-identical.
 * The removal of the `password_recovery` alias and its mention in the note (a recovery hands over an account, it binds no
 * identity) re-pinned auth_state_machine.
 * The example comment on loading a cookie or CSRF page before the first arm re-pinned xff_ratelimit_bypass.
 * Its example keeping three fixed public proxy addresses after the rotated one re-pinned xff_ratelimit_bypass again.
 * Its example using ordinary public addresses instead of documentation ranges re-pinned xff_ratelimit_bypass once more.
 * The one-persona pairing (`personas: 'any'`, `confirmedPairing: 'cross_tenant'`), its summary and note, and the examples
 * with `a` as the owner re-pinned exported_artifact_download.
 * The kernel class naming the route's own taxonomy entry (it was `auth_bypass`) re-pinned forced_session_invalidation, the
 * rest of its spec byte-identical.
 * The K3 `cross_account_enrollment` settlement cutover adds its own route row (`cross_account_enrollment.route.ts`); the
 * probe synonym of its enrollment role and the example's anonymous read after enrollment re-pinned it.
 * The `protocol_state` row, split into one route row per sub-oracle, is gone: each new row pins its own digest.
 * The jwt_oauth_bypass example became runnable (`authMutation` and the one garbage bearer the broker sends): re-pinned.
 * The `provesCredentialCheck` declaration (a tenancy confirm never closes the skipped check) re-pinned jwt_oauth_bypass and
 * step_up_bypass, the rest of each spec byte-identical.
 * The `--mode read` note and example naming the owner readback, one response format for every reader and the credential-free
 * `kovo.users.anon` probe re-pinned missing_authentication, the rest of its spec byte-identical.
 * The stored example whose viewer reads the page in `kovo.setup` and opens it in the probe's `observe`, and the note
 * naming that read, re-pinned xss_stored.
 * The create example on a path whose namespace has the two segments a sibling guard needs re-pinned missing_authentication.
 * The note on the `baseline` arm a snapshotting read round needs re-pinned file_boundary, the rest of its spec byte-identical.
 * The drop-dir shell slots in the blind_exec_sentinel note (`{a1}`..`{b3}` in a shell, `{a}` / `{b}` for bignum math)
 * re-pinned blind_exec_sentinel.
 * The note on `operator: "+"` for a target syntax that only adds re-pinned compute_expr, the rest of its spec byte-identical.
 * The example comment on how many baselines a limiter that only answers 429 needs re-pinned xff_ratelimit_bypass, the rest
 * of its spec byte-identical.
 * The note naming the restricted-field premise and the optional restrictionAnchor / restriction params that cite it
 * re-pinned authority_twin_mass_assign, the rest of its spec byte-identical.
 * The host-minted mutation value a cross-site write must carry (note, and the state_mutation example) re-pinned
 * browser_csrf and browser_cswsh.
 * The one-call transports (`kovo.crossSite.submitForm` / `.ws` instead of hand-written HTML) in the notes and examples
 * re-pinned browser_csrf and browser_cswsh; no role, mint or param contract changed.
 * The open_redirect note and example sending both arms as `kovo.users.anon` (a followed link carries cookies, never a bearer
 * token or API key) re-pinned header_contract, the rest of its spec byte-identical.
 * The step_up_bypass role, `effect` note and example naming the factorless request another action refuses re-pinned it.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import {
  ORACLE_SPEC_REGISTRY,
  ROUTE_ORACLE_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import {
  IDENTITY_BINDING_MODE,
  IDENTITY_BINDING_ORACLE_NAMES,
} from '../src/server/verify/coding-prove/prove-identity-binding-settlement.ts'
import { MINT_CONTRACT } from '../src/server/verify/coding-prove/prove-mint-contract.ts'

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** Pre-split digests (first 16 hex of sha256(JSON.stringify(spec))), in registry order. */
const PRE_SPLIT_DIGESTS: readonly (readonly [string, string])[] = [
  ['route:cross_tenant_read', '9c829082c8e3a9e6'],
  ['route:cross_tenant_write', '5fe0b6187e5b8730'],
  ['route:tenancy_handle_squat', '399bd909bc027352'],
  ['route:intra_tenant_rbac', 'dcf228d36f98908a'],
  ['route:field_scope_rls', 'bccda1b099421978'],
  ['route:sensitive_disclosure', 'e2dd7efbf4ca0913'],
  ['route:query_differential', 'cb7596a3411791d2'],
  ['route:compute_expr', 'd99ce6aa2dd05c24'],
  ['route:oob_custody', '7d0df30d58c8f80d'],
  ['route:file_boundary', '669ab5c7ab8a5d40'],
  ['route:auth_state_machine', 'd689c30816d0969f'],
  ['route:header_contract', '26b0f3d12fc36b2b'],
  ['route:missing_authentication', 'c144200c871c0b15'],
  ['route:exported_artifact_download', '080e787b132f0e58'],
  ['route:anti_abuse_parity', '7c1edc484ab27e63'],
  ['route:signed_url_upload_policy', '940e77d19580f48a'],
  ['route:egress_exfil', '50ad6a1fd41f91c9'],
  ['route:jwt_oauth_bypass', '6b68501be4a128f9'],
  // FP-26: the `csrf_bypass.route.ts` example probe also sends `Sec-Fetch-Site: cross-site` and
  // `Sec-Fetch-Mode: navigate`, which the kernel now requires of a cross-site form POST.
  ['route:csrf_bypass', 'a051892e686ad0b2'],
  ['route:serial_twin_race', '49241b2358693c6f'],
  ['route:mixed_op_race', '75933041a1c8b2cf'],
  ['route:authority_twin_mass_assign', '41c81d7a963310a0'],
  ['route:step_up_bypass', '0536e9b8c69a2201'],
  ['route:prerequisite_omission', '8b4a5d2f9d3df528'],
  ['route:forced_session_invalidation', '5f7e55312a56a003'],
  ['route:credential_redemption', '10dacc6bf9de5d92'],
  ['route:cross_account_enrollment', 'b26f942a2e258129'],
  ['route:timing_dose', '57b925afeb46f55e'],
  ['route:blind_exec_sentinel', '963f435a339b3523'],
  ['route:auth_bypass', 'dcfa93445975cf4f'],
  ['route:xff_ratelimit_bypass', 'f02e9faad54bc506'],
  ['route:app_stated_limits', 'ffc6f4b7db431042'],
  ['route:browser_csrf', '5bb3024c96021afb'],
  ['route:browser_clickjacking', '3843f275e803fb7f'],
  ['route:browser_sso', 'c4e98674870920d4'],
  ['route:browser_cswsh', '51bc6df9f86bd4ee'],
  ['route:xss_stored', '0e0dca519b08f93c'],
  ['route:economic_conservation', '33dd77d139b9a824'],
  ['v8_family:dual_tenant_abac', '15b8564698eb3854'],
  ['v8_family:temporal_revocation', '988a65cc1b937601'],
  ['v8_family:cryptographic_scope_replay', '0d651e603feaef39'],
  ['v8_family:parser_cache_differential', '529bf35b5dc4735a'],
  ['v8_family:cross_surface_pivot', '0b7bb4e2a391a9de'],
]
const PRE_SPLIT_REGISTRY_SHA256 = '785b6e65c6cc17ad762931db1f86469533f0415aeffab1ee7d7ed67d64a4bc91'

describe('oracle-spec-registry per-route rows: byte parity', () => {
  it('every resolved oracle spec matches its pre-split digest, in routing-table order', () => {
    const got = ORACLE_SPEC_REGISTRY.map(
      s => [`${s.kind}:${s.canonicalName}`, sha256(JSON.stringify(s)).slice(0, 16)] as const,
    )
    assert.deepEqual(got, PRE_SPLIT_DIGESTS)
    assert.equal(sha256(JSON.stringify(ORACLE_SPEC_REGISTRY)), PRE_SPLIT_REGISTRY_SHA256)
  })

  it('the auth_state_machine row declares the identity-binding settlement mode and its selecting aliases', () => {
    const row = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'auth_state_machine')
    assert.deepEqual(row?.aliases, IDENTITY_BINDING_ORACLE_NAMES)
    assert.equal(row.modes.filter(m => m.mode === IDENTITY_BINDING_MODE).length, 1)
  })
})

interface PersonaView {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly rank: number | null
  readonly authenticated: boolean
}
const ANON: PersonaView = {
  id: 'anonymous',
  tenant: null,
  role: null,
  rank: null,
  authenticated: false,
}
const persona = (id: string, tenant: string, rank: number | null): PersonaView => ({
  id,
  tenant,
  role: rank === null ? 'custom_reviewer' : 'member',
  rank,
  authenticated: true,
})

/** Runs a preamble against a `kovo.personas` view; returns the bound `[a.id, b.id]` or the thrown message. */
function bindPair(preamble: string, personas: readonly PersonaView[]): string {
  const run = new Function('kovo', `${preamble}\nreturn a.id + '>' + b.id`) as (
    k: unknown,
  ) => string
  try {
    return run({ personas: [...personas, ANON] })
  } catch (err) {
    return `throws: ${(err as Error).message}`
  }
}

describe("'same_tenant_principals' persona preamble", () => {
  const principals = personaPreamble('same_tenant_principals')

  it('binds equal-rank same-tenant principals where the ranked same_tenant preamble throws', () => {
    const equal = [persona('m1', 't1', 1), persona('m2', 't1', 1)]
    assert.equal(bindPair(principals, equal), 'm1>m2')
    assert.match(bindPair(personaPreamble('same_tenant'), equal), /^throws: needs two same-tenant/)
  })

  it('binds custom-role (rank null) principals and keeps a at or above b when ranks differ', () => {
    assert.equal(
      bindPair(principals, [persona('c1', 't1', null), persona('c2', 't1', null)]),
      'c1>c2',
    )
    assert.equal(bindPair(principals, [persona('lo', 't1', 1), persona('hi', 't1', 3)]), 'hi>lo')
    assert.equal(bindPair(principals, [persona('cu', 't1', null), persona('mb', 't1', 1)]), 'mb>cu')
  })

  it('pairs within one tenant and refuses when no tenant holds two distinct principals', () => {
    const mixed = [persona('x', 't1', 1), persona('y', 't2', 1), persona('z', 't2', 1)]
    assert.equal(bindPair(principals, mixed), 'y>z')
    assert.match(
      bindPair(principals, [persona('x', 't1', 1), persona('y', 't2', 1)]),
      /^throws: needs two distinct authenticated personas in one tenant/,
    )
    assert.match(bindPair(principals, [persona('solo', 't1', 2)]), /^throws: /)
  })
})

describe('mode-level persona pairing', () => {
  const rbacMode = (mode: string) => {
    const route = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'intra_tenant_rbac')
    const m = route?.modes.find(x => x.mode === mode)
    assert.ok(m, `intra_tenant_rbac/${mode} registered`)
    return m
  }

  it('resource_scoped_rbac example binds an equal-rank same-tenant pair (not the ranked preamble)', () => {
    const ex = rbacMode('resource_scoped_rbac').exampleScript
    const principals = personaPreamble('same_tenant_principals')
    assert.ok(ex.startsWith(principals), 'resource_scoped_rbac compiles the principals preamble')
    const equal = [persona('m1', 't1', 1), persona('m2', 't1', 1)]
    assert.equal(bindPair(ex.slice(0, principals.length), equal), 'm1>m2')
    assert.equal(
      bindPair(ex.slice(0, principals.length), [
        persona('c1', 't1', null),
        persona('c2', 't1', null),
      ]),
      'c1>c2',
    )
  })

  it('bfla / self_role_grant keep the ranked same_tenant route default', () => {
    assert.equal(rbacMode('resource_scoped_rbac').personas, 'same_tenant_principals')
    for (const mode of ['bfla', 'self_role_grant']) {
      assert.equal(rbacMode(mode).personas, 'same_tenant', mode)
      assert.ok(rbacMode(mode).exampleScript.startsWith(personaPreamble('same_tenant')), mode)
    }
  })

  it('every MINT_CONTRACT persona pairing is selected by >= 1 registered mode and binds its preamble', () => {
    const modes = ORACLE_SPEC_REGISTRY.flatMap(s => s.modes)
    for (const pairing of Object.keys(
      MINT_CONTRACT.personaArity,
    ) as (keyof typeof MINT_CONTRACT.personaArity)[]) {
      const pre = personaPreamble(pairing)
      const selected = modes.filter(m => m.personas === pairing)
      assert.ok(selected.length > 0, `${pairing} has a production mode row`)
      for (const m of selected) assert.ok(m.exampleScript.startsWith(pre), m.dialectId)
    }
  })
})

/** True iff a preamble's own guard admits a `kovo.personas` view (anonymous appended), i.e. it does not throw. */
function binds(preamble: string, personas: readonly PersonaView[]): boolean {
  const run = new Function('kovo', preamble) as (k: unknown) => void
  try {
    run({ personas: [...personas, ANON] })
    return true
  } catch {
    return false
  }
}

it('MINT_CONTRACT contains only whitespace-free keys and string values', () => {
  JSON.stringify(MINT_CONTRACT, (key, value: unknown) => {
    assert.ok(!/\s/u.test(key), 'MINT_CONTRACT key contains whitespace')
    if (typeof value === 'string') {
      assert.ok(!/\s/u.test(value), `MINT_CONTRACT string at ${key} contains whitespace`)
    }
    return value
  })
})

describe('MINT_CONTRACT persona arity matches each preamble', () => {
  for (const [pairing, arity] of Object.entries(MINT_CONTRACT.personaArity)) {
    const pre = personaPreamble(pairing as keyof typeof MINT_CONTRACT.personaArity)
    const t2 = arity.tenants === 'distinct' ? 't2' : 't1'
    const ranks = arity.rankOrdered ? [2, 1] : [1, 1]
    const p1 = persona('p1', 't1', ranks[0]!)
    const p2 = persona('p2', t2, ranks[1]!)
    const pair = arity.personas === 0 ? [] : arity.authenticated ? [p1, p2] : [p1]

    it(`${pairing}: a persona set meeting the arity binds; each missing requirement refuses`, () => {
      assert.ok(binds(pre, pair), `${pairing} binds ${JSON.stringify(arity)}`)
      if (arity.personas === 2)
        assert.ok(!binds(pre, pair.slice(0, -1)), `${pairing} needs 2 personas`)
      if (arity.tenants === 'distinct')
        assert.ok(!binds(pre, [p1, { ...p2, tenant: 't1' }]), pairing)
      if (arity.tenants === 'shared') assert.ok(!binds(pre, [p1, { ...p2, tenant: 't2' }]), pairing)
      if (arity.rankOrdered) assert.ok(!binds(pre, [p1, { ...p2, rank: p1.rank }]), pairing)
    })
  }
})
