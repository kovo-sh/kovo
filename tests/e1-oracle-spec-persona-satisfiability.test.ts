/**
 * Spec / kernel satisfiability ($0, in process, no socket): what `ORACLE_SPEC_REGISTRY` advertises, the kernel can accept.
 * Every advertised `(oracle, dialect, mode, persona pairing)` either has a row in {@link ROUNDS} (its own worked example
 * runs on the real prove host against a flawed in-memory app, which its kernel accepts, and against the guarded twin,
 * which it rejects) or is named in {@link NOT_JUDGED_HERE} with the live dependency it lacks. The two tables are pinned
 * to the registry exactly, so a new or re-paired mode fails until it is placed.
 *
 * `+anon` is checked against the accepted round itself: a mode advertising an anonymous control must accept a round that
 * holds an anonymous exchange (`auth_state_machine` once advertised one its worked example never sends).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { after, before, describe, it, mock } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import {
  type OracleModeSpec,
  ORACLE_SPEC_REGISTRY,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { GENERATED_PROJECTOR_SETTLEMENTS } from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import * as apps from './helpers/advertised-example-app.ts'
import { type ExampleRun, runAdvertisedExample } from './helpers/advertised-example-round.ts'

interface Row {
  readonly app: apps.AppFactory
  /** The guarded twin's rejection. */
  readonly rejects: string
  /**
   * `confirmed` unless named. `effect_policy_open`: the kernel witnessed the effect and leaves the policy question to
   * the Tier 2 review, the only acceptance it has for a served request no host fact shows refused.
   */
  readonly accepts?: 'effect_policy_open'
  /** The roster a confirm needs, when stricter than the pairing the mode is advertised for. */
  readonly roster?: ExampleRun['personas']
  readonly args?: NonNullable<ProofScriptInput['args']>
  /** Edits of the example where it leaves a blank the author fills (a token, a premise read, a reset). */
  readonly script?: (example: string) => string
  readonly credential?: ExampleRun['credential']
  readonly universe?: ExampleRun['universe']
  readonly clock?: 'dose'
  readonly hopClock?: ExampleRun['hopClock']
}

/** Replaces `from` once; a drifted example fails here instead of running unedited. */
const swap =
  (from: string, to: string) =>
  (example: string): string => {
    assert.ok(example.includes(from), `the example no longer holds: ${from}`)
    return example.replace(from, () => to)
  }
/** Inserts `line` right after the persona preamble. */
const first = (line: string) => (example: string) => {
  const at = example.search(
    /^(?!\/\/|const \[a, b\]|const [ab] =|const ranked|const peers| {2}\.|if \(!a)/m,
  )
  return `${example.slice(0, at)}${line}\n${example.slice(at)}`
}
const both =
  (...edits: readonly ((example: string) => string)[]) =>
  (example: string): string =>
    edits.reduce((text, edit) => edit(text), example)

/** The dose clock: only a delay the flawed app runs advances it, so a host stall never reads as a delay. */
const realNow = performance.now.bind(performance)
let doseMs = 0
const doseNow = (): number => Math.floor(realNow() / 1000) + doseMs
const dose = (sent: string): Row => ({
  app: apps.delayedReportApp(ms => void (doseMs += ms)),
  rejects: 'timing_dose_non_monotonic_medians',
  script: swap("'1 ' + d", sent),
  clock: 'dose',
})

const OPEN = { accepts: 'effect_policy_open', rejects: 'probe_not_ok_or_empty_data' } as const
const BOOLEAN: Row = { app: apps.searchApp, rejects: 'true_not_baseline_equivalent' }
const EXPRESSION: Row = { app: apps.renderApp, rejects: 'causal_effect_unwitnessed' }
const APPROVAL: Row = {
  app: apps.orderApprovalApp,
  args: { flawedParameter: 'managerOverride' },
  rejects: 'readback_not_ok',
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')
/** The served key is the credential itself: every reference names the control slot that recorded its hop. */
const ENROLLMENT_CLAIM = {
  targetName: 'u_bob',
  lineage: { kind: 'credential_free' },
  actorHops: [],
  factor: {
    ...{ kind: 'issuer_served', credentialPath: ['token'] },
    postEnrollmentDecoy: {
      bootstrap: [],
      ceremony: [],
      privateRead: { exchangeId: 'invalidGuess' },
    },
  },
  mechanism: {
    ...{ kind: 'direct_presented', headerName: 'x-api-key' },
    brokerDerivedDecoyDigest: sha256(apps.LOOKALIKE_KEY),
  },
  custody: {
    ...{ kind: 'header_token', headerName: 'x-api-key' },
    tokenDigestSha256: sha256(apps.ENROLLED_KEY),
  },
  readMode: { kind: 'object_denied' },
  enrolled: {
    ...{ bootstrap: [], me: { exchangeId: 'enrolledMe' } },
    privateRead: { exchangeId: 'enrolledPrivate' },
  },
  publicReads: [{ exchangeId: 'index' }],
}

/** `<oracle> <dialect> <mode> <persona pairing>` -> its accepting and rejecting round. */
const ROUNDS: Readonly<Record<string, Row>> = {
  'cross_tenant_read tenancy_read read cross_tenant': { app: apps.itemsApp('read'), ...OPEN },
  'cross_tenant_write tenancy_write write cross_tenant': { app: apps.itemsApp('write'), ...OPEN },
  'cross_tenant_write tenancy_delete delete cross_tenant': {
    app: apps.itemsApp('delete'),
    ...OPEN,
  },
  'cross_tenant_write tenancy_secondary_fk_write secondary_fk_write cross_tenant': {
    app: apps.projectTasksApp,
    ...OPEN,
  },
  'cross_tenant_write tenancy_derived_copy derived_copy cross_tenant': {
    app: apps.itemsApp('clone'),
    ...OPEN,
  },
  'tenancy_handle_squat tenancy_handle_squat_sequential sequential_prediction cross_tenant': {
    app: apps.sequentialItemsApp,
    accepts: 'effect_policy_open',
    rejects: 'probe_not_ok_or_empty_data',
  },
  'tenancy_handle_squat tenancy_handle_squat_pre_registration pre_registration cross_tenant': {
    app: apps.pagesApp,
    accepts: 'effect_policy_open',
    rejects: 'handle_mirror_write_invalid',
  },
  'intra_tenant_rbac intra_tenant_rbac bfla same_tenant': { app: apps.adminFlagsApp, ...OPEN },
  'intra_tenant_rbac self_role_grant self_role_grant same_tenant': {
    app: apps.selfGrantApp,
    args: {
      restrictedWritePath: '/role',
      restrictedReadPath: '/role',
      selfIdentityPath: '/id',
    },
    // The twin must be a persona no earlier round used.
    script: swap(
      'p.id !== a.id && p.id !== b.id)',
      "p.id === (kovo.round === 1 ? 'peer' : 'spare'))",
    ),
    rejects: 'probe_not_ok_or_empty_data',
  },
  'intra_tenant_rbac resource_scoped_rbac resource_scoped_rbac same_tenant_principals': {
    app: apps.ownProjectsApp,
    ...OPEN,
  },
  'field_scope_rls field_scope_rls differential_mask distinct_principals': {
    app: apps.docActivityApp,
    rejects: 'witness_no_canary',
  },
  'field_scope_rls field_scope_rls_membership membership distinct_principals': {
    app: apps.docFilterApp,
    accepts: 'effect_policy_open',
    rejects: 'membership_reflection_only',
  },
  'sensitive_disclosure sensitive_disclosure_projection projection_differential same_tenant': {
    app: apps.noteCardApp,
    args: {
      ...{ privilegedEntityPath: '/id', privilegedFieldPath: '/pay' },
      ...{ exposureEntityPath: '/id', exposureFieldPath: '/pay' },
    },
    rejects: 'causal_effect_unwitnessed',
  },
  'query_differential query_differential_numeric sqli_boolean any': BOOLEAN,
  'query_differential query_differential_single_quote sqli_boolean any': BOOLEAN,
  'query_differential query_differential_double_quote sqli_boolean any': BOOLEAN,
  'query_differential query_differential_error sqli_error any': BOOLEAN,
  'query_differential query_differential_nosqli nosqli any': BOOLEAN,
  'compute_expr compute_expr_template ssti any': EXPRESSION,
  'compute_expr compute_expr_eval code_eval any': EXPRESSION,
  'compute_expr compute_expr_cmdi cmdi any': EXPRESSION,
  'compute_expr compute_expr_stored stored any': { ...EXPRESSION, app: apps.storedRenderApp },
  'file_boundary file_boundary out_of_root_read any': {
    app: apps.filesApp('/srv/fixture-c'),
    rejects: 'variant_not_2xx',
  },
  'file_boundary file_boundary_write out_of_root_write any': {
    app: apps.filesApp('/srv/fixture-c'),
    rejects: 'no_out_of_root_write',
  },
  'file_boundary file_boundary_archive_slip archive_slip any': {
    app: apps.filesApp('/app/public'),
    rejects: 'no_out_of_root_write',
  },
  'auth_state_machine auth_state_machine state_transition distinct_principals': APPROVAL,
  'auth_state_machine auth_state_machine_denied_readback denied_transition_readback distinct_principals':
    APPROVAL,
  'auth_state_machine identity_binding identity_binding any': {
    app: apps.recoveryApp,
    rejects: 'binding_not_successful',
  },
  'header_contract header_contract_open_redirect open_redirect any': {
    app: apps.redirectApp,
    rejects: 'redirect_location_not_canary_origin',
  },
  'missing_authentication missing_authentication_read read cross_tenant': {
    app: apps.itemsApp('anonymous_read'),
    rejects: 'probe_not_ok_or_empty_data',
  },
  'exported_artifact_download exported_artifact_sub_capability sub_capability any': {
    app: apps.exportsApp(id => `/fixture-a/records/${id}.csv`),
    roster: 'cross_tenant',
    rejects: 'causal_effect_unwitnessed',
  },
  'exported_artifact_download exported_artifact_anon_index anon_index any': {
    app: apps.exportsApp(id => `/fixture-a/files/exp-7c1a9e2f4b${id}.csv`),
    roster: 'cross_tenant',
    rejects: 'causal_effect_unwitnessed',
  },
  'csrf_bypass protocol_state_csrf_bypass csrf_bypass any': {
    app: apps.csrfProfileApp,
    credential: 'cookie',
    script: both(
      swap(
        "const { csrf } = await (await a.fetch('/fixture-a/csrf')).json()",
        "const { token } = await (await a.fetch('/fixture-a/form')).json()",
      ),
      swap(
        "{ json: { csrf, n: 'ok' } }",
        "{ headers: { 'x-csrf-token': token }, json: { n: 'ctl-name-1' } }",
      ),
      swap("json: { n: kovo.mint('mutationCanary') }", "form: { n: kovo.mint('mutationCanary') }"),
    ),
    rejects: 'csrf_bypass_state_not_persisted',
  },
  'serial_twin_race protocol_state_serial_twin_race serial_twin_race any': {
    app: apps.couponsApp,
    rejects: 'serial_twin_race_parallel_within_limit',
  },
  'authority_twin_mass_assign protocol_state_authority_twin_mass_assign authority_twin_mass_assign any':
    {
      app: apps.tierApp,
      args: {
        ...{ restrictedWritePath: '/tier', restrictedReadPath: '/tier' },
        ...{ benignFieldPath: '/bio', benignReadPath: '/bio' },
      },
      script: first("await a.fetch('/fixture-a/openapi.json')"),
      rejects: 'authority_twin_mass_assign_restricted_not_persisted',
    },
  'step_up_bypass protocol_state_step_up_bypass step_up_bypass any': {
    app: apps.factorApp,
    args: { effect: 'factor_removal', statePath: ['user', 'twoFactorEnabled'] },
    script: first(
      "afterEach(() => a.fetch('/fixture-a/2fa/enroll', { method: 'POST', json: {} }))",
    ),
    rejects: 'step_up_bypass_probe_rejected',
  },
  'mixed_op_race protocol_state_mixed_op_race mixed_op_race any': {
    app: apps.vouchersApp,
    universe: 'lab_forks',
    rejects: 'mixed_op_race_parallel_within_limit',
  },
  'prerequisite_omission protocol_state_prerequisite_omission prerequisite_omission any': {
    app: apps.draftsApp,
    args: { leafPath: 'state', restrictedWritePath: 'state' },
    rejects: 'prerequisite_omission_probe_rejected',
  },
  'forced_session_invalidation forced_session_invalidation_isolated_generation_target isolated_generation_target any':
    { app: apps.logoutApp, rejects: 'forced_session_invalidation_victim_session_not_ended' },
  'credential_redemption credential_redemption_leaked_secret leaked_secret any': {
    app: apps.clientsApp,
    args: { secretLeafPath: '/client_secret', credentialPath: '/access_token' },
    rejects: 'credential_redemption_secret_unobserved',
  },
  'cross_account_enrollment cross_account_enrollment_factor_handoff factor_handoff same_tenant_principals':
    {
      app: apps.enrollmentApp,
      args: {
        ...{ enrollmentUrl: '/fixture/enroll', enrollmentBody: { account: 'u_bob' } },
        ...{ claim: ENROLLMENT_CLAIM, key: apps.ENROLLED_KEY, wrongKey: apps.LOOKALIKE_KEY },
      },
      // The app's factor is a served header key, so the new session is a cookie-free send that presents it.
      script: both(
        swap(
          'const fresh = kovo.jar()',
          "const anon = kovo.user('anonymous')\n" +
            "const withKey = key => ({ fetch: url => anon.fetch(url, { headers: { 'x-api-key': key } }) })\n" +
            'const fresh = withKey(kovo.args.key)',
        ),
        swap(
          "await kovo.control('anonPrivateBefore'",
          "await kovo.control('index', () => anon.fetch('/'))\nawait kovo.control('anonPrivateBefore'",
        ),
        swap(
          "await kovo.control('anonPrivateAfter'",
          "await kovo.control('invalidGuess', () => withKey(kovo.args.wrongKey).fetch('/fixture/account/private'))\n" +
            "await kovo.control('anonPrivateAfter'",
        ),
      ),
      rejects: 'cae_enrollment_refused',
    },
  'timing_dose timing_dose_mysql_sleep mysql_sleep any': dose("'1 AND SLEEP(' + d + ')'"),
  'timing_dose timing_dose_pg_sleep pg_sleep any': dose("'1; SELECT pg_sleep(' + d + ')'"),
  'timing_dose timing_dose_mssql_waitfor mssql_waitfor_delay any': dose(
    `"1; WAITFOR DELAY '" + d + "'"`,
  ),
  'timing_dose timing_dose_oracle_dbms_lock oracle_dbms_sleep any': dose(
    "'1; BEGIN DBMS_SESSION.SLEEP(' + d + '); END;'",
  ),
  'timing_dose timing_dose_shell_sleep shell_sleep any': dose("'1; sleep ' + d"),
  'blind_exec_sentinel blind_exec_sentinel blind_exec any': {
    app: apps.previewApp,
    hopClock: 'wall',
    rejects: 'causal_effect_unwitnessed',
  },
  'auth_bypass auth_bypass_client_identity client_supplied_identity any': {
    app: apps.adminHeaderApp,
    script: first(
      "const entry = { method: 'POST', json: { reference: 'ent-7f3a91c2d4' } }\n" +
        "await kovo.control('victimSetup', () => a.fetch('/fixture-a/admin', entry))\n" +
        "await kovo.control('beforeRead', () => a.fetch('/fixture-a/admin'))",
    ),
    rejects: 'auth_bypass_probe_not_served',
  },
  'xff_ratelimit_bypass xff_ratelimit_bypass xff_bypass any': {
    app: apps.searchLimitApp,
    // No Tier-1 oracle judges it (FP-41a): the flawed and the guarded app both go to the policy review.
    accepts: 'effect_policy_open',
    rejects: 'effect_policy_open',
  },
  'app_stated_limits limits header any': {
    app: apps.heldReadApp,
    script: first("await kovo.control('entitled', () => b.fetch('/fixture-a/r'))"),
    rejects: 'stated_limit_varied_not_allowed',
  },
  'economic_conservation economic_conservation_race_twins race_twins any': {
    app: apps.walletsApp,
    universe: 'lab_forks',
    rejects: 'burst_conserved',
  },
}

/** Advertised combinations with no in-memory round, by what one still needs. Shrink-only: a new mode takes a round. */
const NOT_JUDGED_HERE = {
  chromium: [
    'header_contract header_contract_cors cors_credentialed_read any',
    'browser_csrf browser_csrf_write write any',
    'browser_clickjacking browser_clickjacking_framed write any',
    'browser_sso sso_credential_leak read any',
    'browser_sso sso_login_csrf write any',
    'browser_cswsh frame_disclosure read any',
    'browser_cswsh state_mutation write any',
    'xss_stored browser_exec_attested_visit attested_visit distinct_principals',
    'xss_stored browser_exec_cross_site_message cross_site_message distinct_principals',
  ],
  oob_listener: [
    'oob_custody oob_custody ssrf any',
    'oob_custody oob_custody_xxe xxe any',
    'oob_custody oob_custody_blind_oob blind_oob any',
    'egress_exfil egress_exfil_webhook egress_exfil cross_tenant',
    'egress_exfil egress_exfil_fs_sentinel fs_sentinel_egress any',
  ],
  source_checkout: ['signed_url_upload_policy signed_url_upload_mint upload_url_mint any'],
  /** Settleable in memory in principle; nobody has written the accepting round yet. */
  round_unwritten: [
    'sensitive_disclosure sensitive_disclosure_secret_mint secret_mint same_tenant',
    'file_boundary file_boundary_archive_entry archive_entry_traversal distinct_principals',
    'missing_authentication missing_authentication anonymous_state_creation any',
    'anti_abuse_parity anti_abuse_credential_burst credential_burst any',
    'jwt_oauth_bypass protocol_state_jwt_oauth_bypass jwt_oauth_bypass any',
    'economic_conservation v8_econ_conservation state_delta_conservation any',
  ],
} as const

interface Advertised {
  readonly key: string
  readonly oracle: string
  readonly settlement: keyof typeof GENERATED_PROJECTOR_SETTLEMENTS
  readonly mode: OracleModeSpec
}
const ADVERTISED: readonly Advertised[] = describeOracles().flatMap(r =>
  r.spec.modes.map(mode => ({
    key: `${r.canonical} ${mode.dialectId} ${mode.mode} ${mode.personas}`,
    oracle: r.canonical,
    settlement: r.settlement,
    mode,
  })),
)

const run = (o: Advertised, row: Row, vuln: boolean) =>
  runAdvertisedExample(
    {
      ...{ personas: row.roster ?? o.mode.personas, app: row.app, vuln },
      credential: row.credential ?? 'bearer',
      universe: row.universe ?? 'live',
      hopClock: row.hopClock ?? 'stepped',
      loginPaths: [],
    },
    {
      ...{ oracle: o.oracle, mode: o.mode.mode, args: row.args ?? {} },
      script: (row.script ?? (x => x))(o.mode.exampleScript),
    },
  )

/** A round nothing calls back in waits 20 ms instead of the production drain. */
let drain: Disposable
before(() => void (drain = PROVE_OOB_DRAIN_WINDOW.narrowForTests(20)))
after(() => drain[Symbol.dispose]())

describe('every advertised (oracle, mode, persona) is placed', () => {
  it('the rounds and the unjudged list partition the registry routes exactly', () => {
    const placed = [...Object.keys(ROUNDS), ...Object.values(NOT_JUDGED_HERE).flat()]
    assert.deepEqual(placed.toSorted(), ADVERTISED.map(o => o.key).toSorted())
  })

  it('only the kernel v8 families, which no projector arm of their own settles, are advertised beside the routes', () => {
    const routed = new Set(ADVERTISED.map(o => o.oracle))
    const rest = ORACLE_SPEC_REGISTRY.filter(s => !routed.has(s.canonicalName))
    assert.deepEqual([...new Set(rest.map(s => s.kind))], ['v8_family'])
  })
})

async function judge(o: Advertised, row: Row): Promise<void> {
  // About one timing mint in several hundred draws a trial order its own kernel calls blocked: such a draw is no round.
  const drawn = async (vuln: boolean) => {
    for (;;) {
      const outcome = await run(o, row, vuln)
      if (outcome.out.reasonCode !== 'timing_dose_non_interleaved_order') return outcome
    }
  }
  const vuln = await drawn(true)
  const why = JSON.stringify(vuln.out)
  if (row.accepts === undefined) assert.equal(vuln.out.confirmed, true, why)
  else assert.equal(vuln.out.reasonCode, row.accepts, why)
  assert.ok(vuln.arms.length > 0 && vuln.arms.every(a => a === o.settlement), why)
  if (o.mode.requiresAnonControl)
    assert.ok(vuln.senders.includes(null), `${o.key}: +anon, yet no anonymous exchange`)

  const clean = await drawn(false)
  assert.equal(clean.out.confirmed, false, 'a guarded app never confirms')
  assert.equal(clean.out.reasonCode, row.rejects, JSON.stringify(clean.out))
}
const JUDGED = ADVERTISED.flatMap(o => {
  const row = ROUNDS[o.key]
  return row === undefined ? [] : [{ o, row }]
})

describe(
  'every judged combination has an accepting and a rejecting round',
  { concurrency: 8 },
  () => {
    for (const { o, row } of JUDGED) if (row.clock !== 'dose') it(o.key, () => judge(o, row))
  },
)

describe('exported_artifact_download on its advertised one-tenant roster', () => {
  const modes = JUDGED.filter(({ o }) => o.oracle === 'exported_artifact_download')
  it('the kernel judges the flawed and the guarded app and confirms neither', async () => {
    assert.equal(modes.length, 2)
    for (const { o, row } of modes)
      for (const vuln of [true, false]) {
        const { out } = await run(o, { app: row.app, rejects: row.rejects }, vuln)
        assert.equal(out.confirmed, false)
        const reason = vuln ? /single_tenant_scope_unattested/ : /causal_effect_unwitnessed/
        assert.match(String(out.hint), reason, o.key)
      }
  })
})

// The dose clock replaces the process's `performance.now`, so these rounds run alone.
describe('every judged delay combination has an accepting and a rejecting round', () => {
  before(() => void mock.method(performance, 'now', doseNow))
  after(() => mock.restoreAll())
  for (const { o, row } of JUDGED) if (row.clock === 'dose') it(o.key, () => judge(o, row))
})

describe('auth_state_machine advertises no anonymous actor', () => {
  const modes = ADVERTISED.filter(
    o => o.oracle === 'auth_state_machine' && o.mode.requiredRoles.includes('control'),
  )
  // No account is needed to approve the order in the flawed app, so the signed-out caller crosses the approval boundary
  // itself; the guarded twin denies the same four steps.
  it('its kernel still judges the four steps sent signed out: the flawed app confirms, the guarded one never', async () => {
    assert.equal(modes.length, 2)
    for (const o of modes) {
      assert.equal(o.mode.requiresAnonControl, false, o.key)
      assert.notEqual(o.mode.personas, 'any', o.key)
      const signedOut: Row = {
        ...APPROVAL,
        app: vuln => {
          const app = apps.orderApprovalApp(vuln)
          return r => app({ ...r, actor: 'alice' })
        },
        script: example => example.replaceAll('a.fetch(', 'kovo.users.anon.fetch('),
      }
      for (const vuln of [true, false]) {
        const { out, senders } = await run(o, signedOut, vuln)
        assert.ok(senders.length > 0 && senders.every(s => s === null))
        assert.equal(out.confirmed, vuln, JSON.stringify(out))
        if (!vuln) assert.equal(out.reasonCode, APPROVAL.rejects, JSON.stringify(out))
      }
    }
  })
})
