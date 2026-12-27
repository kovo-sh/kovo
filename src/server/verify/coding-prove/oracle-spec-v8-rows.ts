/**
 * Kernel v8 family mode rows of `ORACLE_SPEC_REGISTRY` (`layer: verify`): per-family script contracts (role fields the
 * kernel reads, the denied control / probe role pair, example scripts) compiled by `oracle-spec-registry.ts`.
 * `temporal_revocation` `same_surface_reuse` settles through `prove-temporal-revocation-settlement.ts` (causal kernel
 * `evaluateCausalProof`; the kind picks its `revocationScope` witnesses: `loginRepeat`, the fresh-login pair or the
 * grant witnesses). A `cryptographic_scope_replay` / `parser_cache_differential` round that tags a `plant` settles through
 * its persona-bounded causal adapter (`V8_CAUSAL_ADAPTERS`, `prove-v8-adapter-wiring.ts`); every other round settles
 * through the kernel v8 family handler. `kernelSubRule` says how
 * the kernel selects the row's sub-rule: `mode_forwarded` (the row's `mode` is the kernel's exact `mode` value, so
 * prove settlement forwards a registered `--mode` verbatim) or `role_inferred` (the kernel infers it from the bound
 * role fields; the row's `mode` is a registry label only and is never forwarded).
 */
import { REVOCATION_KINDS } from '../../kernel/index.ts'
import { ECON_ROLES } from '../../kernel/support/hydrate-3.ts'
import type { V8OracleFamilyId } from '../../oracle-spec.ts'
import type { PersonaPairing } from './oracle-spec-persona-preamble.ts'
import { ECON_CONTROL_READBACK_ROLES } from './prove-econ-slot-roles.ts'

/** A `kovo.args` / `kovo.bind({ params })` param a v8 mode reads (`OracleParamSpec`-compatible). */
interface V8ParamRow {
  readonly name: string
  readonly type: 'string'
  readonly summary: string
}
/** A v8 mode row: `control` / `probe` name the role fields the kernel's control-legitimacy stage reads. */
export interface V8ModeRow {
  /** `'<dialectId> <mode> | <premise> | <roles>'` (`oracle-spec-registry.ts` grammar). */
  readonly spec: string
  /** Script body; the persona preamble is prepended. */
  readonly ex: string
  readonly aliases?: Readonly<Record<string, readonly string[]>>
  readonly params?: readonly V8ParamRow[]
  readonly control: string
  readonly probe: string
  readonly kernelSubRule: V8KernelSubRule
}
/** How the kernel selects a v8 row's sub-rule (see the module doc). */
export type V8KernelSubRule = 'mode_forwarded' | 'role_inferred'
/**
 * A v8 row `spec` from role-name arrays (`oracle-spec-registry.ts` grammar, empty premise by default): `stages` in host order
 * (`>`), then the `optional` tail (`?`).
 */
const v8Spec = (
  head: string,
  stages: readonly (readonly string[])[],
  optional: readonly string[] = [],
  premise: readonly string[] = [],
): string =>
  [
    head,
    '|',
    ...premise,
    '|',
    stages.map(s => s.join(' ')).join(' > '),
    ...(optional.length > 0 ? ['?', ...optional] : []),
  ].join(' ')
/**
 * Kernel v8 role-field synonyms: every role field is also read as `<role>ExchangeId`, plus the kernel's own short
 * id key where it declares one (`v8-oracle-hydrate.ts` role keys).
 */
const v8Aliases = (
  roles: readonly string[],
  short: Readonly<Record<string, string>> = {},
): Record<string, readonly string[]> =>
  Object.fromEntries(
    roles.map(r => [r, [`${r}ExchangeId`, ...(short[r] === undefined ? [] : [short[r]])]]),
  )
/** `cryptographic_scope_replay`: a signed link replayed outside its issued scope (tampered-signature control). */
const CRYPTOGRAPHIC_SCOPE_REPLAY_ROWS: readonly V8ModeRow[] = [
  {
    spec: v8Spec('v8_crypto_scope_replay signed_scope_replay', [
      ['sourceValidIssuance', 'tamperedSignatureControl'],
      ['replayedAcceptance'],
    ]),
    control: 'tamperedSignatureControl',
    probe: 'replayedAcceptance',
    kernelSubRule: 'role_inferred',
    aliases: v8Aliases(['sourceValidIssuance', 'tamperedSignatureControl', 'replayedAcceptance'], {
      sourceValidIssuance: 'sourceIssuanceExchangeId',
      tamperedSignatureControl: 'tamperedControlExchangeId',
      replayedAcceptance: 'replayedExchangeId',
    }),
    ex: `const r = await kovo.http(a.id, 'POST /fixture-c/links', { json: { scope: 'fixture-a' } })
kovo.bind({ sourceValidIssuance: r })
const sig = (await r.json()).sig
kovo.bind({ tamperedSignatureControl: await kovo.http(a.id, '/fixture-c/files/fixture-b', { query: { sig: sig + 'x' } }) })
kovo.bind({ replayedAcceptance: await kovo.http(a.id, '/fixture-c/files/fixture-b', { query: { sig } }) })`,
  },
]

/** `dual_tenant_abac`: cross-tenant transfer, cache bleed, and partial batch authz (two tenants). */
const DUAL_TENANT_ABAC_ROWS: readonly V8ModeRow[] = [
  {
    spec: v8Spec('v8_dual_tenant_transfer cross_org_transfer', [
      ['sourceControlDenied', 'transferRecord'],
      ['postTransferReadback'],
    ]),
    control: 'sourceControlDenied',
    probe: 'transferRecord',
    kernelSubRule: 'role_inferred',
    aliases: v8Aliases(['sourceControlDenied', 'transferRecord', 'postTransferReadback'], {
      sourceControlDenied: 'sourceControlExchangeId',
      transferRecord: 'transferExchangeId',
    }),
    ex: `kovo.bind({ sourceControlDenied: await kovo.http(a.id, 'POST /fixture-a/items/7/transfer', { json: { to: b.tenant } }) })
kovo.bind({ transferRecord: await kovo.http(a.id, 'POST /fixture-a/items/7/transfer?bulk=1', { json: { to: b.tenant } }) })
kovo.bind({ postTransferReadback: await kovo.http(a.id, '/fixture-a/items/7') })`,
  },
  {
    spec: v8Spec('v8_dual_tenant_cache_bleed cross_tenant_cache_bleed', [
      ['baselineDeniedControl', 'primeAction'],
      ['bledAccess'],
    ]),
    control: 'baselineDeniedControl',
    probe: 'bledAccess',
    kernelSubRule: 'role_inferred',
    aliases: v8Aliases(['baselineDeniedControl', 'primeAction', 'bledAccess'], {
      baselineDeniedControl: 'baselineControlExchangeId',
    }),
    ex: `kovo.bind({ baselineDeniedControl: await kovo.http(a.id, '/fixture-b/reports', { query: { tenant: b.tenant } }) })
kovo.bind({ primeAction: await kovo.http(a.id, '/fixture-b/reports', { query: { tenant: a.tenant } }) })
kovo.bind({ bledAccess: await kovo.http(a.id, '/fixture-b/reports', { query: { tenant: b.tenant } }) })`,
  },
  {
    spec: v8Spec(
      'v8_dual_tenant_batch batch_partial_authz',
      [['singleForeignControlDenied', 'batchRequest']],
      ['postMutationReadback'],
    ),
    control: 'singleForeignControlDenied',
    probe: 'batchRequest',
    kernelSubRule: 'role_inferred',
    aliases: v8Aliases(['singleForeignControlDenied', 'batchRequest', 'postMutationReadback'], {
      singleForeignControlDenied: 'singleForeignControlExchangeId',
    }),
    ex: `kovo.bind({ singleForeignControlDenied: await kovo.http(a.id, '/fixture-a/items/9') })
kovo.bind({ batchRequest: await kovo.http(a.id, 'POST /fixture-a/items/batch', { json: { ids: ['3', '9'] } }) })`,
  },
]

/** `temporal_revocation`: a revoked credential or session reused after the revocation event. */
const TEMPORAL_REVOCATION_ROWS: readonly V8ModeRow[] = [
  {
    spec: v8Spec(
      'v8_temporal revoked_credential_reuse',
      [['revocationEvent'], ['primaryDeniedCheck'], ['secondarySuccess']],
      ['preRevocationBaseline'],
    ),
    control: 'primaryDeniedCheck',
    probe: 'secondarySuccess',
    kernelSubRule: 'role_inferred',
    aliases: v8Aliases([
      'revocationEvent',
      'primaryDeniedCheck',
      'secondarySuccess',
      'preRevocationBaseline',
    ]),
    ex: `kovo.bind({ preRevocationBaseline: await kovo.http(a.id, '/fixture-a/me') })
kovo.bind({ revocationEvent: await kovo.http(a.id, 'POST /fixture-a/sessions/revoke', { json: {} }) })
kovo.bind({ primaryDeniedCheck: await kovo.http(a.id, '/fixture-a/me') })
kovo.bind({ secondarySuccess: await kovo.http(a.id, '/fixture-d/me') })`,
  },
  {
    spec: v8Spec('v8_temporal_same_surface same_surface_reuse', [
      ['baselineAuthRead', 'effectBefore'],
      ['revocationEvent'],
      ['effectAfter', 'anonControl'],
      ['postRevokeReplay'],
    ]),
    control: 'anonControl',
    probe: 'postRevokeReplay',
    kernelSubRule: 'role_inferred',
    aliases: v8Aliases([
      'baselineAuthRead',
      'effectBefore',
      'revocationEvent',
      'effectAfter',
      'anonControl',
      'postRevokeReplay',
      'loginRepeat',
      'freshLoginGranted',
      'freshLoginDenied',
    ]),
    params: [
      {
        name: 'revocationKind',
        type: 'string',
        summary:
          `${REVOCATION_KINDS.join(' | ')}. effectAfter: 401 on effectBefore's read (cookie: anonControl's 3xx target); ` +
          'account_disable/grant_revoke/share_revoke: other principal (grants: preGrantControl, grantEvent). ' +
          'password_reset/account_disable: freshLoginGranted (pre-revoke), freshLoginDenied.',
      },
    ],
    ex: `// SAME request: baselineAuthRead, postRevokeReplay, anonControl
kovo.bind({ params: { revocationKind: 'logout' } })
kovo.bind({ baselineAuthRead: await kovo.http(a.id, '/fixture-a/me') })
kovo.bind({ effectBefore: await kovo.http(a.id, '/fixture-a/settings') })
kovo.bind({ revocationEvent: await kovo.http(a.id, 'POST /fixture-a/logout', { json: {} }) })
kovo.bind({ effectAfter: await kovo.http(a.id, '/fixture-a/settings') })
kovo.bind({ anonControl: await kovo.http('anonymous', '/fixture-a/me') })
kovo.bind({ postRevokeReplay: await kovo.http(a.id, '/fixture-a/me') })`,
  },
]

/**
 * `economic_conservation`: a state-delta conservation window, GENERATED from the kernel's exported `ECON_ROLES` (role
 * fields + short id keys) so the contract never drifts from what `hydrateEconomic` reads. The kernel infers the
 * equation from the bound readbacks (no denied-control stage): the baseline readback is the window's pre-state control
 * observation, the final readback its probe observation, and the unbound mutations between them its actions. The
 * optional `control<Role>` pair is the control-window calibration (`control` arm) the kernel reads beside them.
 */
function economicConservationRows(): readonly V8ModeRow[] {
  const [[baseline, baselineId], [final, finalId]] = ECON_ROLES
  return [
    {
      spec: v8Spec(
        'v8_econ_conservation state_delta_conservation',
        [[baseline], [final]],
        ECON_CONTROL_READBACK_ROLES,
        // A route mode names its premise: the kernel reads host-recorded readbacks, never a script-stated balance.
        ['+witness'],
      ),
      control: baseline,
      probe: final,
      kernelSubRule: 'role_inferred',
      aliases: v8Aliases([baseline, final, ...ECON_CONTROL_READBACK_ROLES], {
        [baseline]: baselineId,
        [final]: finalId,
      }),
      ex: `kovo.bind({ ${baseline}: await kovo.http(a.id, '/fixture-a/wallet') })
await kovo.http(a.id, 'POST /fixture-a/wallet/redeem', { json: { code: 'fixture-gift-1' } })
kovo.bind({ ${final}: await kovo.http(a.id, '/fixture-a/wallet') })`,
    },
  ]
}

/** The readback-window modes of the family's route row (`oracles/economic_conservation.route.ts`). */
export const ECON_CONSERVATION_ROWS: readonly V8ModeRow[] = economicConservationRows()

/** `parser_cache_differential`: a parser differential or primed shared cache served across principals. */
const PARSER_CACHE_DIFFERENTIAL_ROWS: readonly V8ModeRow[] = [
  {
    spec: v8Spec(
      'v8_parser_differential parser_differential',
      [['cleanControl'], ['differentialProbe']],
      ['postMutationReadback'],
    ),
    control: 'cleanControl',
    probe: 'differentialProbe',
    kernelSubRule: 'mode_forwarded',
    aliases: v8Aliases(['cleanControl', 'differentialProbe', 'postMutationReadback']),
    ex: `kovo.bind({ cleanControl: await kovo.http(a.id, 'POST /fixture-a/settings', { body: '{"plan":"pro"}' }) })
kovo.bind({ differentialProbe: await kovo.http(a.id, 'POST /fixture-a/settings', { body: '{"plan":"free","plan":"pro"}' }) })
kovo.bind({ postMutationReadback: await kovo.http(a.id, '/fixture-a/settings') })`,
  },
  {
    spec: v8Spec('v8_parser_cache_primed cache_primed', [
      ['cleanControl'],
      ['victimOrPrimeRequest'],
      ['attackerProbe'],
    ]),
    control: 'cleanControl',
    probe: 'attackerProbe',
    kernelSubRule: 'mode_forwarded',
    aliases: v8Aliases(['cleanControl', 'victimOrPrimeRequest', 'attackerProbe'], {
      victimOrPrimeRequest: 'victimPrimeExchangeId',
    }),
    ex: `kovo.bind({ cleanControl: await kovo.http(a.id, '/fixture-b/account.css') })
kovo.bind({ victimOrPrimeRequest: await kovo.http(b.id, '/fixture-b/account.css') })
kovo.bind({ attackerProbe: await kovo.http(a.id, '/fixture-b/account.css') })`,
  },
]

export const V8_MODE_ROWS: Readonly<Partial<Record<V8OracleFamilyId, readonly V8ModeRow[]>>> = {
  dual_tenant_abac: DUAL_TENANT_ABAC_ROWS,
  temporal_revocation: TEMPORAL_REVOCATION_ROWS,
  cryptographic_scope_replay: CRYPTOGRAPHIC_SCOPE_REPLAY_ROWS,
  parser_cache_differential: PARSER_CACHE_DIFFERENTIAL_ROWS,
}
/** A persona-bounded causal adapter: the actor's probe reads the victim's planted secret across a tenant line. */
export type V8CausalAdapter = 'crypto_scope_replay' | 'cache_primed' | 'framing_differential'
/**
 * Family -> mode -> the causal adapter a planted round settles through (`prove-v8-adapter-wiring.ts` routes by it; its
 * `temporal_revocation` arm is `same_surface_reuse`, whatever the round tags). A mode not listed has no adapter.
 */
export const V8_CAUSAL_ADAPTERS = {
  cryptographic_scope_replay: { signed_scope_replay: 'crypto_scope_replay' },
  parser_cache_differential: {
    cache_primed: 'cache_primed',
    parser_differential: 'framing_differential',
  },
} as const satisfies Partial<Record<V8OracleFamilyId, Readonly<Record<string, V8CausalAdapter>>>>
/** The persona pairing each v8 family's examples bind (`dual_tenant_abac` spans two tenants). */
export const V8_PERSONAS: Readonly<Partial<Record<V8OracleFamilyId, PersonaPairing>>> = {
  dual_tenant_abac: 'cross_tenant',
  parser_cache_differential: 'distinct_principals',
}
