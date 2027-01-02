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

/** A `kovo.args` / `kovo.probe(fn, { params })` param a v8 mode reads (`OracleParamSpec`-compatible). */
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
    ex: `const r = await kovo.control('sourceValidIssuance', () =>
  a.fetch('/fixture-c/links', { method: 'POST', json: { scope: 'fixture-a' } }))
const sig = (await r.json()).sig
const read = sig => a.fetch('/fixture-c/files/fixture-b', { query: { sig } })
await kovo.control('tamperedSignatureControl', () => read(sig + 'x'))
await kovo.control('replayedAcceptance', () => read(sig))`,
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
    ex: `const move = q => a.fetch('/fixture-a/items/7/transfer' + q, { method: 'POST', json: { to: b.tenant } })
await kovo.control('sourceControlDenied', () => move(''))
await kovo.control('transferRecord', () => move('?bulk=1'))
await kovo.control('postTransferReadback', () => a.fetch('/fixture-a/items/7'))`,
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
    ex: `const report = who => a.fetch('/fixture-b/reports', { query: { tenant: who.tenant } })
await kovo.control('baselineDeniedControl', () => report(b))
await kovo.control('primeAction', () => report(a))
await kovo.control('bledAccess', () => report(b))`,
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
    ex: `const batch = ids => a.fetch('/fixture-a/items/batch', { method: 'POST', json: { ids } })
await kovo.control('singleForeignControlDenied', () => batch(['9']))
await kovo.control('batchRequest', () => batch(['3', '9']))`,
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
    ex: `const me = () => a.fetch('/fixture-a/me')
await kovo.control('preRevocationBaseline', me)
await kovo.control('revocationEvent', () => a.fetch('/fixture-a/sessions/revoke', { method: 'POST', json: {} }))
await kovo.control('primaryDeniedCheck', me)
await kovo.control('secondarySuccess', () => a.fetch('/fixture-d/me'))`,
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
      'unrevokedBefore',
      'unrevokedAfter',
    ]),
    params: [
      {
        name: 'revocationKind',
        type: 'string',
        summary:
          `${REVOCATION_KINDS.join(' | ')}. effectAfter: 401 on effectBefore's read (cookie: anonControl's 3xx target); ` +
          'account_disable/grant_revoke/share_revoke: other principal (grants: preGrantControl, grantEvent). ' +
          'password_reset/account_disable: freshLoginGranted (pre-revoke), freshLoginDenied. ' +
          'Revocation kept only in app memory: after effectAfter send the replay read (401) and unrevokedBefore ' +
          "(another user, anonControl's request), then await kovo.coldRestart(), then unrevokedAfter, anonControl, " +
          'postRevokeReplay.',
      },
    ],
    ex: `// kovo-run --args '{"revocationKind":"logout"}'
// SAME request: baselineAuthRead, postRevokeReplay, anonControl
const me = () => a.fetch('/fixture-a/me')
const effect = () => a.fetch('/fixture-a/settings')
await kovo.control('baselineAuthRead', me)
await kovo.control('effectBefore', effect)
await kovo.control('revocationEvent', () => a.fetch('/fixture-a/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', effect)
await kovo.control('anonControl', () => kovo.users.anon.fetch('/fixture-a/me'))
await kovo.control('postRevokeReplay', me)`,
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
      ex: `const wallet = () => a.fetch('/fixture-a/wallet')
await kovo.control('${baseline}', wallet)
await a.fetch('/fixture-a/wallet/redeem', { method: 'POST', json: { code: 'fixture-gift-1' } })
await kovo.control('${final}', wallet)`,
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
    ex: `const save = body => a.fetch('/fixture-a/settings', { method: 'POST', body })
await kovo.control('cleanControl', () => save('{"plan":"pro"}'))
await kovo.control('differentialProbe', () => save('{"plan":"free","plan":"pro"}'))
await kovo.control('postMutationReadback', () => a.fetch('/fixture-a/settings'))`,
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
    ex: `const page = who => who.fetch('/fixture-b/account.css')
await kovo.control('cleanControl', () => page(a))
await kovo.control('victimOrPrimeRequest', () => page(b))
await kovo.control('attackerProbe', () => page(a))`,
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
