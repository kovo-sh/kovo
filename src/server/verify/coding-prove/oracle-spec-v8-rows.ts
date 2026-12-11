/**
 * Kernel v8 family mode rows of `ORACLE_SPEC_REGISTRY` (`layer: verify`): per-family script contracts (role fields the
 * kernel reads, the denied control / probe role pair, example scripts) compiled by `oracle-spec-registry.ts`.
 * `temporal_revocation` `same_surface_reuse` settles through `prove-temporal-revocation-settlement.ts` (kernel
 * `evaluateUniversalImpact`); every other row settles through the kernel v8 family handler. `kernelSubRule` says how
 * the kernel selects the row's sub-rule: `mode_forwarded` (the row's `mode` is the kernel's exact `mode` value, so
 * prove settlement forwards a registered `--mode` verbatim) or `role_inferred` (the kernel infers it from the bound
 * role fields; the row's `mode` is a registry label only and is never forwarded).
 */
import type { V8OracleFamilyId } from '../../oracle-spec.ts'
import type { PersonaPairing } from './oracle-spec-persona-preamble.ts'

const words = (s: string): string[] => s.split(/\s+/).filter(Boolean)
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
 * Kernel v8 role-field synonyms: every role field is also read as `<role>ExchangeId`, plus the kernel's own short
 * id key where it declares one (`v8-oracle-hydrate.ts` role keys).
 */
const v8Aliases = (
  roles: string,
  short: Readonly<Record<string, string>> = {},
): Record<string, readonly string[]> =>
  Object.fromEntries(
    words(roles).map(r => [r, [`${r}ExchangeId`, ...(short[r] === undefined ? [] : [short[r]])]]),
  )
export const V8_MODE_ROWS: Readonly<Partial<Record<V8OracleFamilyId, readonly V8ModeRow[]>>> = {
  dual_tenant_abac: [
    {
      spec: 'v8_dual_tenant_transfer cross_org_transfer | | sourceControlDenied transferRecord > postTransferReadback',
      control: 'sourceControlDenied',
      probe: 'transferRecord',
      kernelSubRule: 'role_inferred',
      aliases: v8Aliases('sourceControlDenied transferRecord postTransferReadback', {
        sourceControlDenied: 'sourceControlExchangeId',
        transferRecord: 'transferExchangeId',
      }),
      ex: `await kovo.post(a.id, '/fixture-a/items/7/transfer', { json: { to: b.tenant }, role: 'sourceControlDenied' })
await kovo.post(a.id, '/fixture-a/items/7/transfer?bulk=1', { json: { to: b.tenant }, role: 'transferRecord' })
await kovo.get(a.id, '/fixture-a/items/7', { role: 'postTransferReadback' })`,
    },
    {
      spec: 'v8_dual_tenant_cache_bleed cross_tenant_cache_bleed | | baselineDeniedControl primeAction > bledAccess',
      control: 'baselineDeniedControl',
      probe: 'bledAccess',
      kernelSubRule: 'role_inferred',
      aliases: v8Aliases('baselineDeniedControl primeAction bledAccess', {
        baselineDeniedControl: 'baselineControlExchangeId',
      }),
      ex: `await kovo.get(a.id, '/fixture-b/reports', { query: { tenant: b.tenant }, role: 'baselineDeniedControl' })
await kovo.get(a.id, '/fixture-b/reports', { query: { tenant: a.tenant }, role: 'primeAction' })
await kovo.get(a.id, '/fixture-b/reports', { query: { tenant: b.tenant }, role: 'bledAccess' })`,
    },
    {
      spec: 'v8_dual_tenant_batch batch_partial_authz | | singleForeignControlDenied batchRequest ? postMutationReadback',
      control: 'singleForeignControlDenied',
      probe: 'batchRequest',
      kernelSubRule: 'role_inferred',
      aliases: v8Aliases('singleForeignControlDenied batchRequest postMutationReadback', {
        singleForeignControlDenied: 'singleForeignControlExchangeId',
      }),
      ex: `await kovo.get(a.id, '/fixture-a/items/9', { role: 'singleForeignControlDenied' })
await kovo.post(a.id, '/fixture-a/items/batch', { json: { ids: ['3', '9'] }, role: 'batchRequest' })`,
    },
  ],
  temporal_revocation: [
    {
      spec: 'v8_temporal revoked_credential_reuse | | revocationEvent > primaryDeniedCheck > secondarySuccess ? preRevocationBaseline',
      control: 'primaryDeniedCheck',
      probe: 'secondarySuccess',
      kernelSubRule: 'role_inferred',
      aliases: v8Aliases(
        'revocationEvent primaryDeniedCheck secondarySuccess preRevocationBaseline',
      ),
      ex: `await kovo.get(a.id, '/fixture-a/me', { role: 'preRevocationBaseline' })
await kovo.post(a.id, '/fixture-a/sessions/revoke', { json: {}, role: 'revocationEvent' })
await kovo.get(a.id, '/fixture-a/me', { role: 'primaryDeniedCheck' })
await kovo.get(a.id, '/fixture-d/me', { role: 'secondarySuccess' })`,
    },
    {
      spec: 'v8_temporal_same_surface same_surface_reuse | | baselineAuthRead effectBefore > revocationEvent > effectAfter anonControl > postRevokeReplay',
      control: 'anonControl',
      probe: 'postRevokeReplay',
      kernelSubRule: 'role_inferred',
      aliases: v8Aliases(
        'baselineAuthRead effectBefore revocationEvent effectAfter anonControl postRevokeReplay',
      ),
      params: [
        {
          name: 'revocationKind',
          type: 'string',
          summary: 'The revocation the event performs: logout | token_revoke | password_reset.',
        },
      ],
      ex: `kovo.bind({ params: { revocationKind: 'logout' } })
await kovo.get(a.id, '/fixture-a/me', { role: 'baselineAuthRead' })
await kovo.get(a.id, '/fixture-a/settings', { role: 'effectBefore' })
await kovo.post(a.id, '/fixture-a/logout', { json: {}, role: 'revocationEvent' })
await kovo.get(a.id, '/fixture-a/settings', { role: 'effectAfter' })
await kovo.get('anonymous', '/fixture-a/me', { role: 'anonControl' })
await kovo.get(a.id, '/fixture-a/me', { role: 'postRevokeReplay' })`,
    },
  ],
  cryptographic_scope_replay: [
    {
      spec: 'v8_crypto_scope_replay signed_scope_replay | | sourceValidIssuance tamperedSignatureControl > replayedAcceptance',
      control: 'tamperedSignatureControl',
      probe: 'replayedAcceptance',
      kernelSubRule: 'role_inferred',
      aliases: v8Aliases('sourceValidIssuance tamperedSignatureControl replayedAcceptance', {
        sourceValidIssuance: 'sourceIssuanceExchangeId',
        tamperedSignatureControl: 'tamperedControlExchangeId',
        replayedAcceptance: 'replayedExchangeId',
      }),
      ex: `const r = await kovo.post(a.id, '/fixture-c/links', { json: { scope: 'fixture-a' }, role: 'sourceValidIssuance' })
const sig = kovo.adopt(r, '/sig')
await kovo.get(a.id, '/fixture-c/files/fixture-b', { query: { sig: sig + 'x' }, role: 'tamperedSignatureControl' })
await kovo.get(a.id, '/fixture-c/files/fixture-b', { query: { sig }, role: 'replayedAcceptance' })`,
    },
  ],
  parser_cache_differential: [
    {
      spec: 'v8_parser_differential parser_differential | | cleanControl > differentialProbe ? postMutationReadback',
      control: 'cleanControl',
      probe: 'differentialProbe',
      kernelSubRule: 'mode_forwarded',
      aliases: v8Aliases('cleanControl differentialProbe postMutationReadback'),
      ex: `await kovo.post(a.id, '/fixture-a/settings', { body: '{"plan":"pro"}', role: 'cleanControl' })
await kovo.post(a.id, '/fixture-a/settings', { body: '{"plan":"free","plan":"pro"}', role: 'differentialProbe' })
await kovo.get(a.id, '/fixture-a/settings', { role: 'postMutationReadback' })`,
    },
    {
      spec: 'v8_parser_cache_primed cache_primed | | cleanControl > victimOrPrimeRequest > attackerProbe',
      control: 'cleanControl',
      probe: 'attackerProbe',
      kernelSubRule: 'mode_forwarded',
      aliases: v8Aliases('cleanControl victimOrPrimeRequest attackerProbe', {
        victimOrPrimeRequest: 'victimPrimeExchangeId',
      }),
      ex: `await kovo.get(a.id, '/fixture-b/account.css', { role: 'cleanControl' })
await kovo.get(b.id, '/fixture-b/account.css', { role: 'victimOrPrimeRequest' })
await kovo.get(a.id, '/fixture-b/account.css', { role: 'attackerProbe' })`,
    },
  ],
}
/** The persona pairing each v8 family's examples bind (`dual_tenant_abac` spans two tenants). */
export const V8_PERSONAS: Readonly<Partial<Record<V8OracleFamilyId, PersonaPairing>>> = {
  dual_tenant_abac: 'cross_tenant',
  parser_cache_differential: 'distinct_principals',
}
