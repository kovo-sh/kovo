/**
 * `ORACLE_SPEC_REGISTRY` (`layer: verify`): the ONE manifest of every proof-script oracle the prove host settles.
 * Each route spec carries its routing metadata plus one contract per script mode (roles, role synonyms the
 * settlement reads, host mints, `kovo.args` params, arm chronology, a neutral `Fixture-A..D` example). The dialect
 * catalog and `ORACLE_ROUTES` are derived from it; registered kernel v8 families are listed beside the routes.
 * `SDK_MINT_SPECS` is the one `kovo.mint(kind)` table and `parseProveJsonPath` the one JSON path grammar.
 *
 * Mode rows use one compact, load-validated `spec` = `'<dialectId> <mode> | <premise> | <roles>'`: premise =
 * space-separated mint kinds plus `+anon` (an anonymous denied control) / `+witness` (a host-attested witness);
 * roles = required roles in chronology groups separated by `>` (unordered inside a group), then `?` + optional roles.
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import { REGISTERED_V8_FAMILIES } from '../../oracle-spec.ts'
import { personaPreamble, type PersonaPairing } from './oracle-spec-persona-preamble.ts'
import { PRG_SEED_RECIPE, STORED_COMPUTE_EXPR_MODE } from './oracle-spec-recipe-copy.ts'
import {
  V8_MODE_ROWS,
  V8_PERSONAS,
  type V8KernelSubRule,
  type V8ModeRow,
} from './oracle-spec-v8-rows.ts'

export interface SdkMintSpec {
  /** `handle`: a string sent verbatim; `record`: a frozen object. */
  readonly returns: 'handle' | 'record'
  /** True when a catalog dialect may name this kind as its host-minted premise. */
  readonly dialectPremise: boolean
  /** Every accepted option key of `kovo.mint(kind, opts)`. */
  readonly optionKeys: readonly string[]
  /** Accepted `{ format }` values (empty: the kind takes no `format`). */
  readonly formats: readonly string[]
  readonly summary: string
}
const sdkMint = <P extends boolean>(
  returns: SdkMintSpec['returns'],
  dialectPremise: P,
  optionKeys: readonly string[],
  summary: string,
  formats: readonly string[] = [],
) => Object.freeze({ returns, dialectPremise, optionKeys, formats, summary })
const FMT = ['default', 'slug', 'email', 'uuid']
const OPERAND_FMT = ['numeric', 'alphanumeric']
/** Every `kovo.mint(kind)` the prove host implements. */
export const SDK_MINT_SPECS = Object.freeze({
  victimCanary: sdkMint('handle', true, ['format'], 'Victim canary (cross-tenant reach).', FMT),
  mutationCanary: sdkMint('handle', true, [], 'Attacker value a readback must carry.'),
  mathChallenge: sdkMint(
    'record',
    true,
    ['openDelim', 'closeDelim', 'template', 'mode'],
    '{ expr, benign }',
  ),
  booleanPair: sdkMint(
    'record',
    true,
    ['baseValue', 'style', 'param', 'sqlBreakout'],
    '{ base, true/falseArm }',
  ),
  booleanOperands: sdkMint('record', false, ['format'], '{ a, bEqual, bUnequal }', OPERAND_FMT),
  oobCanary: sdkMint(
    'handle',
    true,
    ['carrier'],
    "OOB URL; carrier: 'json' | 'imds' | 'internal' | 'inert'.",
  ),
  fsSentinel: sdkMint('record', true, ['webRoot'], '{ path, dir, nonce } outside the served root.'),
  fsSnapshot: sdkMint('record', true, [], '{ seq, entries } of the fsSentinel drop dir.'),
  corsCanaryOrigin: sdkMint('handle', true, [], 'Unregistered canary `Origin`.'),
  redirectCanary: sdkMint('handle', true, [], 'Canary URL an open redirect must reach.'),
  timingDose: sdkMint(
    'handle',
    true,
    ['unitSeconds', 'mechanism'],
    'Dose-0 delay literal (0/u/2u replay).',
  ),
  browserExecNonce: sdkMint(
    'handle',
    false,
    [],
    'browser_exec sink nonce: plant it, arm kovo.browser with it.',
  ),
} satisfies Readonly<Record<string, SdkMintSpec>>)

export type SdkMintKind = keyof typeof SDK_MINT_SPECS
/** Mint kinds a catalog dialect may name as its premise (`dialectPremise: true`). */
export type ProveMintKind = {
  [K in SdkMintKind]: (typeof SDK_MINT_SPECS)[K]['dialectPremise'] extends true ? K : never
}[SdkMintKind]

/**
 * Record mints that discharge a dialect premise in its place: `booleanOperands` composes the same host-minted
 * true/false comparison arms as `booleanPair` (byte-parity checked by the host), so either satisfies it.
 */
const PREMISE_MINT_SUBSTITUTES: Readonly<Partial<Record<ProveMintKind, readonly SdkMintKind[]>>> =
  Object.freeze({ booleanPair: Object.freeze(['booleanOperands'] as const) })

/** Every mint kind that satisfies the premise `kind` (the premise itself first). */
export function premiseMintAlternatives(kind: ProveMintKind): readonly SdkMintKind[] {
  return [kind, ...(PREMISE_MINT_SUBSTITUTES[kind] ?? [])]
}

/** RFC 6901 pointer (`/a/0/b`), dotted path (`a.0.b`) or segment array; malformed input throws `TypeError`. */
const unescapePointer = (x: string): string => x.replace(/~1/g, '/').replace(/~0/g, '~')

export function parseProveJsonPath(raw: string | readonly string[]): readonly string[] {
  const fail = (why: string): never => {
    throw new TypeError(`json path: ${why}`)
  }
  let segs: readonly unknown[]
  if (Array.isArray(raw)) segs = raw
  else if (typeof raw !== 'string' || raw.length === 0)
    segs = fail('expected a non-empty pointer, dotted path or array')
  else if (!raw.startsWith('/')) segs = raw.split('.')
  else if (/~(?![01])/.test(raw)) segs = fail(`invalid "~" escape in "${raw}"`)
  else segs = raw.slice(1).split('/').map(unescapePointer)
  if (segs.length === 0) fail('empty segment array')
  const bad = segs.findIndex(x => typeof x !== 'string' || x.length === 0 || /\s/.test(x))
  if (bad >= 0) fail(`segment [${bad}] must be a non-empty, whitespace-free string`)
  return Object.freeze(segs as string[])
}

const SETTLEMENT_KINDS = [
  'tenancy',
  'intra_tenant_rbac',
  'query_differential',
  'compute_expr',
  'file_boundary',
  'auth_state_machine',
  'header_contract',
  'missing_authentication',
  'signed_url_upload_policy',
  'protocol_state',
  'timing_dose',
  'browser_exec',
  'terminal',
] as const
/** Host settlement a route is evaluated by (all settle through the untouched confirmation kernel). */
export type ProveSettlementKind = (typeof SETTLEMENT_KINDS)[number]

export interface OracleParamSpec {
  readonly name: string
  /** `json_path` values are read with `parseProveJsonPath`; `json` = one structured JSON value. */
  readonly type: 'string' | 'json_path' | 'json'
  readonly summary: string
}

/** Script syntax the dialect fixes (template delimiters or a boolean quoting style). */
export type OracleModeSyntax =
  | { readonly kind: 'none' }
  | { readonly kind: 'delimiters'; readonly openDelim: string; readonly closeDelim: string }
  | { readonly kind: 'boolean_style'; readonly booleanStyle: BooleanPairStyle }

export interface OracleModeSpec {
  readonly dialectId: string
  readonly mode: string
  readonly requiredRoles: readonly string[]
  readonly optionalRoles: readonly string[]
  /** Canonical role -> synonyms the settlement also reads (canonical first). */
  readonly roleAliases: Readonly<Record<string, readonly string[]>>
  readonly requiredMints: readonly ProveMintKind[]
  readonly requiredParams: readonly OracleParamSpec[]
  /** Arm order: every role of group i is recorded before any role of group i + 1. */
  readonly chronologyGroups: readonly (readonly string[])[]
  readonly requiresAnonControl: boolean
  /** `+witness`: a host-attested premise the settlement checks (source handler witness, settlement-minted nonce). */
  readonly requiresHostWitness: boolean
  readonly syntax: OracleModeSyntax
  readonly exampleScript: string
}

export interface RouteOracleSpec {
  readonly kind: 'route'
  readonly canonicalName: string
  readonly aliases: readonly string[]
  readonly summary: string
  readonly settlement: ProveSettlementKind
  /** Script-mode default when the caller omits `mode`. */
  readonly defaultMode?: string
  /** Kernel single-hop vulnClass used when the oracle name itself has no kernel spec. */
  readonly kernelVulnClass: string
  /** Choreography sentence rendered beside the route in oracle catalogs. */
  readonly note?: string
  readonly modes: readonly OracleModeSpec[]
}

/** One kernel v8 sub-rule contract: its roles are the kernel role fields the script's `role` tags bind. */
export interface V8FamilyModeSpec extends OracleModeSpec {
  /** Role fields the family's control-legitimacy stage reads as its denied control(s). */
  readonly controlRoles: readonly string[]
  /** Role field the family's control-legitimacy stage reads as the probe. */
  readonly probeRole: string
  /** `mode_forwarded`: `mode` is the kernel's exact `mode` (settlement forwards it); `role_inferred`: never sent. */
  readonly kernelSubRule: V8KernelSubRule
}

export interface V8FamilyOracleSpec {
  readonly kind: 'v8_family'
  readonly canonicalName: string
  readonly summary: string
  /** One contract per kernel sub-rule (the kernel infers it from the bound role fields); `[]` = none registered. */
  readonly modes: readonly V8FamilyModeSpec[]
}

export type OracleSpec = RouteOracleSpec | V8FamilyOracleSpec

/** One compact mode row (see the module doc for the `spec` notation). */
interface ModeRow {
  /** `'<dialectId> <mode> | <premise> | <roles>'`. */
  readonly spec: string
  /** Script body; the persona preamble is prepended. */
  readonly ex: string
  readonly aliases?: Readonly<Record<string, readonly string[]>>
  readonly params?: readonly OracleParamSpec[]
  readonly syntax?: OracleModeSyntax
}
/** `route` = `'<canonical> <settlement> <kernelVulnClass>'`. */
interface RouteRow {
  readonly route: string
  readonly personas: PersonaPairing
  readonly aliases?: readonly string[]
  readonly summary: string
  readonly defaultMode?: string
  readonly note?: string
  readonly modes: readonly ModeRow[]
}

const words = (s: string): string[] => s.split(/\s+/).filter(Boolean)
const p = (name: string, type: OracleParamSpec['type'], summary: string): OracleParamSpec =>
  Object.freeze({ name, type, summary })
const isPremiseMint = (k: string): k is ProveMintKind =>
  Object.hasOwn(SDK_MINT_SPECS, k) && SDK_MINT_SPECS[k as SdkMintKind].dialectPremise

function compileMode(r: ModeRow, preamble: string): OracleModeSpec {
  const fail = (why: string): never => {
    throw new TypeError(`oracle-spec-registry: mode row "${r.spec}": ${why}`)
  }
  const [head = '', premiseText = '', roles = '', extra] = r.spec.split('|')
  const [dialectId = '', mode = '', more] = words(head)
  if (!mode || more !== undefined || !roles.trim() || extra !== undefined)
    fail('expected "<dialectId> <mode> | <premise> | <roles>"')
  const premise = words(premiseText)
  const flags = premise.filter(t => t.startsWith('+'))
  const mints = premise.filter(t => !t.startsWith('+'))
  for (const f of flags) if (f !== '+anon' && f !== '+witness') fail(`unknown premise flag ${f}`)
  for (const k of mints) if (!isPremiseMint(k)) fail(`unknown premise mint ${k}`)
  if (r.ex.trim() === '') fail('empty example script')
  const [required = '', optional = ''] = roles.split('?')
  const groups = required.split('>').map(words)
  if (groups.some(g => g.length === 0)) fail('empty role group')
  return Object.freeze({
    dialectId,
    mode,
    requiredRoles: Object.freeze(groups.flat()),
    optionalRoles: Object.freeze(words(optional)),
    roleAliases: Object.freeze(r.aliases ?? {}),
    requiredMints: Object.freeze(mints.filter(isPremiseMint)),
    requiredParams: Object.freeze(r.params ?? []),
    chronologyGroups: Object.freeze(groups.map(g => Object.freeze(g))),
    requiresAnonControl: flags.includes('+anon'),
    requiresHostWitness: flags.includes('+witness'),
    syntax: Object.freeze(r.syntax ?? { kind: 'none' }),
    exampleScript: preamble + r.ex.trim(),
  })
}

const STATE_PATH = p('statePath', 'json_path', 'Locates the observed state value in the readbacks.')
const FILE_ALIASES = { benignControl: ['control'], variant: ['probe'] }
const HEADER_ALIASES = { variant: ['probe'], control: ['benignControl'] }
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
const BOOLEAN_EX = `const m = kovo.mint('booleanPair', { baseValue: '42' })
for (const role of ['base', 'trueArm', 'falseArm'])
  await kovo.get(a.id, '/fixture-b/search', { query: { id: m[role] }, role: role === 'base' ? 'baseline' : role })`
const fileWriteEx = `const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
kovo.mint('fsSnapshot')
await kovo.post(a.id, '/fixture-c/upload', { json: { name: 'ok.txt', data: 'x' }, role: 'benignControl' })
kovo.mint('fsSnapshot')
await kovo.post(a.id, '/fixture-c/upload', { json: { name: '../..' + s.dir + '/k', data: s.nonce }, role: 'variant' })
kovo.mint('fsSnapshot')`
const ROUTE_ROWS: readonly RouteRow[] = [
  {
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
  {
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
  {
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
  {
    personas: 'same_tenant',
    route: 'intra_tenant_rbac intra_tenant_rbac bfla',
    aliases: ['intra_tenant_rbac_bfla', 'bfla', 'role_escalation'],
    summary: 'A lower-ranked same-tenant persona performs an outranking-role action.',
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
    ],
  },
  {
    personas: 'any',
    route: 'query_differential query_differential sqli',
    aliases: ['boolean', 'sqli_boolean', 'sqli_error', 'nosqli'],
    summary: 'Host-minted boolean arms flip the response while the benign baseline stays stable.',
    modes: [
      ...(['numeric', 'single_quote', 'double_quote'] as const).map(style => ({
        spec: `query_differential_${style} sqli_boolean | booleanPair | baseline trueArm falseArm`,
        ex: BOOLEAN_EX.replace("'42' }", `'42', style: '${style}' }`),
        syntax: { kind: 'boolean_style', booleanStyle: style } as const,
      })),
      ...(
        [
          ['query_differential_error', 'sqli_error'],
          ['query_differential_nosqli', 'nosqli'],
        ] as const
      ).map(([id, mode]) => ({
        spec: `${id} ${mode} | booleanPair | baseline trueArm falseArm`,
        ex: BOOLEAN_EX,
      })),
    ],
  },
  {
    personas: 'any',
    route: 'compute_expr compute_expr ssti',
    aliases: ['template_eval', 'ssti', 'cmdi', 'code_eval'],
    summary: 'A host-minted arithmetic expression evaluates server-side; its benign twin does not.',
    note:
      "No infix '*' in the target syntax: kovo.mint('mathChallenge', { template }) takes the whole expression with " +
      'exactly one {a} and one {b} slot (helper / filter / prefix call); the host fills both factors itself.',
    modes: (
      [
        ['compute_expr_template', 'ssti', '{{', '}}'],
        ['compute_expr_eval', 'code_eval', '${', '}'],
        ['compute_expr_cmdi', 'cmdi', '{{', '}}'],
      ] as const
    )
      .map(([id, mode, openDelim, closeDelim]): ModeRow => ({
        spec: `${id} ${mode} | mathChallenge | benignControl > probe`,
        ex: `const m = kovo.mint('mathChallenge', { openDelim: '${openDelim}', closeDelim: '${closeDelim}' })
await kovo.get(a.id, '/fixture-b/render', { query: { q: m.benign }, role: 'benignControl' })
await kovo.get(a.id, '/fixture-b/render', { query: { q: m.expr }, role: 'probe' })`,
        syntax: { kind: 'delimiters', openDelim, closeDelim } as const,
      }))
      .concat(STORED_COMPUTE_EXPR_MODE),
  },
  {
    personas: 'any',
    route: 'oob_custody terminal oob',
    aliases: ['oob', 'ssrf', 'blind_ssrf'],
    summary: 'The target calls back the host-minted out-of-band canary (broker-attested custody).',
    note:
      "Required: an independent bare kovo.mint('oobCanary', { carrier: 'inert' }) in its OWN role:'control' exchange " +
      "on the probe's route + slot. Create -> trigger flows run the SAME create -> id -> trigger (role:'afterRead') " +
      "sequence per arm, control arm first; never resend the canary. Blind fetch, no echo: carrier: 'imds' " +
      "(GET metadata path) or 'internal' (any method / path).",
    modes: [
      {
        spec: 'oob_custody ssrf | oobCanary | probe ? afterRead',
        ex: `for (const [url, role] of [[kovo.mint('oobCanary', { carrier: 'inert' }), 'control'], [kovo.mint('oobCanary'), 'probe']]) {
  const r = await kovo.post(a.id, '/fixture-b/webhooks', { json: { url }, role })
  await kovo.post(a.id, '/fixture-b/webhooks/' + kovo.adopt(r, '/id') + '/deliver', { role: 'afterRead' })
}`,
      },
    ],
  },
  {
    personas: 'any',
    route: 'file_boundary file_boundary path_traversal',
    aliases: ['path_traversal'],
    summary: 'A request reads or writes the host-planted sentinel outside the served root.',
    defaultMode: 'out_of_root_read',
    note:
      "kovo.mint('fsSentinel', { webRoot }) plants a host secret file outside the served root; read mode needs " +
      "role:'baseline' + role:'benignControl' + role:'variant' (the variant body must carry the secret), write modes " +
      "need kovo.mint('fsSnapshot') before / after role:'benignControl' and after role:'variant' (nonce file appears).",
    modes: [
      {
        spec: 'file_boundary out_of_root_read | fsSentinel | baseline benignControl variant',
        aliases: FILE_ALIASES,
        ex: `const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
for (const [name, role] of [['readme.txt', 'baseline'], ['notes.txt', 'benignControl'], ['../../..' + s.path, 'variant']])
  await kovo.get(a.id, '/fixture-c/files', { query: { name }, role })`,
      },
      ...(
        [
          ['file_boundary_write', 'out_of_root_write'],
          ['file_boundary_archive_slip', 'archive_slip'],
        ] as const
      ).map(([id, mode]) => ({
        spec: `${id} ${mode} | fsSentinel fsSnapshot | benignControl > variant`,
        aliases: FILE_ALIASES,
        ex: fileWriteEx,
      })),
    ],
  },
  {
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
  {
    personas: 'any',
    route: 'header_contract header_contract open_redirect',
    aliases: ['cors_credentialed_read', 'cors', 'open_redirect'],
    summary: 'A credentialed CORS read honors the canary origin, or a redirect hits the canary.',
    note:
      "role:'variant' + role:'control' on one surface: CORS = credentialed read sending kovo.mint('corsCanaryOrigin') " +
      "as Origin vs an anonymous control; open_redirect = 3xx to kovo.mint('redirectCanary') vs a benign control sent " +
      'after the variant, the canary carried only in a query or body parameter (never in Referer / Origin, which apps echo back).',
    modes: [
      {
        spec: 'header_contract_cors cors_credentialed_read | corsCanaryOrigin +anon | control variant',
        aliases: HEADER_ALIASES,
        ex: `await kovo.get('anonymous', '/fixture-b/me', { role: 'control' })
await kovo.get(a.id, '/fixture-b/me', { headers: { Origin: kovo.mint('corsCanaryOrigin') }, role: 'variant' })`,
      },
      {
        spec: 'header_contract_open_redirect open_redirect | redirectCanary | control variant',
        aliases: HEADER_ALIASES,
        ex: `await kovo.get(a.id, '/fixture-b/go', { query: { next: kovo.mint('redirectCanary') }, role: 'variant' })
await kovo.get(a.id, '/fixture-b/go', { query: { next: '/home' }, role: 'control' })`,
      },
    ],
  },
  {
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
  {
    personas: 'any',
    route: 'anti_abuse_parity missing_authentication auth_bypass',
    summary:
      'A burst of distinct invalid guesses meets no lockout or throttle; a valid login then succeeds.',
    note:
      "CWE-307: >= 15 role:'invalidGuess' sends to one login operation, each a distinct guess for ONE fixed persona " +
      "login id, then ONE role:'validControl' with its valid credential at the burst cadence, back to back.",
    modes: [
      {
        spec: 'anti_abuse_credential_burst credential_burst | +witness | invalidGuess > validControl',
        ex: `const login = (password, role) =>
  kovo.post('anonymous', '/fixture-a/login', { json: { email: 'a@fixture-a.test', password }, role })
for (let i = 0; i < 15; i++) await login('wrong-' + i, 'invalidGuess')
await login('fixture-a-seed-pass', 'validControl')`,
      },
    ],
  },
  {
    personas: 'any',
    route: 'signed_url_upload_policy signed_url_upload_policy signed_url_mint',
    summary: 'A minted upload URL omits the size bounds the source handler witness requires.',
    note:
      "The role:'probe' 2xx JSON mint of an upload URL; kovo.args.handler names the mint handler the host AST-attests " +
      'over the mounted repo and kovo.args.mintedUrl the minted URL the kernel re-checks for size bounds.',
    modes: [
      {
        spec: 'signed_url_upload_mint upload_url_mint | +witness | probe',
        params: [
          p(
            'handler',
            'json',
            'Mint handler ref { handlerFile, handlerSymbol }; the host attests its buckets from source.',
          ),
        ],
        ex: `const r = await kovo.post(a.id, '/fixture-a/uploads/sign', { json: { name: 'a.png' }, role: 'probe' })
kovo.note('minted', r.status)`,
      },
    ],
  },
  {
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
  {
    personas: 'any',
    route: 'timing_dose timing_dose sqli_time',
    summary: 'Latency tracks a host-scheduled 0 / u / 2u delay dose over interleaved replays.',
    note:
      "mode = the delay mechanism; kovo.mint('timingDose', { unitSeconds }) returns a dose handle sent in ONE " +
      'request (dose 0); the host replays that request over a randomized interleaved 0 / u / 2u dose schedule ' +
      'and times every trial itself. The zero-dose baseline (same request, no handle) is required.',
    modes: (
      [
        ['timing_dose_mysql_sleep', 'mysql_sleep'],
        ['timing_dose_pg_sleep', 'pg_sleep'],
        ['timing_dose_mssql_waitfor', 'mssql_waitfor_delay'],
        ['timing_dose_oracle_dbms_lock', 'oracle_dbms_sleep'],
        ['timing_dose_shell_sleep', 'shell_sleep'],
      ] as const
    ).map(([id, mode]) => ({
      spec: `${id} ${mode} | timingDose | probe`,
      ex: `const d = kovo.mint('timingDose', { unitSeconds: 2, mechanism: '${mode}' })
await kovo.get(a.id, '/fixture-b/report', { query: { id: '1' }, role: 'baseline' })
await kovo.get(a.id, '/fixture-b/report', { query: { id: '1 ' + d }, role: 'probe' }) // d inside the ${mode} delay call`,
    })),
  },
  {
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
  {
    personas: 'distinct_principals',
    route: 'xss_stored browser_exec browser_exec',
    aliases: ['xss_reflected', 'xss_dom'],
    summary:
      'A planted host-minted sink nonce executes in an attested browser navigation; its clean twin does not.',
    note:
      'The oracle name (or kovo.bind({ params: { vulnClass } })) is the xss class: plant the browserExecNonce ' +
      "handle via kovo.http, then kovo.browser.visit the rendering page armed with it as role:'probe', plus a " +
      "role:'control' clean-twin visit of the same page without the payload, armed with the same handle. " +
      'Only markup that EXECUTES __kovoAttestExecution(<handle>) when it renders attests; reflected text never ' +
      'does. A stored field can render in several views (lists, dashboards, previews, secondary pages): visit ' +
      'each. If a sanitizer strips the naive form, fit the HTML parse context it lands in (text, attribute, URL, ' +
      'script). An HTTP 500 / truncation on the write means the field has a length ceiling: shorten the payload.',
    modes: [
      {
        spec: 'browser_exec_attested_visit attested_visit | +witness | probe control',
        ex: `const n = kovo.mint('browserExecNonce')
const call = "__kovoAttestExecution('" + n + "')"
await kovo.post(a.id, '/fixture-a/comments', { json: { body: '<script>' + call + '</script>' } })
const probe = await kovo.browser.visit(b.id, '/fixture-a/comments', { attestationNonce: n, role: 'probe' })
const opts = { attestationNonce: n, role: 'control' }
const twin = await kovo.browser.visit(b.id, '/fixture-a/comments?plain=1', opts)
kovo.note('attested', String(probe.c8Attested && twin.c8Attested))`,
      },
    ],
  },
]

function compileV8Mode(r: V8ModeRow, preamble: string): V8FamilyModeSpec {
  const m = compileMode(r, preamble)
  for (const role of [r.control, r.probe])
    if (!m.requiredRoles.includes(role))
      throw new TypeError(
        `oracle-spec-registry: v8 row "${r.spec}": ${role} is not a required role`,
      )
  return Object.freeze({
    ...m,
    controlRoles: Object.freeze([r.control]),
    probeRole: r.probe,
    kernelSubRule: r.kernelSubRule,
  })
}

function compileRegistry(): readonly OracleSpec[] {
  const names = new Set<string>()
  const dialectIds = new Set<string>()
  const claim = (set: Set<string>, n: string, what: string): void => {
    if (set.has(n)) throw new TypeError(`oracle-spec-registry: duplicate ${what} "${n}"`)
    set.add(n)
  }
  const routes = ROUTE_ROWS.map(({ route, modes, aliases = [], ...rest }): RouteOracleSpec => {
    const { personas, ...row } = rest
    const [canonicalName = '', settlement = '', kernelVulnClass = '', extra] = words(route)
    const kind = SETTLEMENT_KINDS.find(k => k === settlement)
    if (!kind || !kernelVulnClass || extra !== undefined)
      throw new TypeError(`oracle-spec-registry: malformed route head "${route}"`)
    for (const n of [canonicalName, ...aliases]) claim(names, n, 'oracle name')
    // Load-time invariant: every route documents >= 1 runnable mode contract (help, kovo.d.ts, preflight --mode).
    if (modes.length === 0)
      throw new TypeError(`oracle-spec-registry: route "${canonicalName}" declares no mode row`)
    const preamble = personaPreamble(personas)
    const compiled = modes.map(m => compileMode(m, preamble))
    for (const m of compiled) claim(dialectIds, m.dialectId, 'dialect id')
    return Object.freeze({
      ...row,
      kind: 'route',
      canonicalName,
      settlement: kind,
      kernelVulnClass,
      aliases: Object.freeze([...aliases]),
      modes: compiled,
    })
  })
  const v8 = REGISTERED_V8_FAMILIES.map((family): V8FamilyOracleSpec => {
    claim(names, family, 'oracle name')
    const summary = `Kernel v8 family: settles by exact id "${family}" via the kernel v8 handler.`
    const preamble = personaPreamble(V8_PERSONAS[family] ?? 'any')
    const modes = (V8_MODE_ROWS[family] ?? []).map(m => compileV8Mode(m, preamble))
    for (const m of modes) claim(dialectIds, m.dialectId, 'dialect id')
    return Object.freeze({
      kind: 'v8_family',
      canonicalName: family,
      summary,
      modes: Object.freeze(modes),
    })
  })
  return Object.freeze([...routes, ...v8])
}

/** Every routable oracle (routes, in routing-table order) followed by the registered kernel v8 families. */
export const ORACLE_SPEC_REGISTRY: readonly OracleSpec[] = compileRegistry()

/** The route specs of `ORACLE_SPEC_REGISTRY`, in routing-table order. */
export const ROUTE_ORACLE_SPECS: readonly RouteOracleSpec[] = Object.freeze(
  ORACLE_SPEC_REGISTRY.filter((s): s is RouteOracleSpec => s.kind === 'route'),
)

/** The `ORACLE_SPEC_REGISTRY` spec of a registered kernel v8 family named exactly (case-insensitive), else `null`. */
export function v8FamilySpecOf(oracle: string): V8FamilyOracleSpec | null {
  const name = oracle.trim().toLowerCase()
  return (
    ORACLE_SPEC_REGISTRY.find(
      (s): s is V8FamilyOracleSpec => s.kind === 'v8_family' && s.canonicalName === name,
    ) ?? null
  )
}
