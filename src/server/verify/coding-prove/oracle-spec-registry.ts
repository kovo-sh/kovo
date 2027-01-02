/**
 * `ORACLE_SPEC_REGISTRY` (`layer: verify`): the ONE manifest of every proof-script oracle the prove host settles.
 * Each route spec carries its routing metadata plus one contract per script mode (roles, role synonyms the
 * settlement reads, host mints, `kovo.args` params, arm chronology, a neutral `Fixture-A..D` example). The dialect
 * catalog and `ORACLE_ROUTES` are derived from it; registered kernel v8 families are listed beside the routes.
 * `SDK_MINT_SPECS` is the one `kovo.mint(kind)` table and `parseProveJsonPath` the one JSON path grammar.
 *
 * Every route is one auto-discovered `oracles/<canonical>.route.ts` row (`oracle-spec-row-helpers.ts` grammar), listed
 * by `scripts/gen-oracle-module-index.mts` in `menuRank` order (`GENERATED_ROUTE_SPECS`) and compiled here by
 * `oracle-spec-compile.ts`; a new oracle is one new spec file plus a regen, never an edit of this file.
 */
import { DEFAULT_ORACLE_SPEC_REGISTRY, REGISTERED_V8_FAMILIES } from '../../oracle-spec.ts'
import {
  compileRouteRow,
  compileV8Mode,
  type OracleSpec,
  type RouteOracleSpec,
  type V8FamilyOracleSpec,
} from './oracle-spec-compile.ts'
import { MINT_CONTRACT } from './prove-mint-contract.ts'
import { V8_MODE_ROWS, V8_PERSONAS } from './oracle-spec-v8-rows.ts'
import { GENERATED_ROUTE_SPECS } from './oracles/generated-oracle-specs.ts'

export type {
  OracleModeSpec,
  OracleSpec,
  ProveSettlementKind,
  RouteOracleSpec,
  V8FamilyModeSpec,
  V8FamilyOracleSpec,
} from './oracle-spec-compile.ts'
export type { OracleModeSyntax, OracleParamSpec } from './oracle-spec-row-helpers.ts'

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
const FMT = MINT_CONTRACT.canaryFormats
const OOB_CARRIERS = MINT_CONTRACT.oobCarriers.map(c => `'${c}'`).join(' | ')
const OPERAND_FMT = ['numeric', 'alphanumeric']
/** Every `kovo.mint(kind)` the prove host implements. */
export const SDK_MINT_SPECS = Object.freeze({
  victimCanary: sdkMint('handle', true, ['format'], 'Victim canary (cross-tenant reach).', FMT),
  mutationCanary: sdkMint('handle', true, ['format'], 'Attacker value a readback must carry.', FMT),
  mathChallenge: sdkMint(
    'record',
    true,
    ['openDelim', 'closeDelim', 'template', 'operator', 'mode'],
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
    ['carrier', 'reply', 'secretPlaceholder'],
    `OOB URL; carrier: ${OOB_CARRIERS}.`,
  ),
  fsSentinel: sdkMint('record', true, ['webRoot'], '{ path, dir, nonce } outside the served root.'),
  fsSnapshot: sdkMint('record', true, [], '{ seq, entries } of the fsSentinel drop dir.'),
  blindExecChallenge: sdkMint(
    'record',
    true,
    ['template'],
    '{ control, exprA, exprB }: inert literal + two expressions ({a1}..{b3}: 64-bit safe; {a}*{b}: bignum drop only).',
  ),
  corsCanaryOrigin: sdkMint('handle', true, [], 'Unregistered canary `Origin`.'),
  redirectCanary: sdkMint('handle', true, [], 'Canary URL an open redirect must reach.'),
  archiveEntryCanary: sdkMint('handle', true, [], 'Hex canary an archive entry name carries.'),
  timingDose: sdkMint(
    'handle',
    true,
    ['unitSeconds', 'mechanism'],
    'Dose-0 delay literal (0/u/2u replay).',
  ),
  passwordCanary: sdkMint(
    'record',
    false,
    ['persona'],
    "{ kind, value }: >=128-bit password, armed on this round's own sign-in or, on a fork, a configured user.",
  ),
  membershipDecoy: sdkMint(
    'handle',
    false,
    ['permutes'],
    'Host permutation decoy of an owner canary (field_scope_rls membership).',
  ),
  stepUpFactor: sdkMint(
    'handle',
    false,
    ['persona', 'decoy'],
    "One-time code of the persona's host-held TOTP factor (decoy: a wrong code of the same format).",
  ),
  webhookKey: sdkMint(
    'handle',
    false,
    [],
    'Unregistered inline key to sign a `webhook_forgery` delivery with.',
  ),
  webauthnKeypair: sdkMint(
    'record',
    false,
    [],
    '{ id, create(options), get(options), tamperedGet(options) }: a passkey whose private key the host keeps.',
  ),
  browserExecNonce: sdkMint(
    'handle',
    false,
    [],
    'browser_exec sink nonce: plant it in a stored write; a newPage() opened after the mint is auto-armed with it; ' +
      'writer and viewer need distinct host-attested credentials.',
  ),
} satisfies Readonly<Record<string, SdkMintSpec>>)

export type SdkMintKind = keyof typeof SDK_MINT_SPECS
/** Mint kinds a catalog dialect may name as its premise (`dialectPremise: true`). */
export type ProveMintKind = {
  [K in SdkMintKind]: (typeof SDK_MINT_SPECS)[K]['dialectPremise'] extends true ? K : never
}[SdkMintKind]
const isPremiseMint = (k: string): k is ProveMintKind =>
  Object.hasOwn(SDK_MINT_SPECS, k) && SDK_MINT_SPECS[k as SdkMintKind].dialectPremise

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

/**
 * A kernel v8 family's one-line summary: its registered negative-control contract (`OracleControlSpec` of the
 * `v8:<family>` oracle spec), so the docs say what the family proves instead of a boilerplate settlement line. A family
 * with no declared control fails closed at load.
 */
function v8FamilySummaryOf(family: string): string {
  const control = DEFAULT_ORACLE_SPEC_REGISTRY.get(`v8:${family}`)?.controls[0]
  if (control === undefined)
    throw new TypeError(`oracle-spec-registry: v8 family "${family}" declares no negative control`)
  return `Kernel v8 family (negative control \`${control.kind}\`): ${control.description}`
}

function compileRegistry(): readonly OracleSpec[] {
  const names = new Set<string>()
  const dialectIds = new Set<string>()
  const claim = (set: Set<string>, n: string, what: string): void => {
    if (set.has(n)) throw new TypeError(`oracle-spec-registry: duplicate ${what} "${n}"`)
    set.add(n)
  }
  const routes = Object.entries(GENERATED_ROUTE_SPECS).map(([id, row]): RouteOracleSpec => {
    const spec = compileRouteRow(id, row, isPremiseMint)
    for (const n of [spec.canonicalName, ...spec.aliases]) claim(names, n, 'oracle name')
    for (const m of spec.modes) claim(dialectIds, m.dialectId, 'dialect id')
    return spec
  })
  // A family with its own route row (`economic_conservation`) is listed once, as that route.
  const unrouted = REGISTERED_V8_FAMILIES.filter(f => !Object.hasOwn(GENERATED_ROUTE_SPECS, f))
  const v8 = unrouted.map((family): V8FamilyOracleSpec => {
    claim(names, family, 'oracle name')
    const summary = v8FamilySummaryOf(family)
    const pairing = V8_PERSONAS[family] ?? 'any'
    const modes = (V8_MODE_ROWS[family] ?? []).map(m => compileV8Mode(m, pairing, isPremiseMint))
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

/** Every routable oracle (routes, in routing-table order) followed by the kernel v8 families no route row owns. */
export const ORACLE_SPEC_REGISTRY: readonly OracleSpec[] = compileRegistry()

/** The route specs of `ORACLE_SPEC_REGISTRY`, in routing-table order. */
export const ROUTE_ORACLE_SPECS: readonly RouteOracleSpec[] = Object.freeze(
  ORACLE_SPEC_REGISTRY.filter((s): s is RouteOracleSpec => s.kind === 'route'),
)

/** The spec of a registered kernel v8 family with no route row, named exactly (case-insensitive), else `null`. */
export function v8FamilySpecOf(oracle: string): V8FamilyOracleSpec | null {
  const name = oracle.trim().toLowerCase()
  return (
    ORACLE_SPEC_REGISTRY.find(
      (s): s is V8FamilyOracleSpec => s.kind === 'v8_family' && s.canonicalName === name,
    ) ?? null
  )
}
