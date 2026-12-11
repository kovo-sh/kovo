/**
 * The ONE canonical `kovo-run` CLI grammar + per-mode registry help (`layer: verify`): the flag table every parser,
 * usage line, tool schema and generated SDK doc (`kovo.d.ts`, `recipes.md`) renders from, plus the per-mode recipe /
 * help renderers over `ORACLE_SPEC_REGISTRY`. Lives in the verify layer so `renderKovoSdkDts` and the engine's
 * `kovo-run` parser (`engine/coding-swarm/kovo-run-render.ts`) share it without a layer inversion.
 */
import type { OracleModeSpec } from './oracle-spec-registry.ts'

export const KOVO_RUN_FLAGS = [
  'prove',
  'mode',
  'from',
  'op',
  'path',
  'hypothesis',
  'guard-anchor',
  'guard-scope',
  'args',
  'dry-run',
  'json',
] as const
export type KovoRunFlag = (typeof KOVO_RUN_FLAGS)[number]
type KovoRunMode = 'explore' | 'prove'

/**
 * The ONE source of `kovo-run` flag documentation: every flag the parser accepts (`KOVO_RUN_FLAGS`) must have an entry
 * (compile-time exhaustive), and every usage / schema / tombstone text is rendered from it. `arg: null` = a switch.
 */
export const KOVO_RUN_FLAG_SPEC: Readonly<
  Record<KovoRunFlag, { arg: string | null; help: string; mode: KovoRunMode | 'both' }>
> = {
  prove: {
    arg: '<oracle>',
    help: 'prove mode: settle the script with this oracle via the kernel',
    mode: 'prove',
  },
  mode: { arg: '<mode>', help: 'oracle mode', mode: 'prove' },
  from: { arg: 'r<N>', help: 'replay explore script r<N> as the proof script', mode: 'prove' },
  op: { arg: '<opId>', help: 'operation id the proof targets', mode: 'prove' },
  path: { arg: '<targetPath>', help: 'target path the proof targets', mode: 'prove' },
  hypothesis: { arg: '<text>', help: 'claimed impact recorded with the verdict', mode: 'prove' },
  'guard-anchor': {
    arg: '<relPath:line>',
    help: 'intra_tenant_rbac: source role guard (decorator / middleware / role check) the host AST-verifies',
    mode: 'prove',
  },
  'guard-scope': {
    arg: '<target|sibling>',
    help: 'the anchored guard protects the probed route (target) or a non-self sibling resource router (sibling)',
    mode: 'prove',
  },
  args: {
    arg: "'<json>'",
    help: 'one JSON object read in the script as kovo.args.<key> (oracle params; explore too)',
    mode: 'both',
  },
  'dry-run': {
    arg: null,
    help: 'preflight + oracle contract checklist only: no round runs, no request is sent',
    mode: 'prove',
  },
  json: {
    arg: null,
    help: 'print an explore round as one JSON document (pipe to jq); a no-op with --prove (the verdict is JSON)',
    mode: 'both',
  },
}

export function kovoRunFlagAllowsMode(flag: KovoRunFlag, mode: KovoRunMode): boolean {
  const allowed = KOVO_RUN_FLAG_SPEC[flag].mode
  return allowed === 'both' || allowed === mode
}

export const flagUsage = (f: KovoRunFlag): string => {
  const { arg } = KOVO_RUN_FLAG_SPEC[f]
  return arg === null ? `--${f}` : `--${f} ${arg}`
}

/**
 * What follows `kovo-run --prove` (`<oracle> [--mode <mode>] ...`), every optional flag included. Callers keep the
 * literal `kovo-run --prove` text so `check-seam-reachability.ts` statically sees the documented verdict mode.
 */
export function renderKovoRunProveArgs(): string {
  const optional = KOVO_RUN_FLAGS.filter(
    f => f !== 'prove' && kovoRunFlagAllowsMode(f, 'prove'),
  ).map(f => `[${flagUsage(f)}]`)
  return [KOVO_RUN_FLAG_SPEC.prove.arg, ...optional].join(' ')
}

export function renderKovoRunExploreArgs(): string {
  return KOVO_RUN_FLAGS.filter(f => kovoRunFlagAllowsMode(f, 'explore'))
    .map(f => `[${flagUsage(f)}]`)
    .join(' ')
}

/** The one-line recipe of one registry mode contract: flags, mints, role chronology, anon control, params. */
export function renderOracleRecipe(canonical: string, m: OracleModeSpec): string {
  const roles = m.chronologyGroups.map(g => g.join(' ')).join(' > ')
  const optional = m.optionalRoles.length > 0 ? ` ? ${m.optionalRoles.join(' ')}` : ''
  const parts = [
    `kovo-run --prove ${canonical} --mode ${m.mode}`,
    `mint ${m.requiredMints.length > 0 ? m.requiredMints.join(' ') : '(none)'}`,
    `roles ${roles}${optional}`,
    ...(m.requiresAnonControl ? ['+anon denied control'] : []),
    ...(m.requiresHostWitness ? ['+host witness premise'] : []),
    ...(m.requiredParams.length > 0
      ? [
          `--args '${JSON.stringify(Object.fromEntries(m.requiredParams.map(x => [x.name, `<${x.type}>`])))}'`,
        ]
      : []),
  ]
  return parts.join(' | ')
}

const syntaxLine = (m: OracleModeSpec): string | undefined => {
  const { syntax } = m
  if (syntax.kind === 'delimiters')
    return `syntax: delimiters ${syntax.openDelim} ${syntax.closeDelim}`
  if (syntax.kind === 'boolean_style') return `syntax: boolean style ${syntax.booleanStyle}`
  return undefined
}

/** One registry mode's help block: recipe (roles / chronology / mints / params), role synonyms, syntax, example. */
export function renderModeHelp(canonical: string, m: OracleModeSpec): string[] {
  const aliases = Object.entries(m.roleAliases).map(([r, syn]) => `${r} <- ${syn.join(', ')}`)
  return [
    `mode ${m.mode} (${m.dialectId}):`,
    `  recipe: ${renderOracleRecipe(canonical, m)}`,
    ...(aliases.length > 0 ? [`  role synonyms: ${aliases.join('; ')}`] : []),
    ...m.requiredParams.map(x => `  param ${x.name} (${x.type}): ${x.summary}`),
    ...[syntaxLine(m)].flatMap(l => (l ? [`  ${l}`] : [])),
    '  example:',
    ...m.exampleScript.split('\n').map(l => `    ${l}`),
  ]
}
