/**
 * The ONE canonical `kovo-run` CLI grammar + per-mode registry help (`layer: verify`): the flag table every parser,
 * usage line, tool schema and generated SDK doc (`kovo.d.ts`, `recipes.md`) renders from, plus the per-mode recipe /
 * help renderers over `ORACLE_SPEC_REGISTRY`. Lives in the verify layer so `renderKovoSdkDts` and the engine's
 * `kovo-run` parser (`engine/coding-swarm/kovo-run-render.ts`) share it without a layer inversion.
 */
import type { ProofScriptMatrixCell } from '../../core/ports/kovo-scan-runtime.ts'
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
  'parent-receipt',
  'cell',
  'args',
  'dry-run',
  'json',
  'premise',
  'as',
] as const
export type KovoRunFlag = (typeof KOVO_RUN_FLAGS)[number]
/**
 * The stdout format of one `kovo-run --prove` verdict (`engine/coding-swarm/kovo-run-prove-text.ts`): the compact plain
 * text, or the `--json` opt-in v2 document. A prove-mode `--json` selects `json`; its absence selects `text`.
 */
export type KovoRunProveOutput = 'text' | 'json'
/** `premise`: the zero-send `--premise` RBAC premise query (no script, no round, no request). */
export type KovoRunMode = 'explore' | 'prove' | 'premise'

/**
 * The ONE source of `kovo-run` flag documentation: every flag the parser accepts (`KOVO_RUN_FLAGS`) must have an entry
 * (compile-time exhaustive), and every usage / schema / tombstone text is rendered from it. `arg: null` = a switch.
 */
export const KOVO_RUN_FLAG_SPEC: Readonly<
  Record<KovoRunFlag, { arg: string | null; help: string; modes: readonly KovoRunMode[] }>
> = {
  prove: {
    arg: '<oracle>',
    help: 'prove mode: settle the script with this oracle via the kernel',
    modes: ['prove'],
  },
  mode: { arg: '<mode>', help: 'oracle mode', modes: ['prove'] },
  from: { arg: 'r<N>', help: 'replay explore script r<N> as the proof script', modes: ['prove'] },
  op: { arg: '<opId>', help: 'operation id the proof targets', modes: ['prove'] },
  path: { arg: '<targetPath>', help: 'target path the proof targets', modes: ['prove'] },
  hypothesis: { arg: '<text>', help: 'claimed impact recorded with the verdict', modes: ['prove'] },
  'guard-anchor': {
    arg: '<relPath:line>',
    help: 'intra_tenant_rbac: source role guard (decorator / middleware / role check) the host AST-verifies',
    modes: ['prove', 'premise'],
  },
  'guard-scope': {
    arg: '<target|sibling>',
    help: 'the anchored guard protects the probed route (target) or a non-self sibling resource router (sibling)',
    modes: ['prove', 'premise'],
  },
  'parent-receipt': {
    arg: '<id[,id]>',
    help: 'lineage: confirmed receipt id(s) of this run the proof chains from (host-validated; never a premise)',
    modes: ['prove'],
  },
  cell: {
    arg: '<persona>@<rowId>',
    help: 'replay ONE kovo.matrix cell (persona + rowId of an explore matrix result): each spec-form call narrows to it',
    modes: ['prove'],
  },
  args: {
    arg: "'<json>'",
    help: 'one JSON object read in the script as kovo.args.<key> (oracle params; explore too)',
    modes: ['explore', 'prove'],
  },
  'dry-run': {
    arg: null,
    help: 'static contract checklist only (no round, no request); never a required step: --prove preflights first',
    modes: ['prove'],
  },
  json: {
    arg: null,
    help: 'print an explore round or a --prove verdict (v2) as one JSON document (pipe to jq); a no-op with --premise',
    modes: ['explore', 'prove', 'premise'],
  },
  premise: {
    arg: "'<METHOD> <path>'",
    help:
      'zero-send intra_tenant_rbac premise query of one operation (witnesses, guard anchors, declared policy); ' +
      'argument-less: list every verified route guard anchor; sends no request',
    modes: ['premise'],
  },
  as: {
    arg: '<persona>',
    help: 'the configured persona the --premise query probes as',
    modes: ['premise'],
  },
}

/**
 * `--cell <persona>@<rowId>` as its closed typed value, or a usage error. The persona ends at the FIRST `@` (a row id
 * may carry `@`, e.g. `email=a@b.c`); both halves must be non-empty and the persona whitespace-free. Whether the
 * persona / row is a cell of the replayed call is the host matrix's check (`prove-matrix.ts`), never guessed here.
 */
export function parseKovoRunCell(text: string): ProofScriptMatrixCell | string {
  const at = text.indexOf('@')
  const persona = at < 0 ? '' : text.slice(0, at)
  const rowId = at < 0 ? '' : text.slice(at + 1)
  const blank = [...persona].some(c => c.trim() === '')
  if (persona === '' || rowId.trim() === '' || blank)
    return `--cell needs <persona>@<rowId> from a kovo.matrix result cell, e.g. bob@id=42 (got '${text}')`
  return Object.freeze({ persona, rowId })
}

export function kovoRunFlagAllowsMode(flag: KovoRunFlag, mode: KovoRunMode): boolean {
  return KOVO_RUN_FLAG_SPEC[flag].modes.includes(mode)
}

/** The mode a parsed flag set selects: `--prove` settles, `--premise` queries, anything else explores. */
export function kovoRunModeOf(flags: ReadonlySet<KovoRunFlag>): KovoRunMode {
  if (flags.has('prove')) return 'prove'
  return flags.has('premise') ? 'premise' : 'explore'
}

/** Why `flag` is not valid in `mode` (one actionable reason; the caller adds the help pointer). */
export function strayKovoRunFlagReason(flag: KovoRunFlag, mode: KovoRunMode): string {
  if (flag === 'premise') return '--premise is a zero-send query; it never combines with --prove'
  if (mode === 'premise') return `--${flag} is not valid with --premise (a zero-send premise query)`
  if (KOVO_RUN_FLAG_SPEC[flag].modes.includes('premise') && !kovoRunFlagAllowsMode(flag, 'prove'))
    return `--${flag} is only valid with --premise '<METHOD> <path>'`
  return mode === 'explore'
    ? `--${flag} is only valid with --prove <oracle>`
    : `--${flag} is only valid for explore runs (a prove verdict is already JSON)`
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

/** What follows `kovo-run` for the zero-send premise query (`--premise '<METHOD> <path>' --as <persona> ...`). */
export function renderKovoRunPremiseArgs(): string {
  const optional = KOVO_RUN_FLAGS.filter(
    f => f !== 'premise' && f !== 'as' && kovoRunFlagAllowsMode(f, 'premise'),
  ).map(f => `[${flagUsage(f)}]`)
  return [flagUsage('premise'), flagUsage('as'), ...optional].join(' ')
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
