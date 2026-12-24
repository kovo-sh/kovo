/**
 * The ONE canonical `kovo-run` CLI grammar (`layer: verify`): the flag table every parser, usage line, tool schema and
 * generated SDK doc (`kovo.d.ts`, `oracles/<oracle>.md`) renders from, plus the one-line per-mode recipe over
 * `ORACLE_SPEC_REGISTRY`. Lives in the verify layer so `renderKovoSdkDts`, the per-oracle docs and the engine's
 * `kovo-run` parser (`engine/coding-swarm/kovo-run-render.ts`) share it without a layer inversion.
 */
import {
  DEFAULT_PROVE_ROUND_TIMEOUT_MS,
  MAX_PROVE_ROUND_TIMEOUT_MS,
} from '../../run-safety-budgets.ts'
import type { OracleModeSpec } from './oracle-spec-registry.ts'

/**
 * The universal proof's oracle id: a bare `kovo-run --prove` (no `<oracle>` token) names it, and its rounds settle
 * through the witness-gated, fail-closed set settlement over every route row's `canSettle` (`prove-host-settlement.ts`)
 * instead of one declared oracle. Never a route, alias or kernel family name (`prove-host-settlement.ts` asserts it at
 * load), so it never shadows a declared oracle; a confirmed universal verdict reports the oracle that settled it.
 */
export const UNIVERSAL_PROVE_ORACLE = 'universal'

export const isUniversalProveOracle = (oracle: string): boolean => oracle === UNIVERSAL_PROVE_ORACLE

export const KOVO_RUN_FLAGS = [
  'prove',
  'mode',
  'from',
  'op',
  'path',
  'hypothesis',
  'parent-receipt',
  'args',
  'timeout-ms',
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
    arg: '[<oracle>]',
    help:
      'legacy alias of the proof mode (--prove <o> = --oracle <o>): a script calling kovo.prove({ probe }) already ' +
      'settles via the kernel through the one oracle its sealed facts admit (fails closed unless exactly one confirms)',
    modes: ['prove'],
  },
  mode: { arg: '<mode>', help: 'oracle mode (needs --oracle <o>)', modes: ['prove'] },
  from: {
    arg: 'r<N>',
    help: "replay your explore round r<N> (or any worker's: w<N>:r<M>) as the proof script, on the kovo.state it left",
    modes: ['prove'],
  },
  op: { arg: '<opId>', help: 'operation id the proof targets', modes: ['prove'] },
  path: { arg: '<targetPath>', help: 'target path the proof targets', modes: ['prove'] },
  hypothesis: { arg: '<text>', help: 'claimed impact recorded with the verdict', modes: ['prove'] },
  'parent-receipt': {
    arg: '<id[,id]>',
    help: 'lineage: confirmed receipt id(s) of this run the proof chains from (host-validated; never a premise)',
    modes: ['prove'],
  },
  args: {
    arg: "'<json>'",
    help: 'one JSON object read in the script as kovo.args.<key> (oracle params; explore too)',
    modes: ['explore', 'prove'],
  },
  'timeout-ms': {
    arg: '<ms>',
    help:
      `one round's wall clock in ms (default ${DEFAULT_PROVE_ROUND_TIMEOUT_MS}; a slow list / create round asks ` +
      `for more), clamped to ${MAX_PROVE_ROUND_TIMEOUT_MS} and the run's remaining wall clock`,
    modes: ['explore', 'prove'],
  },
  'dry-run': {
    arg: null,
    help: 'registry contract only (no round, no request); never a required step: --prove preflights first',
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
      'zero-send intra_tenant_rbac premise query of one operation (live role-denial witnesses, declared policy); ' +
      'sends no request',
    modes: ['premise'],
  },
  as: {
    arg: '<persona>',
    help: 'the configured persona the --premise query probes as',
    modes: ['premise'],
  },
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
    ? `--${flag} is only valid in proof mode (--oracle <o>, or the legacy --prove [<oracle>])`
    : `--${flag} is only valid for explore runs (a prove verdict is already JSON)`
}

export const flagUsage = (f: KovoRunFlag): string => {
  const { arg } = KOVO_RUN_FLAG_SPEC[f]
  return arg === null ? `--${f}` : `--${f} ${arg}`
}

/** The `--prove <oracle>` alias that names one oracle family (`engine/coding-swarm/kovo-run-render.ts` rewrites it). */
export const KOVO_RUN_ORACLE_FLAG = '--oracle'

/**
 * What follows `kovo-run` for every script run (`[--oracle <o>] [--mode <mode>] ... [--json]`): the ONE synopsis of the
 * unified command. A script that calls `kovo.prove(...)` (or names `--oracle <o>`) settles as a kernel verdict; any
 * other script explores once. The proof-only flags (`--mode`, `--from`, ...) take `--oracle <o>` or the legacy
 * `--prove [<oracle>]` alias, which stays accepted verbatim (`KOVO_RUN_FLAG_SPEC.prove`).
 */
export function renderKovoRunArgs(): string {
  const flags = KOVO_RUN_FLAGS.filter(
    f =>
      f !== 'prove' && (kovoRunFlagAllowsMode(f, 'prove') || kovoRunFlagAllowsMode(f, 'explore')),
  ).map(f => `[${flagUsage(f)}]`)
  return [`[${KOVO_RUN_ORACLE_FLAG} <o>]`, ...flags].join(' ')
}

/** What follows `kovo-run` for the zero-send premise query (`--premise '<METHOD> <path>' --as <persona> ...`). */
export function renderKovoRunPremiseArgs(): string {
  const optional = KOVO_RUN_FLAGS.filter(
    f => f !== 'premise' && f !== 'as' && kovoRunFlagAllowsMode(f, 'premise'),
  ).map(f => `[${flagUsage(f)}]`)
  return [flagUsage('premise'), flagUsage('as'), ...optional].join(' ')
}

/** The one-line recipe of one registry mode contract: flags, mints, role chronology, anon control, params. */
export function renderOracleRecipe(canonical: string, m: OracleModeSpec): string {
  const roles = m.chronologyGroups.map(g => g.join(' ')).join(' > ')
  const optional = m.optionalRoles.length > 0 ? ` ? ${m.optionalRoles.join(' ')}` : ''
  const parts = [
    `kovo-run ${KOVO_RUN_ORACLE_FLAG} ${canonical} --mode ${m.mode}`,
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
