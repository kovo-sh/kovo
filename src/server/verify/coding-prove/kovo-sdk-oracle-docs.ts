/**
 * Per-oracle contract docs (`layer: verify`): one Markdown file per `ORACLE_SPEC_REGISTRY` entry, served read-only at
 * `/kovo-sdk/oracles/<canonical>.md` beside `kovo.d.ts` (`KOVO_SDK_DOCS`). Each file is the oracle's whole registry
 * contract: summary, aliases, settlement, every mode's one-line recipe (mints, role chronology, anon control, params),
 * role synonyms, syntax, the runnable example script, and the doc of every role tag its modes read. Workers open one
 * file on demand with `cat` / `rg`; no prompt carries it. Documentation only: the host stays the sole validator.
 */
import { KOVO_RUN_ORACLE_FLAG, renderOracleRecipe } from './kovo-run-grammar.ts'
import {
  ORACLE_SPEC_REGISTRY,
  type OracleModeSpec,
  type OracleSpec,
  type V8FamilyModeSpec,
} from './oracle-spec-registry.ts'
import { bindableSynonymsOf, modeRoles } from './prove-explicit-binding-keys.ts'
import { SDK_SURFACE_SPEC } from './sdk-surface-spec.ts'

/** The per-oracle docs' directory under `/kovo-sdk`. */
export const KOVO_SDK_ORACLE_DOCS_DIR = 'oracles'

/** `oracles/<canonical>.md`: the doc path of one oracle under `/kovo-sdk`. */
export const oracleDocPathOf = (canonical: string): string =>
  `${KOVO_SDK_ORACLE_DOCS_DIR}/${canonical}.md`

const code = (s: string): string => `\`${s}\``

function syntaxLine(m: OracleModeSpec): string | null {
  const { syntax } = m
  if (syntax.kind === 'delimiters')
    return `syntax: delimiters ${code(syntax.openDelim)} ${code(syntax.closeDelim)}`
  if (syntax.kind === 'boolean_style') return `syntax: boolean style ${code(syntax.booleanStyle)}`
  return null
}

/** One registry mode: recipe, role synonyms, params, syntax, then the runnable example script. */
function modeSection(canonical: string, m: OracleModeSpec): readonly string[] {
  const synonyms = bindableSynonymsOf(m).map(([r, syn]) => `${r} <- ${syn.join(', ')}`)
  const syntax = syntaxLine(m)
  return [
    `## Mode ${code(m.mode)} (dialect ${code(m.dialectId)})`,
    '',
    `- recipe: ${code(renderOracleRecipe(canonical, m))}`,
    ...(synonyms.length > 0 ? [`- role synonyms: ${synonyms.join('; ')}`] : []),
    ...m.requiredParams.map(p => `- param ${code(p.name)} (${p.type}): ${p.summary}`),
    ...(syntax !== null ? [`- ${syntax}`] : []),
    '',
    '```ts',
    m.exampleScript,
    '```',
    '',
  ]
}

/**
 * One v8 mode in one line, from the compiled contract alone: the denied control slot(s) the kernel's control-legitimacy
 * stage reads, the probe slot, and every required slot in host order (`>` separates causally ordered groups).
 */
function v8ModeGist(m: V8FamilyModeSpec): string {
  const order = m.chronologyGroups.map(g => g.join(' ')).join(' > ')
  return (
    `- ${code(m.mode)} in one line: bind ${m.controlRoles.map(code).join(' / ')} (the denied control the kernel ` +
    `reads) and ${code(m.probeRole)} (the probe); required slots in host order: ${code(order)}`
  )
}

/** The one submit line of an oracle family: the unified `kovo-run --oracle <o>` command (`--prove <o>` = alias). */
const submitLineOf = (oracle: string): string =>
  `kovo-run ${KOVO_RUN_ORACLE_FLAG} ${oracle} [--mode <mode>] <<'EOF' ... EOF`

function headerLines(spec: OracleSpec): readonly string[] {
  if (spec.kind === 'v8_family')
    return [
      `- kernel v8 family${spec.modes.length > 0 ? '' : ' (no script-mode role contract)'}`,
      ...(spec.modes.length > 0
        ? [`- modes (${code('--mode')}): ${spec.modes.map(m => code(m.mode)).join(', ')}`]
        : []),
      ...spec.modes.map(v8ModeGist),
      `- submit: ${code(submitLineOf(spec.canonicalName))}`,
    ]
  return [
    ...(spec.aliases.length > 0 ? [`- aliases: ${spec.aliases.map(code).join(', ')}`] : []),
    `- settlement: ${code(spec.settlement)} (exclusive per-origin quiesce lease), kernel class ${code(spec.kernelVulnClass)}`,
    ...(spec.defaultMode !== undefined ? [`- default mode: ${code(spec.defaultMode)}`] : []),
    ...(spec.note !== undefined ? [`- note: ${spec.note}`] : []),
    `- submit: ${code(submitLineOf(spec.canonicalName))}`,
  ]
}

/** The `KovoExchangeRole` catalog doc of a registry role (the catalog derives every registry role: throws otherwise). */
function roleDocOf(role: string): string {
  const doc = SDK_SURFACE_SPEC.exchangeRoles[role]
  if (doc === undefined)
    throw new Error(`kovo-sdk-oracle-docs: role '${role}' is not in KovoExchangeRole`)
  return doc
}

/** `oracles/<canonical>.md` of one registry entry (deterministic: same registry, same bytes). */
export function renderOracleDoc(spec: OracleSpec): string {
  const roles = [...new Set(spec.modes.flatMap(m => modeRoles(m)))].sort()
  return [
    `# Oracle ${code(spec.canonicalName)}`,
    '',
    spec.summary,
    '',
    ...headerLines(spec),
    '',
    ...spec.modes.flatMap(m => modeSection(spec.canonicalName, m)),
    ...(roles.length > 0
      ? [
          "## Slots (`kovo.probe(fn)`, `kovo.control(fn)`, `kovo.control('<slot>', fn)`)",
          '',
          ...roles.map(r => `- ${code(r)}: ${roleDocOf(r)}`),
          '',
        ]
      : []),
  ].join('\n')
}

/** One `oracles/<canonical>.md` per `ORACLE_SPEC_REGISTRY` entry, keyed by path under `/kovo-sdk` (`KOVO_SDK_DOCS`). */
export const KOVO_SDK_ORACLE_DOCS: Readonly<Record<string, () => string>> = Object.freeze(
  Object.fromEntries(
    ORACLE_SPEC_REGISTRY.map(s => [oracleDocPathOf(s.canonicalName), () => renderOracleDoc(s)]),
  ),
)
