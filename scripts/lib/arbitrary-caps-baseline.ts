/**
 * Baseline I/O + monotone ratchet policy for `scripts/check-no-arbitrary-caps.ts` (split from the checker; it
 * re-exports everything here). Per-file, per-rule counts only move down. Three one-time bootstraps exist, all keyed
 * on what the BASE baseline already ratchets: a scan root absent from `scopes`, a `scripts/` extension absent from
 * `scriptExts`, and a rule absent from `rules`. Once listed, counts are down-only against the base ref
 * (`scripts/lib/ratchet-base-compare.ts` loads the base baseline) like every other count.
 */
import { existsSync, readFileSync } from 'node:fs'
import { EMPTY_MOVE_LEDGER, evaluateAliasedCountBaseline } from './path-aliases.ts'
import type { PathMoveLedger } from './path-aliases.ts'

export type ArbitraryCapRule =
  | 'ARBITRARY-SLICE'
  | 'COUNT-CAP-CONST'
  | 'UNPAGED-STORE-READ'
  | 'WORDLIST-REGEX'
  | 'ALIASED-CAP-CONST'
  | 'CORE-WORDLIST-REGEX'
export const ARBITRARY_CAP_RULES: readonly ArbitraryCapRule[] = [
  'ARBITRARY-SLICE',
  'COUNT-CAP-CONST',
  'UNPAGED-STORE-READ',
  'WORDLIST-REGEX',
  'ALIASED-CAP-CONST',
  'CORE-WORDLIST-REGEX',
]
/** Rules a baseline without `rules` ratchets (it predates the aliased-name / core+protocol word-list rules). */
const LEGACY_RULES: readonly ArbitraryCapRule[] = [
  'ARBITRARY-SLICE',
  'COUNT-CAP-CONST',
  'UNPAGED-STORE-READ',
  'WORDLIST-REGEX',
]

export const DEFAULT_BASELINE_REL = 'scripts/arbitrary-caps-baseline.json'
export const SCAN_ROOT_REL = 'src/server'
/** Second scan root: rule (b) only, widened names (`SCRIPT_CAP_NAME_RES`); the checker itself is not scanned. */
export const SCRIPTS_SCAN_ROOT_REL = 'scripts'
export type ScanScope = typeof SCAN_ROOT_REL | typeof SCRIPTS_SCAN_ROOT_REL
export const ARBITRARY_CAP_SCOPES: readonly ScanScope[] = [SCAN_ROOT_REL, SCRIPTS_SCAN_ROOT_REL]
/** Extensions scanned under `scripts/` (every script dialect `check-no-new-mjs` admits, plus the legacy `.mjs`). */
export const SCRIPT_SCAN_EXTS: readonly string[] = ['ts', 'mts', 'cts', 'mjs']
/** `scripts/` extensions ratcheted by a baseline that predates `scriptExts`. */
const LEGACY_SCRIPT_EXTS: readonly string[] = ['ts', 'mjs']
export const fileExt = (name: string): string => name.slice(name.lastIndexOf('.') + 1)

export type ArbitraryCapCounts = Readonly<Record<string, Partial<Record<ArbitraryCapRule, number>>>>

export interface ArbitraryCapBaseline {
  readonly version: 1
  readonly description?: string
  /** Ratcheted scan roots (absent = `[SCAN_ROOT_REL]`, the pre-`scripts/` baseline). */
  readonly scopes?: readonly string[]
  /** Ratcheted `scripts/` file extensions (absent = {@link LEGACY_SCRIPT_EXTS}, the pre-`.mts` baseline). */
  readonly scriptExts?: readonly string[]
  /** Ratcheted rules (absent = the four legacy rules). */
  readonly rules?: readonly ArbitraryCapRule[]
  /** Repo-relative POSIX path -> per-rule count (only non-zero rules / files listed). */
  readonly files: Readonly<Record<string, Readonly<Partial<Record<ArbitraryCapRule, number>>>>>
}

export const EMPTY_BASELINE: ArbitraryCapBaseline = Object.freeze({ version: 1, files: {} })

export function loadBaseline(path: string): ArbitraryCapBaseline | null {
  if (!existsSync(path)) return null
  return parseBaseline(readFileSync(path, 'utf8'), path)
}

const isRule = (r: unknown): r is ArbitraryCapRule => ARBITRARY_CAP_RULES.some(k => k === r)

export function parseBaseline(raw: string, label: string): ArbitraryCapBaseline {
  const parsed = JSON.parse(raw) as Partial<ArbitraryCapBaseline>
  if (parsed.version !== 1 || typeof parsed.files !== 'object' || parsed.files === null) {
    throw new Error(`malformed arbitrary-caps baseline: ${label}`)
  }
  for (const [file, perRule] of Object.entries(parsed.files)) {
    for (const [rule, n] of Object.entries(perRule ?? {})) {
      if (!isRule(rule) || !Number.isSafeInteger(n) || (n as number) < 0) {
        throw new Error(
          `malformed arbitrary-caps baseline entry ${file} ${rule}=${String(n)}: ${label}`,
        )
      }
    }
  }
  const { scopes, scriptExts, rules } = parsed
  const knownScope = (s: unknown): boolean => ARBITRARY_CAP_SCOPES.some(k => k === s)
  if (scopes !== undefined && !(Array.isArray(scopes) && scopes.every(knownScope))) {
    throw new Error(`malformed arbitrary-caps baseline scopes ${JSON.stringify(scopes)}: ${label}`)
  }
  const knownExt = (e: unknown): boolean => SCRIPT_SCAN_EXTS.some(k => k === e)
  if (scriptExts !== undefined && !(Array.isArray(scriptExts) && scriptExts.every(knownExt))) {
    throw new Error(
      `malformed arbitrary-caps baseline scriptExts ${JSON.stringify(scriptExts)}: ${label}`,
    )
  }
  if (rules !== undefined && !(Array.isArray(rules) && rules.every(isRule))) {
    throw new Error(`malformed arbitrary-caps baseline rules ${JSON.stringify(rules)}: ${label}`)
  }
  return {
    version: 1,
    description: parsed.description,
    ...(scopes ? { scopes } : {}),
    ...(scriptExts ? { scriptExts } : {}),
    ...(rules ? { rules } : {}),
    files: parsed.files,
  }
}

/** Scan roots a baseline already ratchets (a baseline without `scopes` predates `scripts/` and covers `src/server`). */
const ratchetedScopes = (b: ArbitraryCapBaseline): readonly string[] => b.scopes ?? [SCAN_ROOT_REL]
const ratchetedScriptExts = (b: ArbitraryCapBaseline): readonly string[] =>
  b.scriptExts ?? LEGACY_SCRIPT_EXTS
/** Rules a baseline already ratchets. */
const ratchetedRules = (b: ArbitraryCapBaseline): readonly ArbitraryCapRule[] =>
  b.rules ?? LEGACY_RULES
/** A count the baseline does not ratchet yet (new scope / extension / rule): its first value is a one-time bootstrap. */
const isBootstrap = (b: ArbitraryCapBaseline, file: string, rule: ArbitraryCapRule): boolean =>
  !ratchetedScopes(b).some(s => file.startsWith(`${s}/`)) ||
  (file.startsWith(`${SCRIPTS_SCAN_ROOT_REL}/`) &&
    !ratchetedScriptExts(b).includes(fileExt(file))) ||
  !ratchetedRules(b).includes(rule)

/**
 * Base-relative ratchet: the candidate's committed baseline may never exceed the base ref's baseline (otherwise a
 * branch could raise its own allowance in the same diff that adds the hits). Returns one reason per raised count.
 */
export function compareBaselineToBase(
  base: ArbitraryCapBaseline,
  candidate: ArbitraryCapBaseline,
  ledger: PathMoveLedger = EMPTY_MOVE_LEDGER,
): string[] {
  const raised = ratchetedScopes(base)
    .filter(s => !ratchetedScopes(candidate).includes(s))
    .map(s => `scope ${s} dropped`)
  raised.push(
    ...ratchetedRules(base)
      .filter(r => !ratchetedRules(candidate).includes(r))
      .map(r => `rule ${r} dropped`),
  )
  raised.push(
    ...ratchetedScriptExts(base)
      .filter(e => !ratchetedScriptExts(candidate).includes(e))
      .map(e => `scripts extension .${e} dropped`),
  )
  // Conserved mass per ledger-linked group: a recorded move (scripts/path-moves.d) carries its allowance.
  const column = (b: ArbitraryCapBaseline, rule: ArbitraryCapRule): Record<string, number> =>
    Object.fromEntries(Object.entries(b.files).map(([file, counts]) => [file, counts[rule] ?? 0]))
  for (const rule of ARBITRARY_CAP_RULES) {
    for (const v of evaluateAliasedCountBaseline(
      column(candidate, rule),
      column(base, rule),
      ledger,
    )) {
      if (Object.keys(v.files).every(file => isBootstrap(base, file, rule))) continue
      raised.push(`${v.group.join(' + ')} ${rule} ${v.allowed} -> ${v.actual}`)
    }
  }
  return raised
}

/** Next baseline from current counts: decreases / deletions always apply; increases are refused unless `forceInit`. */
export function nextBaseline(
  prev: ArbitraryCapBaseline,
  counts: ArbitraryCapCounts,
  forceInit: boolean,
): { baseline: ArbitraryCapBaseline; refused: string[] } {
  const refused: string[] = []
  const files: Record<string, Partial<Record<ArbitraryCapRule, number>>> = {}
  for (const file of Object.keys(counts).sort()) {
    const base = prev.files[file]
    const entry: Partial<Record<ArbitraryCapRule, number>> = {}
    for (const rule of ARBITRARY_CAP_RULES) {
      const cur = counts[file]![rule] ?? 0
      const allowed = base?.[rule] ?? 0
      if (cur > allowed && !forceInit && !isBootstrap(prev, file, rule)) {
        refused.push(`${file} ${rule} ${allowed} -> ${cur}`)
        if (allowed > 0) entry[rule] = allowed
        continue
      }
      if (cur > 0) entry[rule] = cur
    }
    if (Object.keys(entry).length > 0) files[file] = entry
  }
  return {
    baseline: {
      version: 1,
      description:
        prev.description ??
        'Generated by scripts/check-no-arbitrary-caps.ts --update-baseline. Per-file, per-rule counts only move down.',
      scopes: ARBITRARY_CAP_SCOPES,
      scriptExts: SCRIPT_SCAN_EXTS,
      rules: ARBITRARY_CAP_RULES,
      files,
    },
    refused,
  }
}

/** Stable JSON, one line per file (small, reviewable diffs as the baseline moves down). */
export function serializeBaseline(baseline: ArbitraryCapBaseline): string {
  const entries = Object.keys(baseline.files)
    .sort()
    .map(file => {
      const perRule = baseline.files[file]!
      const body = ARBITRARY_CAP_RULES.filter(r => perRule[r] !== undefined)
        .map(r => `${JSON.stringify(r)}: ${perRule[r]}`)
        .join(', ')
      return `    ${JSON.stringify(file)}: { ${body} }`
    })
  const files = entries.length === 0 ? '{}' : `{\n${entries.join(',\n')}\n  }`
  const scopes = baseline.scopes ? `\n  "scopes": ${JSON.stringify(baseline.scopes)},` : ''
  const exts = baseline.scriptExts
    ? `\n  "scriptExts": ${JSON.stringify(baseline.scriptExts)},`
    : ''
  const rules = baseline.rules ? `\n  "rules": ${JSON.stringify(baseline.rules)},` : ''
  return `{\n  "version": 1,\n  "description": ${JSON.stringify(baseline.description ?? '')},${scopes}${exts}${rules}\n  "files": ${files}\n}\n`
}
