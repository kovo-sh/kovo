#!/usr/bin/env node
/**
 * Fail-closed governance gate for the TP scenario registry (C103-W1-A, M4 / seam edge E1).
 *
 *   R1  `tests/parity/tp-scenarios/` holds only regular, non-symlink, flat `*.json` files.
 *   R2  every record is admitted by `decodeTpScenarioBytes` (the sole authority: strict UTF-8, unique-key JSON,
 *       closed `TpScenario` grammar, sorted `bodyHash16` stem, canonical bytes); two records with one meaning are
 *       rejected.
 *   R3  `tests/helpers/quirk-kit/substrates/**` holds only regular `.ts` files whose sole string literals are
 *       import/export module specifiers: every other token comes from `neutral-tokens.ts` imports (AST scan).
 *   R4  every record `active` at the merge base stays present and `active` (monotonic floor via
 *       `scripts/lib/registry-base.mts` + `scripts/lib/registry-inventory.mts`) unless a `Verdict-flip:` trailer
 *       sits on `<base>..HEAD`.
 *
 * Diagnostics are FIXED codes plus locations built only from schema paths, validated hash stems, closed substrate
 * ids, entry indices, and line/column numbers: record bytes, file names outside those shapes, and source literals
 * are never echoed (an anonymization gate must not leak what it rejects).
 *
 * CLI (exit 0 PASS / 1 violations / 2 unresolvable base, unreadable base, or bad arguments):
 *   node scripts/check-tp-scenarios.ts [--root <repo dir>] [--base <ref>]
 * The base defaults to `$KOVO_GATE_BASE_REF || main`.
 */
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join, posix, resolve } from 'node:path'
import ts from 'typescript-v6'
import {
  bodyHash16,
  decodeTpScenarioBytes,
  SUBSTRATE_IDS,
  type TpScenario,
} from './lib/tp-scenario.ts'
import {
  loadBaseRecords,
  resolveScenarioBase,
  trailersSinceBase,
  type TrailerKeys,
} from './lib/registry-base.mts'
import {
  buildInventory,
  diffInventory,
  type InventoryItem,
  type RegistryRecordCodec,
} from './lib/registry-inventory.mts'

const TP_SCENARIO_DIR = 'tests/parity/tp-scenarios'
const SUBSTRATE_DIR = 'tests/helpers/quirk-kit/substrates'
const VERDICT_FLIP_TRAILER = 'Verdict-flip'

type Rule = 'R1' | 'R2' | 'R3' | 'R4'
interface Violation {
  readonly rule: Rule
  readonly code: string
  /** Built only from safe material (see file header). */
  readonly where: string
}

interface ScenarioRecord {
  readonly scenario: TpScenario
}

const HASH_STEM_FILE_RE = /^[0-9a-f]{16}\.json$/
const SUBSTRATE_ID_SET: ReadonlySet<string> = new Set(SUBSTRATE_IDS)

/** A scenario file name is echoed only when it already has the closed hash-stem shape. */
function scenarioLabel(name: string, index: number): string {
  return `${TP_SCENARIO_DIR}/${HASH_STEM_FILE_RE.test(name) ? name : `entry#${index}`}`
}

/** A substrate path is echoed only when it is a flat `<closed substrate id>.ts`. */
function substrateLabel(rel: string, index: number): string {
  const safe = !rel.includes('/') && rel.endsWith('.ts') && SUBSTRATE_ID_SET.has(rel.slice(0, -3))
  return `${SUBSTRATE_DIR}/${safe ? rel : `entry#${index}`}`
}

type DirListing =
  | { readonly kind: 'missing' }
  | { readonly kind: 'not_directory' }
  | { readonly kind: 'listed'; readonly names: readonly string[] }

function listDir(abs: string): DirListing {
  let st
  try {
    st = lstatSync(abs)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { kind: 'missing' }
    throw err
  }
  if (!st.isDirectory()) return { kind: 'not_directory' }
  return { kind: 'listed', names: readdirSync(abs).sort() }
}

// ---- R1 + R2 ---------------------------------------------------------------------------------------------------------

function checkScenarios(
  root: string,
  out: Violation[],
): { readonly items: readonly InventoryItem<ScenarioRecord>[]; readonly count: number } {
  const listing = listDir(join(root, TP_SCENARIO_DIR))
  if (listing.kind === 'missing') return { items: [], count: 0 }
  if (listing.kind === 'not_directory') {
    out.push({ rule: 'R1', code: 'registry_not_directory', where: TP_SCENARIO_DIR })
    return { items: [], count: 0 }
  }
  const items: InventoryItem<ScenarioRecord>[] = []
  const meaningOwner = new Map<string, string>()
  listing.names.forEach((name, index) => {
    const where = scenarioLabel(name, index)
    const st = lstatSync(join(root, TP_SCENARIO_DIR, name))
    if (st.isSymbolicLink()) return out.push({ rule: 'R1', code: 'symlink', where })
    if (!st.isFile()) return out.push({ rule: 'R1', code: 'not_regular_file', where })
    if (!name.endsWith('.json')) return out.push({ rule: 'R1', code: 'not_json', where })
    const decoded = decodeTpScenarioBytes(
      name.slice(0, -'.json'.length),
      readFileSync(join(root, TP_SCENARIO_DIR, name)),
    )
    if (!decoded.ok)
      return out.push({
        rule: 'R2',
        code: decoded.error.code,
        where: `${where} at ${decoded.error.path}`,
      })
    const prior = meaningOwner.get(decoded.bodyHash16)
    if (prior !== undefined)
      return out.push({
        rule: 'R2',
        code: 'duplicate_meaning',
        where: `${where} (same as ${prior})`,
      })
    meaningOwner.set(decoded.bodyHash16, where)
    items.push({ file: `${TP_SCENARIO_DIR}/${name}`, record: { scenario: decoded.scenario } })
    return undefined
  })
  return { items, count: listing.names.length }
}

// ---- R3 ----------------------------------------------------------------------------------------------------------------

/** The only admitted string literal: the module specifier of an import / export-from declaration. */
function isModuleSpecifier(node: ts.Node): boolean {
  const p = node.parent
  return (
    (ts.isImportDeclaration(p) || ts.isExportDeclaration(p)) &&
    p.moduleSpecifier !== undefined &&
    p.moduleSpecifier === node
  )
}

function literalText(node: ts.Node): string | null {
  if (
    ts.isStringLiteral(node) ||
    ts.isNoSubstitutionTemplateLiteral(node) ||
    ts.isTemplateHead(node) ||
    ts.isTemplateMiddle(node) ||
    ts.isTemplateTail(node)
  )
    return node.text
  if (ts.isRegularExpressionLiteral(node)) return node.text
  return null
}

function scanSubstrate(source: string, where: string, out: Violation[]): void {
  const sf = ts.createSourceFile(
    'substrate.ts',
    source,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  )
  const visit = (node: ts.Node): void => {
    const text = literalText(node)
    // An empty literal carries no vocabulary; every non-empty one must come from a neutral-token import.
    if (text !== null && text !== '' && !isModuleSpecifier(node)) {
      const { line, character } = sf.getLineAndCharacterOfPosition(node.getStart(sf))
      out.push({
        rule: 'R3',
        code: 'free_string_literal',
        where: `${where}:${line + 1}:${character + 1}`,
      })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

function checkSubstrates(root: string, out: Violation[]): number {
  let index = 0
  let scanned = 0
  const walk = (rel: string): void => {
    const listing = listDir(join(root, SUBSTRATE_DIR, rel))
    if (listing.kind === 'missing') return
    if (listing.kind === 'not_directory') {
      out.push({ rule: 'R3', code: 'substrate_dir_not_directory', where: SUBSTRATE_DIR })
      return
    }
    for (const name of listing.names) {
      const child = rel === '' ? name : posix.join(rel, name)
      const where = substrateLabel(child, index++)
      const st = lstatSync(join(root, SUBSTRATE_DIR, child))
      if (st.isSymbolicLink()) out.push({ rule: 'R3', code: 'substrate_symlink', where })
      else if (st.isDirectory()) walk(child)
      else if (!st.isFile()) out.push({ rule: 'R3', code: 'substrate_not_regular_file', where })
      else if (!name.endsWith('.ts')) out.push({ rule: 'R3', code: 'substrate_not_ts', where })
      else {
        scanned += 1
        scanSubstrate(readFileSync(join(root, SUBSTRATE_DIR, child), 'utf8'), where, out)
      }
    }
  }
  walk('')
  return scanned
}

// ---- R4 ----------------------------------------------------------------------------------------------------------------

class BaseRecordRejected extends Error {}

const SCENARIO_CODEC: RegistryRecordCodec<ScenarioRecord> = {
  parse: (text, label) => {
    const name = posix.basename(label)
    const decoded = decodeTpScenarioBytes(
      name.endsWith('.json') ? name.slice(0, -'.json'.length) : name,
      new TextEncoder().encode(text),
    )
    if (!decoded.ok) throw new BaseRecordRejected(decoded.error.code)
    return { scenario: decoded.scenario }
  },
  id: rec => bodyHash16(rec.scenario),
  immutableFields: [],
  isActive: rec => rec.scenario.status.kind === 'active',
  field: () => undefined,
}

/**
 * `resolve`: base = `baseArg ?? ($KOVO_GATE_BASE_REF || 'main')`, fail closed when unresolvable (the CLI contract).
 * `skip_no_base`: no base was given to `check-zero-contention-registries.ts`, whose per-item floors (legacy freeze,
 * OSS TP corpus) all skip the base diff in that case; R1-R3 still run.
 */
export type TpScenarioFloorRequest =
  | { readonly kind: 'resolve'; readonly baseArg: string | null }
  | { readonly kind: 'skip_no_base' }

type FloorOutcome =
  | { readonly kind: 'checked'; readonly baseCommit: string; readonly skippedBaseRecords: number }
  | { readonly kind: 'skipped' }
  | { readonly kind: 'fatal'; readonly code: 'unresolvable_base' | 'base_read_failed' }

function checkActiveFloor(
  root: string,
  request: TpScenarioFloorRequest,
  current: readonly InventoryItem<ScenarioRecord>[],
  out: Violation[],
): FloorOutcome {
  if (request.kind === 'skip_no_base') return { kind: 'skipped' }
  const base = resolveScenarioBase({ root, baseArg: request.baseArg, env: process.env })
  if (base.kind === 'unresolvable') return { kind: 'fatal', code: 'unresolvable_base' }
  let baseItems: readonly InventoryItem<ScenarioRecord>[]
  let skippedBaseRecords: number
  let trailers: TrailerKeys
  try {
    const loaded = loadBaseRecords(root, base, TP_SCENARIO_DIR, SCENARIO_CODEC)
    baseItems = loaded.kind === 'loaded' ? loaded.items : []
    skippedBaseRecords = loaded.kind === 'loaded' ? loaded.warnings.length : 0
    trailers = trailersSinceBase(root, base)
  } catch {
    // git failure text can name base-tree paths: report the fixed code only (fail closed, exit 2).
    return { kind: 'fatal', code: 'base_read_failed' }
  }
  const diff = diffInventory(
    buildInventory(TP_SCENARIO_DIR, baseItems, SCENARIO_CODEC),
    buildInventory(TP_SCENARIO_DIR, current, SCENARIO_CODEC),
    SCENARIO_CODEC,
  )
  if (!trailers.has(VERDICT_FLIP_TRAILER))
    for (const id of diff.floorRegressions)
      out.push({
        rule: 'R4',
        code: 'active_floor_regression',
        where: `${TP_SCENARIO_DIR}/${id}.json`,
      })
  return { kind: 'checked', baseCommit: base.commit, skippedBaseRecords }
}

/** Every line is a fixed-code diagnostic (see file header); `fatal` = the base could not be read (exit 2). */
export type TpScenarioGateResult =
  | { readonly kind: 'ok'; readonly summary: string; readonly warnings: readonly string[] }
  | { readonly kind: 'violations'; readonly lines: readonly string[] }
  | { readonly kind: 'fatal'; readonly lines: readonly string[] }

/** R1-R4 over `root`; never throws on record content and never echoes it. */
export function checkTpScenarios(
  root: string,
  floorRequest: TpScenarioFloorRequest,
): TpScenarioGateResult {
  const violations: Violation[] = []
  const scenarios = checkScenarios(root, violations)
  const substrates = checkSubstrates(root, violations)
  const floor = checkActiveFloor(root, floorRequest, scenarios.items, violations)
  const lines = violations.map(v => `FAIL [${v.rule}:${v.code}] ${v.where}`)
  if (floor.kind === 'fatal')
    return {
      kind: 'fatal',
      lines: [...lines, `FAIL [R4:${floor.code}] merge base for ${TP_SCENARIO_DIR}`],
    }
  if (lines.length > 0) return { kind: 'violations', lines }
  const warnings =
    floor.kind === 'checked' && floor.skippedBaseRecords > 0
      ? [`WARN [R4:malformed_base_record] ${floor.skippedBaseRecords} base record(s) skipped`]
      : []
  const floorText =
    floor.kind === 'checked'
      ? `active floor vs base ${floor.baseCommit.slice(0, 12)}`
      : 'active floor skipped (no --base / KOVO_GATE_BASE_REF)'
  return {
    kind: 'ok',
    summary: `${scenarios.count} scenario(s), ${substrates} substrate file(s), ${floorText}`,
    warnings,
  }
}

// ---- CLI ---------------------------------------------------------------------------------------------------------------

function parseArgs(argv: readonly string[]): { root: string; baseArg: string | null } | null {
  let root = process.cwd()
  let baseArg: string | null = null
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    const value = argv[i + 1]
    if ((arg !== '--root' && arg !== '--base') || value === undefined || value === '') return null
    if (arg === '--root') root = resolve(value)
    else baseArg = value
    i += 1
  }
  return { root, baseArg }
}

export function main(argv: readonly string[]): number {
  const args = parseArgs(argv)
  if (args === null) {
    console.error('check-tp-scenarios: usage: [--root <repo dir>] [--base <ref>]')
    return 2
  }
  const result = checkTpScenarios(args.root, { kind: 'resolve', baseArg: args.baseArg })
  switch (result.kind) {
    case 'ok':
      for (const w of result.warnings) console.error(w)
      console.log(`check-tp-scenarios: PASS (${result.summary})`)
      return 0
    case 'violations':
      for (const line of result.lines) console.error(line)
      console.error(`check-tp-scenarios: ${result.lines.length} violation(s)`)
      return 1
    case 'fatal':
      for (const line of result.lines) console.error(line)
      return 2
    default: {
      const never: never = result
      throw new Error(`unhandled tp-scenario gate result ${JSON.stringify(never)}`)
    }
  }
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
