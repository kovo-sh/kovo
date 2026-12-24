#!/usr/bin/env node
/**
 * Per-oracle module index generator (Golden Architecture Law #8; same train-time generated pattern as
 * `scripts/gen-causal-effects-index.mts`, registered as the `oracle-modules` kind in `scripts/lib/zero-contention-kinds.mts`).
 *
 * Discovers every route row `src/server/verify/coding-prove/oracles/<canonical>.route.ts` and every flat route
 * settlement `oracles/<name>.settle.ts`, and writes
 *   - `oracles/generated-oracle-specs.ts`: `GENERATED_ROUTE_SPECS`, every route row's `spec`, keyed by canonical name in
 *     `menuRank` order (the routing-table / oracle-menu order `oracle-spec-registry.ts` compiles), plus
 *     `GENERATED_ROUTE_CAN_SETTLE`: every route row's `canSettle(facts)` candidate predicate in the same order (the
 *     universal `kovo-run --prove` set settlement's candidate set) followed by every kernel v8 family candidate
 *     `oracles/<family>.candidate.ts` (`canSettle`, by name), whose `roleSlots` land in `GENERATED_CANDIDATE_ROLE_SLOTS`,
 *     and
 *   - `oracles/generated-oracle-settlements.ts`: `GENERATED_ROUTE_SETTLEMENTS`, every flat route settlement keyed by its
 *     snake_case settlement arm (`<name>` with `-` -> `_`; `route-settlement-dispatch.ts` settles that arm there); it
 *     value-imports settlement modules only.
 *     The same file holds `GENERATED_PROJECTOR_SETTLEMENTS`: every custody builder `projector/builders/<name>.ts`
 *     (`export const settle: ProjectorSettle`) keyed the same way, for the arms settled through their pure projector;
 *     and `GENERATED_ARM_PREPARATIONS`: every host preparation `preparations/<name>.ts` (`export const prepare: ArmPrepare`)
 *     of such an arm, the step that sends what its builder reads.
 *   - `oracles/generated-oracle-projectors.ts`: `GENERATED_ORACLE_PROJECTORS`, every DJBLH universal fact projector
 *     `oracles/<family>.projector.ts` keyed by family (sorted); `sdk-minimal-surface.ts` settles `kovo.prove` through it,
 *   - and, for this checkout only (never under another `--root`), `projector/generated-kovo-minimal.d.ts`: the
 *     7-member minimal `kovo.d.ts` rendered by `sdk-minimal-surface.ts` (loaded only once the projector index is fresh, so a stale index never breaks its
 *     own regeneration). `--check` and `checkGeneratedIndex` (the zero-contention kind contract) gate all four.
 * A new oracle is one new route row (+ its settlement) plus a regen; no settlement table or hub is hand-edited, so
 * parallel oracle lanes never contend (the merge train regenerates the outputs on a conflict).
 *
 * Discovery is AST-only (TypeScript parser, no evaluation) and fails closed on any ambiguity:
 *   - every entry of `oracles/` is a `<canonical>.route.ts` route row, a flat `<name>.settle.ts` route settlement, a
 *     flat `<name>.variant.ts`, a companion helper directory or a generated output;
 *   - a flat `<name>.settle.ts` / `<name>.variant.ts` name is `[a-z][a-z0-9_-]*`; a route settlement declares exactly one
 *     top-level `export const settle`, and its snake_case key is claimed by no other route settlement and no module name;
 *   - every entry of `projector/builders/` is a `<name>.ts` declaring exactly one top-level `export const settle`, whose key
 *     no other builder and no route settlement claims;
 *   - every entry of `preparations/` is a `<name>.ts` declaring exactly one top-level `export const prepare`, whose key no
 *     other preparation claims and one builder settles;
 *   - a directory named after a flat `<name>.settle.ts` / `<name>.variant.ts`, its family's `<name>.projector.ts` or its
 *     arm's custody builder `projector/builders/<name>.ts` is that name's companion helper directory: only `*.obligation.ts`, `*.variant.ts`, `owner-binding.ts` and
 *     `reject-notes.ts` files;
 *   - a route row declares exactly one top-level `export const spec` initialized by an object literal whose
 *     `menuRank` is a non-negative integer literal, unique across route rows (its canonical name is checked at load),
 *     and exactly one top-level `export const canSettle` (its universal set-settlement candidate predicate);
 *   - a v8 family candidate `<family>.candidate.ts` (`[a-z][a-z0-9_]*`, never a route row's name) declares exactly one
 *     top-level `export const canSettle` and one `export const roleSlots` (its family is checked at load);
 *   - a universal fact projector `<family>.projector.ts` (`[a-z][a-z0-9_]*`) declares exactly one top-level
 *     `export const projector = <builder>({ family: '<family>', ... })`, `<builder>` one of `PROJECTOR_BUILDERS`
 *     (`defineSlotProjector`, `defineIdSlotProjector`, `defineGraphProjector`), whose `family` literal is its file
 *     name.
 * `GENERATED_ARM_SETTLEMENTS` merges both settlement indexes into the exhaustive `ArmSettlementTable`: an arm neither
 * one claims is a tsc error.
 *
 * Usage:
 *   node scripts/gen-oracle-module-index.mts --check   # verify both committed outputs are fresh (default)
 *   node scripts/gen-oracle-module-index.mts --write   # regenerate both outputs
 *   node scripts/gen-oracle-module-index.mts --root <repo dir> [--check|--write]
 * Exit 0 fresh / written, 1 stale, missing or invalid discovery, 2 usage error.
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { unwrapExpression } from './lib/ts-unwrap-expression.mts'
import type { GeneratedIndexCheck, GeneratedIndexDrift } from './lib/zero-contention-kinds.mts'

const ORACLES_DIR_REL = 'src/server/verify/coding-prove/oracles'
const BUILDERS_DIR_REL = 'src/server/verify/coding-prove/projector/builders'
const PREPARATIONS_DIR_REL = 'src/server/verify/coding-prove/preparations'
const SPECS_FILE = 'generated-oracle-specs.ts'
const SETTLEMENTS_FILE = 'generated-oracle-settlements.ts'
const PROJECTORS_FILE = 'generated-oracle-projectors.ts'
const SPECS_REL = `${ORACLES_DIR_REL}/${SPECS_FILE}`
const SETTLEMENTS_REL = `${ORACLES_DIR_REL}/${SETTLEMENTS_FILE}`
const PROJECTORS_REL = `${ORACLES_DIR_REL}/${PROJECTORS_FILE}`
const MINIMAL_DTS_REL = 'src/server/verify/coding-prove/projector/generated-kovo-minimal.d.ts'
const OWN_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const PROJECTOR_SUFFIX = '.projector.ts'
const ROUTE_SPEC_SUFFIX = '.route.ts'
const ROUTE_SETTLE_SUFFIX = '.settle.ts'
const CANDIDATE_SUFFIX = '.candidate.ts'
const VARIANT_SUFFIX = '.variant.ts'
const HELPER_SUFFIXES: readonly string[] = ['.obligation.ts', VARIANT_SUFFIX]
const HELPER_FILES: ReadonlySet<string> = new Set(['owner-binding.ts', 'reject-notes.ts'])
const ROW_HELPERS_IMPORT = '../oracle-spec-row-helpers.ts'
const CONTRACT_IMPORT = '../oracle-module-contract.ts'
// oxfmt print width (`.oxfmtrc.json`): a longer index entry is emitted in oxfmt's wrapped form.
const OXFMT_PRINT_WIDTH = 100
const GENERATED_HEADER = [
  '// GENERATED by scripts/gen-oracle-module-index.mts: DO NOT EDIT.',
  '// Regenerate: node scripts/gen-oracle-module-index.mts --write',
]

/** One built-in route row `oracles/<id>.route.ts` and its routing-table position. */
export interface DiscoveredRouteSpec {
  readonly id: string
  readonly menuRank: number
}

/** One settlement or preparation module (`oracles/`, `projector/builders/`, `preparations/`), keyed by its snake_case settlement arm. */
export interface DiscoveredRouteSettlement {
  readonly key: string
  readonly file: string
}

export interface DiscoveredOracleIndex {
  /** Sorted by `menuRank`. */
  readonly routes: readonly DiscoveredRouteSpec[]
  /** Kernel v8 family candidates `oracles/<id>.candidate.ts`, sorted by id. */
  readonly candidates: readonly string[]
  /** Sorted by key. */
  readonly routeSettlements: readonly DiscoveredRouteSettlement[]
  /** Projector settlements `projector/builders/<file>`, sorted by key. */
  readonly projectorSettlements: readonly DiscoveredRouteSettlement[]
  /** Host preparations `preparations/<file>` of projector-settled arms, sorted by key. */
  readonly preparations: readonly DiscoveredRouteSettlement[]
  /** Universal fact projector families `oracles/<family>.projector.ts`, sorted. */
  readonly projectors: readonly string[]
}

type DiscoveryResult =
  | ({ readonly ok: true } & DiscoveredOracleIndex)
  | { readonly ok: false; readonly errors: readonly string[] }

/** `[a-z][a-z0-9_]*`, checked per character (a closed identifier grammar, not a semantic match). */
function isOracleName(name: string): boolean {
  if (name.length === 0) return false
  for (let i = 0; i < name.length; i++) {
    const c = name[i]!
    const lower = c >= 'a' && c <= 'z'
    if (i === 0 ? !lower : !(lower || (c >= '0' && c <= '9') || c === '_')) return false
  }
  return true
}

/** `[a-z][a-z0-9_-]*`: a flat route settlement / variant / helper name (kebab or snake case). */
function isRouteSettlementName(name: string): boolean {
  return name.length > 0 && isOracleName(name.replaceAll('-', '_'))
}

/** The snake_case settlement arm key of a flat route settlement name. */
const routeSettlementKey = (name: string): string => name.replaceAll('-', '_')

const byCodePoint = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

function isExported(stmt: ts.VariableStatement): boolean {
  return (ts.getModifiers(stmt) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
}

/** Every top-level `export const <name>` declaration of `sf` (the AST anchor of a module file's contract export). */
function exportedConsts(sf: ts.SourceFile, name: string): ts.VariableDeclaration[] {
  const out: ts.VariableDeclaration[] = []
  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt) || !isExported(stmt)) continue
    if ((stmt.declarationList.flags & ts.NodeFlags.Const) === 0) continue
    for (const d of stmt.declarationList.declarations)
      if (ts.isIdentifier(d.name) && d.name.text === name) out.push(d)
  }
  return out
}

function parse(file: string, text: string): ts.SourceFile {
  return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
}

function propertyOf(obj: ts.ObjectLiteralExpression, name: string): ts.Expression | null {
  const hits = obj.properties.filter(
    (p): p is ts.PropertyAssignment =>
      ts.isPropertyAssignment(p) && ts.isIdentifier(p.name) && p.name.text === name,
  )
  return hits.length === 1 ? unwrapExpression(hits[0]!.initializer) : null
}

/** The fail-closed reasons one v8 family candidate `oracles/<id>.candidate.ts` cannot be discovered. */
function scanCandidate(rel: string, text: string): string[] {
  const sf = parse(rel, text)
  return ['canSettle', 'roleSlots'].flatMap(name => {
    const n = exportedConsts(sf, name).length
    return n === 1
      ? []
      : [`${rel}: expected exactly one top-level \`export const ${name}\`, found ${n}`]
  })
}

/**
 * The projector builders a `.projector.ts` may call (`projector/universal-fact-projector.ts`,
 * `projector/exchange-id-projector.ts`); `tests/djblh-w1a0-projector-builders.test.ts` pins it to their exports.
 */
export const PROJECTOR_BUILDERS: readonly string[] = [
  'defineGraphProjector',
  'defineIdSlotProjector',
  'defineSlotProjector',
]

/** The fail-closed reasons one universal fact projector `oracles/<family>.projector.ts` cannot be discovered. */
function scanProjector(rel: string, family: string, text: string): string[] {
  const decls = exportedConsts(parse(rel, text), 'projector')
  if (decls.length !== 1)
    return [
      `${rel}: expected exactly one top-level \`export const projector\`, found ${decls.length}`,
    ]
  const init = decls[0]!.initializer
  const call = init === undefined ? null : unwrapExpression(init)
  const builder =
    call !== null &&
    ts.isCallExpression(call) &&
    ts.isIdentifier(call.expression) &&
    PROJECTOR_BUILDERS.includes(call.expression.text)
  const spec = builder ? call.arguments[0] : undefined
  const obj = spec === undefined ? null : unwrapExpression(spec)
  const lit = obj !== null && ts.isObjectLiteralExpression(obj) ? propertyOf(obj, 'family') : null
  return lit !== null && ts.isStringLiteral(lit) && lit.text === family
    ? []
    : [
        `${rel}: \`projector\` must be \`define*Projector({ family: '${family}', ... })\` ` +
          `(one of ${PROJECTOR_BUILDERS.join(', ')})`,
      ]
}

/** The `menuRank` of one route row `oracles/<id>.route.ts` (or the fail-closed reasons it cannot be discovered). */
function scanRouteSpec(rel: string, text: string): number | { errors: string[] } {
  const sf = parse(rel, text)
  const predicates = exportedConsts(sf, 'canSettle').length
  if (predicates !== 1)
    return {
      errors: [
        `${rel}: expected exactly one top-level \`export const canSettle\` (the universal candidate predicate), ` +
          `found ${predicates}`,
      ],
    }
  const decls = exportedConsts(sf, 'spec')
  if (decls.length !== 1)
    return {
      errors: [
        `${rel}: expected exactly one top-level \`export const spec\`, found ${decls.length}`,
      ],
    }
  const init = decls[0]!.initializer
  const obj = init === undefined ? null : unwrapExpression(init)
  if (obj === null || !ts.isObjectLiteralExpression(obj))
    return { errors: [`${rel}: \`spec\` must be initialized by an object literal`] }
  const rank = propertyOf(obj, 'menuRank')
  const value = rank !== null && ts.isNumericLiteral(rank) ? Number(rank.text) : null
  if (value === null || !Number.isSafeInteger(value) || value < 0)
    return { errors: [`${rel}: \`menuRank\` must be a non-negative integer literal`] }
  return value
}

/** A flat file `<dirRel>/<name><suffix>` whose `<name>` is a route settlement name (or the reason it is not). */
function flatName(
  rootDir: string,
  dirRel: string,
  entry: string,
  suffix: string,
): string | { error: string } {
  const name = entry.endsWith(suffix) ? entry.slice(0, -suffix.length) : ''
  if (isRouteSettlementName(name) && statSync(join(rootDir, dirRel, entry)).isFile()) return name
  return {
    error: `${dirRel}/${entry}: not a file named <lowercase [a-z][a-z0-9_-]* name>${suffix}`,
  }
}

/** One module `<dirRel>/<name><suffix>` exporting one `binding` (or its fail-closed reasons). */
function scanSettlement(
  rootDir: string,
  dirRel: string,
  entry: string,
  suffix: string,
  binding: 'settle' | 'prepare' = 'settle',
): DiscoveredRouteSettlement | { errors: string[] } {
  const name = flatName(rootDir, dirRel, entry, suffix)
  if (typeof name !== 'string') return { errors: [name.error] }
  const rel = `${dirRel}/${entry}`
  const n = exportedConsts(parse(rel, readFileSync(join(rootDir, rel), 'utf8')), binding)
  if (n.length !== 1)
    return {
      errors: [
        `${rel}: expected exactly one top-level \`export const ${binding}\`, found ${n.length}`,
      ],
    }
  return { key: routeSettlementKey(name), file: entry }
}

/** Whether `oracles/<entry>/` is a companion helper directory (of a flat settle / variant, a projector or a custody builder). */
function isHelperDir(rootDir: string, entry: string): boolean {
  return [
    `${ORACLES_DIR_REL}/${entry}${ROUTE_SETTLE_SUFFIX}`,
    `${ORACLES_DIR_REL}/${entry}${VARIANT_SUFFIX}`,
    `${ORACLES_DIR_REL}/${routeSettlementKey(entry)}${PROJECTOR_SUFFIX}`,
    `${BUILDERS_DIR_REL}/${entry}.ts`,
  ].some(file => {
    const companion = join(rootDir, file)
    return existsSync(companion) && statSync(companion).isFile()
  })
}

/** The fail-closed reasons a companion helper directory holds anything but helper files. */
function scanHelperDir(oraclesDir: string, entry: string): string[] {
  const base = `${ORACLES_DIR_REL}/${entry}`
  if (!isRouteSettlementName(entry))
    return [`${base}: helper directory is not a lowercase [a-z][a-z0-9_-]* name`]
  const errors: string[] = []
  for (const file of readdirSync(join(oraclesDir, entry)).sort(byCodePoint)) {
    const suffix = HELPER_SUFFIXES.find(s => file.endsWith(s))
    const named =
      suffix === undefined
        ? HELPER_FILES.has(file)
        : isRouteSettlementName(file.slice(0, -suffix.length))
    if (!named || !statSync(join(oraclesDir, entry, file)).isFile())
      errors.push(
        `${base}/${file}: not a helper file (*.obligation.ts, *.variant.ts, owner-binding.ts, reject-notes.ts)`,
      )
  }
  return errors
}

/** The fail-closed reasons a discovered rank or key is claimed twice (route specs, route settlements). */
function claimErrors(
  routes: readonly DiscoveredRouteSpec[],
  routeSettlements: readonly DiscoveredRouteSettlement[],
): string[] {
  const errors: string[] = []
  for (let i = 1; i < routes.length; i++)
    if (routes[i]!.menuRank === routes[i - 1]!.menuRank)
      errors.push(
        `menuRank ${routes[i]!.menuRank} is claimed by both route spec ${routes[i - 1]!.id} and ${routes[i]!.id}`,
      )
  for (let i = 1; i < routeSettlements.length; i++)
    if (routeSettlements[i]!.key === routeSettlements[i - 1]!.key)
      errors.push(
        `route settlement key '${routeSettlements[i]!.key}' is claimed by both ${routeSettlements[i - 1]!.file} and ${routeSettlements[i]!.file}`,
      )
  return errors
}

/** Every route row and flat route settlement under `<rootDir>/src/server/verify/coding-prove/oracles/` (fails closed). */
export function discoverOracleModules(rootDir: string): DiscoveryResult {
  const oraclesDir = join(rootDir, ORACLES_DIR_REL)
  if (!existsSync(oraclesDir))
    return { ok: false, errors: [`${ORACLES_DIR_REL}: directory missing`] }
  const routes: DiscoveredRouteSpec[] = []
  const candidates: string[] = []
  const routeSettlements: DiscoveredRouteSettlement[] = []
  const projectors: string[] = []
  const errors: string[] = []
  for (const entry of readdirSync(oraclesDir).sort(byCodePoint)) {
    if (entry === SPECS_FILE || entry === SETTLEMENTS_FILE || entry === PROJECTORS_FILE) continue
    if (entry.endsWith(PROJECTOR_SUFFIX)) {
      const id = entry.slice(0, -PROJECTOR_SUFFIX.length)
      const rel = `${ORACLES_DIR_REL}/${entry}`
      if (!isOracleName(id) || !statSync(join(oraclesDir, entry)).isFile()) {
        errors.push(
          `${rel}: projector is not a file named <lowercase [a-z][a-z0-9_]* family>.projector.ts`,
        )
        continue
      }
      const errs = scanProjector(rel, id, readFileSync(join(oraclesDir, entry), 'utf8'))
      if (errs.length > 0) errors.push(...errs)
      else projectors.push(id)
      continue
    }
    if (entry.endsWith(ROUTE_SPEC_SUFFIX)) {
      const id = entry.slice(0, -ROUTE_SPEC_SUFFIX.length)
      const rel = `${ORACLES_DIR_REL}/${entry}`
      if (!isOracleName(id) || !statSync(join(oraclesDir, entry)).isFile()) {
        errors.push(
          `${rel}: route spec is not a file named <lowercase [a-z][a-z0-9_]* oracle name>.route.ts`,
        )
        continue
      }
      const rank = scanRouteSpec(rel, readFileSync(join(oraclesDir, entry), 'utf8'))
      if (typeof rank === 'number') routes.push({ id, menuRank: rank })
      else errors.push(...rank.errors)
      continue
    }
    if (entry.endsWith(CANDIDATE_SUFFIX)) {
      const id = entry.slice(0, -CANDIDATE_SUFFIX.length)
      const rel = `${ORACLES_DIR_REL}/${entry}`
      if (!isOracleName(id) || !statSync(join(oraclesDir, entry)).isFile()) {
        errors.push(
          `${rel}: candidate is not a file named <lowercase [a-z][a-z0-9_]* family>.candidate.ts`,
        )
        continue
      }
      const errs = scanCandidate(rel, readFileSync(join(oraclesDir, entry), 'utf8'))
      if (errs.length > 0) errors.push(...errs)
      else candidates.push(id)
      continue
    }
    if (entry.endsWith(ROUTE_SETTLE_SUFFIX)) {
      const scanned = scanSettlement(rootDir, ORACLES_DIR_REL, entry, ROUTE_SETTLE_SUFFIX)
      if ('errors' in scanned) errors.push(...scanned.errors)
      else routeSettlements.push(scanned)
      continue
    }
    if (entry.endsWith(VARIANT_SUFFIX)) {
      const name = flatName(rootDir, ORACLES_DIR_REL, entry, VARIANT_SUFFIX)
      if (typeof name !== 'string') errors.push(name.error)
      continue
    }
    if (statSync(join(oraclesDir, entry)).isDirectory() && isHelperDir(rootDir, entry)) {
      errors.push(...scanHelperDir(oraclesDir, entry))
      continue
    }
    errors.push(
      `${ORACLES_DIR_REL}/${entry}: not a route spec (oracles/<id>.route.ts), v8 candidate ` +
        '(oracles/<id>.candidate.ts), route settlement (oracles/<name>.settle.ts), variant ' +
        '(oracles/<name>.variant.ts), projector (oracles/<family>.projector.ts) or companion helper directory',
    )
  }
  const projectorSettlements: DiscoveredRouteSettlement[] = []
  const buildersDir = join(rootDir, BUILDERS_DIR_REL)
  for (const entry of existsSync(buildersDir) ? readdirSync(buildersDir).sort(byCodePoint) : []) {
    const scanned = scanSettlement(rootDir, BUILDERS_DIR_REL, entry, '.ts')
    if ('errors' in scanned) errors.push(...scanned.errors)
    else projectorSettlements.push(scanned)
  }
  const preparations: DiscoveredRouteSettlement[] = []
  const preparationsDir = join(rootDir, PREPARATIONS_DIR_REL)
  for (const entry of existsSync(preparationsDir) ? readdirSync(preparationsDir) : []) {
    const scanned = scanSettlement(rootDir, PREPARATIONS_DIR_REL, entry, '.ts', 'prepare')
    if ('errors' in scanned) errors.push(...scanned.errors)
    else preparations.push(scanned)
  }
  routes.sort((a, b) => a.menuRank - b.menuRank)
  const byKey = (a: DiscoveredRouteSettlement, b: DiscoveredRouteSettlement): number =>
    byCodePoint(a.key, b.key) || byCodePoint(a.file, b.file)
  routeSettlements.sort(byKey)
  projectorSettlements.sort(byKey)
  preparations.sort(byKey)
  candidates.sort(byCodePoint)
  projectors.sort(byCodePoint)
  errors.push(...claimErrors(routes, [...routeSettlements, ...projectorSettlements].sort(byKey)))
  for (const [i, { key, file }] of preparations.entries()) {
    if (preparations[i - 1]?.key === key)
      errors.push(
        `preparation key '${key}' is claimed by both ${preparations[i - 1]!.file} and ${file}`,
      )
    if (!projectorSettlements.some(r => r.key === key))
      errors.push(`${PREPARATIONS_DIR_REL}/${file}: no projector builder settles the arm '${key}'`)
  }
  for (const id of candidates)
    if (routes.some(r => r.id === id))
      errors.push(
        `candidate ${id} is also a route row: its route row's canSettle already admits it`,
      )
  return errors.length > 0
    ? { ok: false, errors }
    : {
        ok: true,
        routes,
        candidates,
        routeSettlements,
        projectorSettlements,
        preparations,
        projectors,
      }
}

/** One single-binding import (oxfmt never wraps a one-specifier import, whatever its width). */
function importLine(binding: string, from: string, typeOnly: boolean): string {
  return `${typeOnly ? 'import type' : 'import'} { ${binding} } from '${from}'`
}

/** A multi-binding value import in oxfmt's form: past the print width each binding moves to its own line. */
function importLines(bindings: readonly string[], from: string): string[] {
  const oneLine = importLine(bindings.join(', '), from, false)
  if (oneLine.length <= OXFMT_PRINT_WIDTH) return [oneLine]
  return ['import {', ...bindings.map(b => `  ${b},`), `} from '${from}'`]
}

/** One `  key: value,` entry in oxfmt's form: past the print width the value moves to its own line. */
function entryLines(key: string, value: string): string[] {
  const oneLine = `  ${key}: ${value},`
  return oneLine.length <= OXFMT_PRINT_WIDTH ? [oneLine] : [`  ${key}:`, `    ${value},`]
}

/** `const NAME = {...}` in oxfmt's form (an empty literal stays on one line). */
function objectLiteral(name: string, entries: readonly string[]): string[] {
  return entries.length === 0 ? [`const ${name} = {}`] : [`const ${name} = {`, ...entries, '}']
}

/** `const NAME = {...} satisfies TYPE` in oxfmt's form (an excess key is a tsc error). */
function satisfiesLiteral(name: string, entries: readonly string[], type: string): string[] {
  return entries.length === 0
    ? [`const ${name} = {} satisfies ${type}`]
    : [`const ${name} = {`, ...entries, `} satisfies ${type}`]
}

/** The generated spec index source for a discovered route set (pure; byte-stable for the same set). */
export function renderSpecsIndex({ routes, candidates }: DiscoveredOracleIndex): string {
  return [
    ...GENERATED_HEADER,
    '/**',
    ' * Every built-in route row `oracles/<canonical>.route.ts` (its `spec` and its universal candidate predicate',
    ' * `canSettle`), listed in `menuRank` order (`oracle-spec-registry.ts`). A new oracle is one new route row plus a',
    ' * regen (`oracle-module-contract.ts`), never a hand-edited hub.',
    ' */',
    importLine('CandidateRoleSlotsIndex, RouteCanSettleIndex', CONTRACT_IMPORT, true),
    importLine('RouteRow', ROW_HELPERS_IMPORT, true),
    ...routes.flatMap(r =>
      importLines(
        [`canSettle as ${r.id}_can_settle`, `spec as ${r.id}_route`],
        `./${r.id}${ROUTE_SPEC_SUFFIX}`,
      ),
    ),
    ...candidates.flatMap(id =>
      importLines(
        [`canSettle as ${id}_can_settle`, `roleSlots as ${id}_role_slots`],
        `./${id}${CANDIDATE_SUFFIX}`,
      ),
    ),
    '',
    ...objectLiteral(
      'ROUTE_SPECS',
      routes.flatMap(r => entryLines(r.id, `${r.id}_route`)),
    ),
    '',
    '/** Every built-in route row `oracles/<canonical>.route.ts`, keyed by canonical name in `menuRank` order. */',
    'export const GENERATED_ROUTE_SPECS: Readonly<Record<string, RouteRow>> = Object.freeze(ROUTE_SPECS)',
    '',
    ...objectLiteral(
      'ROUTE_CAN_SETTLE',
      [...routes.map(r => r.id), ...candidates].flatMap(id => entryLines(id, `${id}_can_settle`)),
    ),
    '',
    '/**',
    " * Every universal candidate predicate: each route row's, keyed by canonical name in `menuRank` order, then each",
    ' * kernel v8 family candidate `oracles/<family>.candidate.ts` by name.',
    ' */',
    'export const GENERATED_ROUTE_CAN_SETTLE: RouteCanSettleIndex = Object.freeze(ROUTE_CAN_SETTLE)',
    '',
    ...objectLiteral(
      'CANDIDATE_ROLE_SLOTS',
      candidates.flatMap(id => entryLines(id, `${id}_role_slots`)),
    ),
    '',
    "/** Every kernel v8 family candidate's marked-arm -> kernel role-field map, keyed by family name. */",
    'export const GENERATED_CANDIDATE_ROLE_SLOTS: CandidateRoleSlotsIndex =',
    '  Object.freeze(CANDIDATE_ROLE_SLOTS)',
    '',
  ].join('\n')
}

/** The generated settlement index source for a discovered route set (pure; byte-stable for the same set). */
export function renderSettlementsIndex({
  routeSettlements,
  projectorSettlements,
  preparations,
}: DiscoveredOracleIndex): string {
  return [
    ...GENERATED_HEADER,
    '/**',
    ' * Every settlement module, keyed by its snake_case settlement arm (sorted): the pure projector builders',
    ' * `projector/builders/<name>.ts` (with the host preparations `preparations/<name>.ts`) and the flat route settlements',
    ' * `oracles/<name>.settle.ts`.',
    ' */',
    'import type {',
    '  ArmPreparationIndex,',
    '  ArmSettlementTable,',
    '  ProjectorSettlementIndex,',
    '  RouteSettlementIndex,',
    `} from '${CONTRACT_IMPORT}'`,
    ...preparations.map(r =>
      importLine(`prepare as ${r.key}_prepare`, `../preparations/${r.file}`, false),
    ),
    ...projectorSettlements.map(r =>
      importLine(`settle as ${r.key}_settle`, `../projector/builders/${r.file}`, false),
    ),
    ...routeSettlements.map(r => importLine(`settle as ${r.key}_settle`, `./${r.file}`, false)),
    '',
    ...satisfiesLiteral(
      'ROUTE_SETTLEMENTS',
      routeSettlements.flatMap(r => entryLines(r.key, `${r.key}_settle`)),
      'RouteSettlementIndex',
    ),
    '',
    '/** The arms still settled through a route settlement. */',
    'export const GENERATED_ROUTE_SETTLEMENTS = Object.freeze(ROUTE_SETTLEMENTS)',
    '',
    ...satisfiesLiteral(
      'PROJECTOR_SETTLEMENTS',
      projectorSettlements.flatMap(r => entryLines(r.key, `${r.key}_settle`)),
      'ProjectorSettlementIndex',
    ),
    '',
    '/** The arms settled synchronously through their pure oracle projector. */',
    'export const GENERATED_PROJECTOR_SETTLEMENTS = Object.freeze(PROJECTOR_SETTLEMENTS)',
    '',
    ...satisfiesLiteral(
      'ARM_PREPARATIONS',
      preparations.flatMap(r => entryLines(r.key, `${r.key}_prepare`)),
      'ArmPreparationIndex',
    ),
    '',
    "/** What the host sends before an arm's builder settles (an absent arm settles the round as recorded). */",
    'export const GENERATED_ARM_PREPARATIONS: ArmPreparationIndex = Object.freeze(ARM_PREPARATIONS)',
    '',
    "/** Every arm's one settlement, the table `prove-host-settlement.ts` dispatches (an unclaimed arm is a tsc error). */",
    'export const GENERATED_ARM_SETTLEMENTS: ArmSettlementTable = Object.freeze({',
    '  ...GENERATED_ROUTE_SETTLEMENTS,',
    '  ...GENERATED_PROJECTOR_SETTLEMENTS,',
    '})',
    '',
  ].join('\n')
}

/** The generated projector index source for a discovered projector set (pure; byte-stable for the same set). */
export function renderProjectorsIndex({ projectors }: DiscoveredOracleIndex): string {
  return [
    ...GENERATED_HEADER,
    '/** Every universal fact projector `oracles/<family>.projector.ts`, keyed by family (sorted). */',
    ...projectors.map(f =>
      importLine(`projector as ${f}_projector`, `./${f}${PROJECTOR_SUFFIX}`, false),
    ),
    '',
    ...objectLiteral(
      'ORACLE_PROJECTORS',
      projectors.flatMap(f => entryLines(f, `${f}_projector`)),
    ),
    '',
    '/** The auto-discovered projectors `sdk-minimal-surface.ts` settles a `kovo.prove` round through. */',
    'export const GENERATED_ORACLE_PROJECTORS = Object.freeze(ORACLE_PROJECTORS)',
    '',
    '/** Every oracle family a projector settles (derived from the discovered files, never hand-edited). */',
    'export type OracleFamily = keyof typeof GENERATED_ORACLE_PROJECTORS',
    '',
  ].join('\n')
}

type Rendered = readonly { readonly path: string; readonly text: string }[]

function renderAll(index: DiscoveredOracleIndex): Rendered {
  return [
    { path: SPECS_REL, text: renderSpecsIndex(index) },
    { path: SETTLEMENTS_REL, text: renderSettlementsIndex(index) },
    { path: PROJECTORS_REL, text: renderProjectorsIndex(index) },
  ]
}

function driftOf(rootDir: string, rendered: Rendered): GeneratedIndexDrift[] {
  return rendered.flatMap((r): GeneratedIndexDrift[] => {
    const path = join(rootDir, r.path)
    if (!existsSync(path)) return [{ path: r.path, state: 'missing' }]
    return readFileSync(path, 'utf8') === r.text ? [] : [{ path: r.path, state: 'stale' }]
  })
}

/**
 * The minimal `kovo.d.ts` this checkout's `sdk-minimal-surface.ts` renders (`not_shipped` under any other `--root`:
 * the surface is this checkout's, loaded through a string-literal import). Loaded lazily, after `--write` refreshed
 * the projector index, so a stale index never breaks its own regeneration; a load fault fails closed with its cause.
 */
async function renderMinimalDts(
  rootDir: string,
): Promise<
  | { readonly kind: 'not_shipped' }
  | { readonly kind: 'rendered'; readonly text: string }
  | { readonly kind: 'failed'; readonly error: string }
> {
  if (rootDir !== OWN_ROOT) return { kind: 'not_shipped' }
  try {
    const { MINIMAL_KOVO_SDK } =
      await import('../src/server/verify/coding-prove/sdk-minimal-surface.ts')
    return { kind: 'rendered', text: MINIMAL_KOVO_SDK.renderDts() }
  } catch (err) {
    return { kind: 'failed', error: `cannot render ${MINIMAL_DTS_REL}: ${String(err)}` }
  }
}

/**
 * The zero-contention kind contract (`scripts/lib/zero-contention-kinds.mts`): freshness of every output the kind
 * declares, the three per-oracle indexes and the minimal `kovo.d.ts`.
 */
export async function checkGeneratedIndex(rootDir: string): Promise<GeneratedIndexCheck> {
  const found = discoverOracleModules(rootDir)
  if (!found.ok) return { kind: 'invalid', errors: found.errors }
  const dts = await renderMinimalDts(rootDir)
  if (dts.kind === 'failed') return { kind: 'invalid', errors: [dts.error] }
  const rendered = dts.kind === 'rendered' ? [{ path: MINIMAL_DTS_REL, text: dts.text }] : []
  const drift = driftOf(rootDir, [...renderAll(found), ...rendered])
  return drift.length === 0 ? { kind: 'fresh' } : { kind: 'drift', drift }
}

type Args = { readonly mode: 'check' | 'write'; readonly rootDir: string }

function parseArgs(argv: readonly string[]): Args | string {
  let mode: Args['mode'] = 'check'
  let rootDir = OWN_ROOT
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--check') mode = 'check'
    else if (a === '--write') mode = 'write'
    else if (a === '--root') {
      const v = argv[++i]
      if (v === undefined) return '--root needs a directory'
      rootDir = resolve(v)
    } else return `unknown argument ${a}`
  }
  return { mode, rootDir }
}

/** The output streams `main` reports through: the process streams when run as a script, captured text in-process. */
interface GeneratorIo {
  readonly stdout: (text: string) => void
  readonly stderr: (text: string) => void
}

const PROCESS_IO: GeneratorIo = {
  stdout: text => void process.stdout.write(text),
  stderr: text => void process.stderr.write(text),
}

export async function main(argv: readonly string[], io: GeneratorIo = PROCESS_IO): Promise<number> {
  const args = parseArgs(argv)
  if (typeof args === 'string') {
    io.stderr(`oracle-module-index: FAIL (${args})\n`)
    return 2
  }
  const found = discoverOracleModules(args.rootDir)
  if (!found.ok) {
    for (const e of found.errors) io.stderr(`oracle-module-index: FAIL ${e}\n`)
    return 1
  }
  const rendered = renderAll(found)
  const drift = driftOf(args.rootDir, rendered)
  const ids =
    `routes: ${found.routes.length}; candidates: ${found.candidates.join(', ') || 'none'}; ` +
    `route settlements: ${found.routeSettlements.map(r => r.key).join(', ') || 'none'}; ` +
    `projector settlements: ${found.projectorSettlements.map(r => r.key).join(', ') || 'none'}; ` +
    `preparations: ${found.preparations.map(r => r.key).join(', ') || 'none'}; ` +
    `projectors: ${found.projectors.join(', ') || 'none'}`
  const regen = 'run "node scripts/gen-oracle-module-index.mts --write"'
  if (args.mode === 'write') {
    for (const r of rendered)
      if (drift.some(d => d.path === r.path))
        writeFileSync(join(args.rootDir, r.path), r.text, 'utf8')
    const dts = await renderMinimalDts(args.rootDir)
    if (dts.kind === 'failed') {
      io.stderr(`oracle-module-index: FAIL (${dts.error})\n`)
      return 1
    }
    if (dts.kind === 'rendered')
      for (const d of driftOf(args.rootDir, [{ path: MINIMAL_DTS_REL, text: dts.text }]))
        writeFileSync(join(args.rootDir, d.path), dts.text, 'utf8')
    io.stdout(
      `oracle-module-index: WROTE ${SPECS_REL} + ${SETTLEMENTS_REL} + ${PROJECTORS_REL}` +
        `${dts.kind === 'not_shipped' ? '' : ` + ${MINIMAL_DTS_REL}`} (${ids})\n`,
    )
    return 0
  }
  const check = await checkGeneratedIndex(args.rootDir)
  if (check.kind !== 'fresh') {
    const lines =
      check.kind === 'invalid' ? check.errors : check.drift.map(d => `${d.path} is ${d.state}`)
    for (const l of lines) io.stderr(`oracle-module-index: FAIL (${l}; ${regen})\n`)
    return 1
  }
  io.stdout(`oracle-module-index: PASS (all outputs fresh; ${ids})\n`)
  return 0
}

const isMain = process.argv[1]
  ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href
  : false
if (isMain) process.exitCode = await main(process.argv.slice(2))
